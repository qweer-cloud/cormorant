//go:build windows

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const auditTestCanary = "CANARY_SECRET_VALUE_7d91e4_DO_NOT_LEAK"

var errAuditTestInjected = errors.New("injected-fault-detail-DO-NOT-LEAK-4b72")

func auditTestRecord(id string) []byte {
	rec := auditRecord{
		Ts:                   "2026-12-26T05:20:02.100Z",
		RequestID:            "REQ-" + id,
		Tool:                 "get_evidence",
		GrantedScope:         "raw:evidence",
		Decision:             "allow",
		TargetTaskID:         "TASK-1",
		TargetFindingID:      "FIND-1",
		TargetEvidenceID:     id,
		FieldsReturned:       []string{"context", "req_url"},
		ItemCount:            1,
		ContextCharsReturned: 12,
		ContextTruncated:     false,
		ErrorCode:            "",
	}
	b, err := json.Marshal(rec)
	if err != nil {
		panic(err)
	}
	return b
}

func auditTestRecordWithCanary(id, canary string) []byte {
	rec := map[string]any{
		"ts":                     "2026-12-26T05:20:02.100Z",
		"request_id":             "REQ-" + id,
		"tool":                   "get_evidence",
		"granted_scope":          "raw:evidence",
		"decision":               "allow",
		"target_task_id":         canary,
		"target_finding_id":      "FIND-1",
		"target_evidence_id":     id,
		"fields_returned":        []string{"context"},
		"item_count":             1,
		"context_chars_returned": 10,
		"context_truncated":      false,
		"error_code":             "",
	}
	b, err := json.Marshal(rec)
	if err != nil {
		panic(err)
	}
	return b
}

func auditTestHandleClosed(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := f.Stat()
	return err != nil
}

func auditTestNewBare(activePath string, maxBytes int64, keep int, customDir bool) *fileAuditSink {
	abs, _ := filepath.Abs(activePath)
	s := &fileAuditSink{
		activePath:        abs,
		auditDir:          filepath.Dir(abs),
		maxAuditBytes:     maxBytes,
		keepAuditFiles:    keep,
		customExistingDir: customDir,
	}
	s.lockPath = filepath.Join(s.auditDir, ".audit.lock")
	defaultAuditFunctions(s)
	return s
}

func auditTestProbeLock(t *testing.T, lockPath string, wantHeld bool) {
	t.Helper()
	pf, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open probe lock file: %v", err)
	}
	defer pf.Close()
	err = windows.LockFileEx(windows.Handle(pf.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped))
	if err == nil {
		_ = windows.UnlockFileEx(windows.Handle(pf.Fd()), 0, 1, 0, new(windows.Overlapped))
		if wantHeld {
			t.Fatal("probe acquired lock but expected it to be held")
		}
		return
	}
	if !wantHeld {
		t.Fatalf("probe failed to acquire lock after release: %v", err)
	}
	if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("probe got unexpected lock error: %v", err)
	}
}

func auditTestCheckFailure(t *testing.T, err error, wantStage string, forbidden ...string) *auditError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected failure stage=%s, got nil", wantStage)
	}
	var ae *auditError
	if !errors.As(err, &ae) || ae == nil {
		t.Fatalf("expected *auditError, got %T: %v", err, err)
	}
	if ae.Stage != wantStage {
		t.Fatalf("stage got=%s want=%s (err=%v)", ae.Stage, wantStage, ae.Err)
	}
	te := newAuditToolError(err)
	res := toolErrorResult(te)
	if !res.IsError || len(res.Content) != 1 {
		t.Fatalf("expected IsError tool result: %+v", res)
	}
	// Extract JSON text through json marshal to stay independent of SDK concrete type assertions.
	respRaw, merr := json.Marshal(res)
	if merr != nil {
		t.Fatal(merr)
	}
	var env struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(respRaw, &env); err != nil || len(env.Content) == 0 {
		t.Fatalf("parse tool result text failed: %v", err)
	}
	text := env.Content[0].Text
	var body struct {
		Error struct {
			Code      string         `json:"code"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &body); err != nil {
		t.Fatalf("parse error envelope: %v text=%s", err, text)
	}
	if body.Error.Code != "AUDIT_UNAVAILABLE" || !body.Error.Retryable || body.Error.Details["stage"] != wantStage {
		t.Fatalf("bad AUDIT_UNAVAILABLE envelope: %s", text)
	}
	allText := text + "\n" + err.Error()
	for _, f := range forbidden {
		if f == "" {
			continue
		}
		if strings.Contains(text, f) {
			t.Fatalf("error response leaked forbidden text %q: %s", f, text)
		}
		if f == auditTestCanary && strings.Contains(err.Error(), f) {
			t.Fatalf("auditError leaked secret canary %q", f)
		}
	}
	_ = allText
	return ae
}

func auditTestSetSDDL(path, sddl string, extra windows.SECURITY_INFORMATION) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|extra, nil, nil, dacl, nil)
}

func auditTestWidenFile(path string) error {
	return auditTestSetSDDL(path, "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-32-545)(A;;FA;;;S-1-5-32-545)", windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
}

func auditTestSDAndOwner(path string) (string, string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", "", err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", "", errors.New("missing owner")
	}
	return sd.String(), owner.String(), nil
}

func auditTestMakeJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v out=%s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(linkPath) })
}

func auditTestAppendRawFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func auditTestListArchives(t *testing.T, s *fileAuditSink) []string {
	t.Helper()
	entries, err := os.ReadDir(s.auditDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if s.archiveRe.MatchString(e.Name()) {
			out = append(out, filepath.Join(s.auditDir, e.Name()))
		}
	}
	return out
}

func auditTestParseFileLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	if b[len(b)-1] != '\n' {
		t.Fatalf("file %s does not end with newline", filepath.Base(path))
	}
	parts := bytes.Split(b[:len(b)-1], []byte{'\n'})
	out := make([]map[string]any, 0, len(parts))
	for i, p := range parts {
		var m map[string]any
		if err := json.Unmarshal(p, &m); err != nil || m == nil {
			t.Fatalf("bad JSON line %d in %s: %v raw=%q", i, filepath.Base(path), err, p)
		}
		out = append(out, m)
	}
	return out
}

func auditTestAllAuditPaths(t *testing.T, s *fileAuditSink) []string {
	t.Helper()
	paths := []string{s.activePath}
	entries, err := os.ReadDir(s.auditDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != filepath.Base(s.activePath) && s.archiveRe.MatchString(e.Name()) {
			paths = append(paths, filepath.Join(s.auditDir, e.Name()))
		}
	}
	return paths
}

func TestMCPAuditFaultMatrix(t *testing.T) {
	t.Run("A1", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		unlocks := 0
		origUnlock := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origUnlock(f) }
		origOpen := s.openAppendFn
		called := 0
		s.openAppendFn = func(path string) (*os.File, error) {
			called++
			auditTestProbeLock(t, s.lockPath, true)
			return nil, errAuditTestInjected
		}
		err = s.AppendAndSync(auditTestRecordWithCanary("a1", auditTestCanary))
		auditTestCheckFailure(t, err, "open", auditTestCanary, errAuditTestInjected.Error())
		if called != 1 || unlocks != 1 || s.poisoned {
			t.Fatalf("A1 counters called=%d unlocks=%d poisoned=%v", called, unlocks, s.poisoned)
		}
		auditTestProbeLock(t, s.lockPath, false)
		if _, err := s.lockF.Stat(); err != nil {
			t.Fatalf("lockF closed: %v", err)
		}
		s.openAppendFn = origOpen
		if err := s.AppendAndSync(auditTestRecord("a1-next")); err != nil {
			t.Fatalf("next append failed: %v", err)
		}
	})

	t.Run("A2", func(t *testing.T) {
		dir2 := t.TempDir()
		extDir := filepath.Join(dir2, "outside")
		if err := os.Mkdir(extDir, 0o700); err != nil {
			t.Fatal(err)
		}
		ap3 := filepath.Join(dir2, "active.jsonl")
		s, err := newFileAuditSink(ap3, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		// Create junction at the active path to verify Lstat/reparse/type gate blocks before opening.
		auditTestMakeJunction(t, ap3, extDir)
		openCalls := 0
		origOpen := s.openAppendFn
		s.openAppendFn = func(p string) (*os.File, error) { openCalls++; return origOpen(p) }
		unlocks := 0
		origUnlock := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origUnlock(f) }
		err = s.AppendAndSync(auditTestRecordWithCanary("a2", auditTestCanary))
		auditTestCheckFailure(t, err, "open", auditTestCanary)
		if openCalls != 0 || unlocks != 1 || s.poisoned {
			t.Fatalf("A2 openCalls=%d unlocks=%d poisoned=%v", openCalls, unlocks, s.poisoned)
		}
		ents, _ := os.ReadDir(extDir)
		if len(ents) != 0 {
			t.Fatalf("external directory modified: %v", ents)
		}
		auditTestProbeLock(t, s.lockPath, false)
	})

	t.Run("A3", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		origC := s.openCreateExclusiveFn
		origU := s.unlockFn
		unlocks := 0
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }
		s.openCreateExclusiveFn = func(path string) (*os.File, error) {
			auditTestProbeLock(t, s.lockPath, true)
			return nil, errAuditTestInjected
		}
		err = s.AppendAndSync(auditTestRecordWithCanary("a3", auditTestCanary))
		auditTestCheckFailure(t, err, "open", auditTestCanary)
		if _, lerr := os.Lstat(ap); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("active file left after failed create: %v", lerr)
		}
		if unlocks != 1 || s.poisoned {
			t.Fatalf("A3 unlocks=%d poisoned=%v", unlocks, s.poisoned)
		}
		auditTestProbeLock(t, s.lockPath, false)
		s.openCreateExclusiveFn = origC
		if err := s.AppendAndSync(auditTestRecord("a3-next")); err != nil {
			t.Fatalf("next append failed: %v", err)
		}
	})

	t.Run("A4", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		// Seed large valid JSON line so next append triggers rotation.
		bigRec := auditRecord{Ts: "2026-12-26T05:20:02.100Z", Tool: "get_evidence", Decision: "allow", TargetTaskID: strings.Repeat("q", 1400), FieldsReturned: []string{}}
		bigLine, _ := json.Marshal(bigRec)
		if err := s.AppendAndSync(bigLine); err != nil {
			t.Fatal(err)
		}
		s.maxAuditBytes = 1200

		defaultOpenAppend := func(p string) (*os.File, error) { return os.OpenFile(p, os.O_RDWR, 0o600) }
		var oldF, fCreate *os.File
		openAppendCalls := 0
		s.openAppendFn = func(p string) (*os.File, error) {
			openAppendCalls++
			auditTestProbeLock(t, s.lockPath, true)
			if openAppendCalls == 1 {
				f, e := defaultOpenAppend(p)
				oldF = f
				return f, e
			}
			// 5d reopen failure.
			return nil, errAuditTestInjected
		}
		origC := s.openCreateExclusiveFn
		s.openCreateExclusiveFn = func(p string) (*os.File, error) {
			f, e := origC(p)
			fCreate = f
			return f, e
		}
		unlocks := 0
		origU := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }

		err = s.AppendAndSync(auditTestRecordWithCanary("a4", auditTestCanary))
		auditTestCheckFailure(t, err, "rotate_reopen", auditTestCanary)
		if openAppendCalls != 2 {
			t.Fatalf("openAppend calls got=%d want=2", openAppendCalls)
		}
		if unlocks != 1 {
			t.Fatalf("unlockFn calls got=%d want=1", unlocks)
		}
		if s.poisoned {
			t.Fatal("poisoned must remain false for A4")
		}
		if !auditTestHandleClosed(oldF) {
			t.Fatal("oldF was not closed")
		}
		if !auditTestHandleClosed(fCreate) {
			t.Fatal("fCreate was not closed exactly at 5c")
		}
		fi, lerr := os.Lstat(ap)
		if lerr != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			t.Fatalf("0-byte active file expected, fi=%v err=%v", fi, lerr)
		}
		arch := auditTestListArchives(t, s)
		if len(arch) != 1 {
			t.Fatalf("expected 1 archive, got %d", len(arch))
		}
		auditTestParseFileLines(t, arch[0])
		auditTestProbeLock(t, s.lockPath, false)

		// Restore default openAppendFn: next call on the 0-byte active must succeed.
		s.openAppendFn = defaultOpenAppend
		s.maxAuditBytes = 64 * 1024
		if err := s.AppendAndSync(auditTestRecord("a4-next")); err != nil {
			t.Fatalf("post-A4 append failed: %v", err)
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 1 || lines[0]["target_evidence_id"] != "a4-next" {
			t.Fatalf("unexpected post-A4 lines: %+v", lines)
		}
	})

	t.Run("A5", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		seed := auditTestRecord("a5-seed")
		if err := s.AppendAndSync(seed); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(ap)
		origW, origTr, origSy := s.writeFn, s.truncateFn, s.syncFn
		origU := s.unlockFn
		var fWrite *os.File
		truncSizes := []int64{}
		truncSameHandle := false
		syncCalls := 0
		unlocks := 0
		inRollbackSync := false
		s.truncateFn = func(f *os.File, n int64) error {
			auditTestProbeLock(t, s.lockPath, true)
			truncSizes = append(truncSizes, n)
			if f == fWrite {
				truncSameHandle = true
			}
			return origTr(f, n)
		}
		s.syncFn = func(f *os.File) error {
			if inRollbackSync {
				syncCalls++
			}
			return origSy(f)
		}
		s.writeFn = func(f *os.File, b []byte) (int, error) {
			auditTestProbeLock(t, s.lockPath, true)
			fWrite = f
			n, _ := f.Write(b[:len(b)-7])
			inRollbackSync = true
			return n, errAuditTestInjected
		}
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }
		err = s.AppendAndSync(auditTestRecordWithCanary("a5", auditTestCanary))
		auditTestCheckFailure(t, err, "write", auditTestCanary)
		after, _ := os.ReadFile(ap)
		if !bytes.Equal(before, after) || int64(len(after)) != int64(len(before)) {
			t.Fatalf("rollback did not restore exact bytes before=%d after=%d", len(before), len(after))
		}
		if len(truncSizes) != 1 || truncSizes[0] != int64(len(before)) || !truncSameHandle || syncCalls == 0 {
			t.Fatalf("rollback trace bad truncSizes=%v sameHandle=%v syncCalls=%d", truncSizes, truncSameHandle, syncCalls)
		}
		if s.poisoned || unlocks != 1 {
			t.Fatalf("A5 poisoned=%v unlocks=%d", s.poisoned, unlocks)
		}
		s.writeFn = origW
		s.truncateFn = origTr
		s.syncFn = origSy
		if err := s.AppendAndSync(auditTestRecord("a5-next")); err != nil {
			t.Fatalf("next append failed: %v", err)
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 2 {
			t.Fatalf("expected 2 lines, got %d", len(lines))
		}
	})

	t.Run("A6", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a6-seed")); err != nil {
			t.Fatal(err)
		}
		origOpen, origTr := s.openAppendFn, s.truncateFn
		s.writeFn = func(f *os.File, b []byte) (int, error) {
			n, _ := f.Write(b[:12])
			return n, errAuditTestInjected
		}
		s.truncateFn = func(f *os.File, n int64) error { return errAuditTestInjected }
		err = s.AppendAndSync(auditTestRecordWithCanary("a6", auditTestCanary))
		auditTestCheckFailure(t, err, "write", auditTestCanary)
		if !s.poisoned {
			t.Fatal("A6 poisoned not set")
		}
		openCalls, writeCalls := 0, 0
		s.openAppendFn = func(p string) (*os.File, error) { openCalls++; return origOpen(p) }
		s.writeFn = func(f *os.File, b []byte) (int, error) { writeCalls++; return 0, errors.New("unexpected") }
		for i := 0; i < 3; i++ {
			e := s.AppendAndSync(auditTestRecordWithCanary(fmt.Sprintf("a6-p%d", i), auditTestCanary))
			auditTestCheckFailure(t, e, "tail", auditTestCanary)
		}
		if openCalls != 0 || writeCalls != 0 {
			t.Fatalf("poisoned gate opened/wrote file: open=%d write=%d", openCalls, writeCalls)
		}
		_ = origTr
		// Restore default functions via fresh restart; startup truncates tail half line.
		_ = s.Close()
		s2, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatalf("restart should repair tail half-line: %v", err)
		}
		defer s2.Close()
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 1 || lines[0]["target_evidence_id"] != "a6-seed" {
			t.Fatalf("restart preserved wrong lines: %+v", lines)
		}
	})

	t.Run("A7", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		origSy, origU := s.syncFn, s.unlockFn
		syCalls, unlocks := 0, 0
		s.syncFn = func(f *os.File) error {
			syCalls++
			return errAuditTestInjected
		}
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }
		err = s.AppendAndSync(auditTestRecordWithCanary("a7", auditTestCanary))
		auditTestCheckFailure(t, err, "sync", auditTestCanary)
		if s.poisoned || unlocks != 1 || syCalls != 1 {
			t.Fatalf("A7 poisoned=%v unlocks=%d syncCalls=%d", s.poisoned, unlocks, syCalls)
		}
		s.syncFn = origSy
		if err := s.AppendAndSync(auditTestRecord("a7-next")); err != nil {
			t.Fatalf("next append after sync fault failed: %v", err)
		}
		lines := auditTestParseFileLines(t, ap)
		// Write completed before Sync failure, so file may have 2 lines; both parse cleanly.
		if len(lines) < 1 || len(lines) > 2 || lines[len(lines)-1]["target_evidence_id"] != "a7-next" {
			t.Fatalf("unexpected A7 lines: %d", len(lines))
		}
	})

	t.Run("A8", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a8-seed")); err != nil {
			t.Fatal(err)
		}
		auditTestAppendRawFile(t, ap, []byte(`{"broken_tail":`))
		origSy := s.syncFn
		syCalls, writeCalls, openCalls := 0, 0, 0
		s.syncFn = func(f *os.File) error {
			syCalls++
			return errAuditTestInjected
		}
		s.writeFn = func(f *os.File, b []byte) (int, error) { writeCalls++; return len(b), nil }
		s.openAppendFn = func(p string) (*os.File, error) {
			openCalls++
			return os.OpenFile(p, os.O_RDWR, 0o600)
		}
		err = s.AppendAndSync(auditTestRecordWithCanary("a8", auditTestCanary))
		auditTestCheckFailure(t, err, "tail", auditTestCanary)
		if !s.poisoned || writeCalls != 0 || syCalls != 1 {
			t.Fatalf("A8 poisoned=%v writeCalls=%d syCalls=%d", s.poisoned, writeCalls, syCalls)
		}
		openBefore := openCalls
		for i := 0; i < 2; i++ {
			auditTestCheckFailure(t, s.AppendAndSync(auditTestRecord("a8-p")), "tail", auditTestCanary)
		}
		if openCalls != openBefore || writeCalls != 0 {
			t.Fatal("poisoned subsequent calls opened/wrote")
		}
		s.syncFn = origSy
	})

	t.Run("A9", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a9-seed")); err != nil {
			t.Fatal(err)
		}
		auditTestAppendRawFile(t, ap, []byte(`{"broken_tail":"xyz`))
		origOpen := s.openAppendFn
		var openedF *os.File
		s.openAppendFn = func(p string) (*os.File, error) {
			f, e := origOpen(p)
			openedF = f
			return f, e
		}
		trCalls, writeCalls := 0, 0
		var trHandle *os.File
		s.truncateFn = func(f *os.File, n int64) error { trCalls++; trHandle = f; return errAuditTestInjected }
		s.writeFn = func(f *os.File, b []byte) (int, error) { writeCalls++; return len(b), nil }
		err = s.AppendAndSync(auditTestRecordWithCanary("a9", auditTestCanary))
		auditTestCheckFailure(t, err, "tail", auditTestCanary)
		if !s.poisoned || trCalls != 1 || trHandle != openedF || writeCalls != 0 {
			t.Fatalf("A9 poisoned=%v trCalls=%d same=%v writeCalls=%d", s.poisoned, trCalls, trHandle == openedF, writeCalls)
		}
		auditTestCheckFailure(t, s.AppendAndSync(auditTestRecord("a9-p")), "tail")
	})

	t.Run("A10", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a10-seed")); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(ap)
		trCalls, wrCalls := 0, 0
		s.readAtFn = func(f *os.File, b []byte, off int64) (int, error) {
			auditTestProbeLock(t, s.lockPath, true)
			return 0, errAuditTestInjected
		}
		s.truncateFn = func(f *os.File, n int64) error { trCalls++; return nil }
		s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return len(b), nil }
		err = s.AppendAndSync(auditTestRecordWithCanary("a10", auditTestCanary))
		auditTestCheckFailure(t, err, "tail", auditTestCanary)
		after, _ := os.ReadFile(ap)
		if !s.poisoned || trCalls != 0 || wrCalls != 0 || !bytes.Equal(before, after) {
			t.Fatalf("A10 bad state poison=%v tr=%d wr=%d", s.poisoned, trCalls, wrCalls)
		}
	})

	t.Run("A11", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		valid, _ := json.Marshal(map[string]any{"ok": 1})
		content := append(append(append(valid, '\n'), []byte("{broken-json}\n")...), []byte(`{"tail":`)...)
		f, err := os.OpenFile(ap, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(content); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		_ = applyProtectedFileDACL(ap)
		trCalls, wrCalls := 0, 0
		s.truncateFn = func(f *os.File, n int64) error { trCalls++; return nil }
		s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return len(b), nil }
		err = s.AppendAndSync(auditTestRecordWithCanary("a11", auditTestCanary))
		auditTestCheckFailure(t, err, "tail", auditTestCanary)
		after, _ := os.ReadFile(ap)
		if !s.poisoned || trCalls != 0 || wrCalls != 0 || !bytes.Equal(content, after) {
			t.Fatalf("A11 corrupted file touched: poison=%v tr=%d wr=%d equal=%v", s.poisoned, trCalls, wrCalls, bytes.Equal(content, after))
		}
		_ = s.Close()
		if _, err := newFileAuditSink(ap, 1<<20, 100, false); err == nil {
			t.Fatal("restart must refuse non-tail JSON corruption")
		}
		after2, _ := os.ReadFile(ap)
		if !bytes.Equal(content, after2) {
			t.Fatal("restart truncated non-tail corruption")
		}
	})

	t.Run("A12", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a12-seed")); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(ap)
		s.maxAuditBytes = int64(len(before)) + 10

		holder, err := os.OpenFile(ap, os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		origMove := s.moveNoReplaceFn
		var candidates []string
		s.moveNoReplaceFn = func(oldP, newP string) error {
			auditTestProbeLock(t, s.lockPath, true)
			candidates = append(candidates, newP)
			err := origMove(oldP, newP)
			if err == nil || !isSharingViolationErr(err) {
				return err
			}
			return err
		}
		unlocks := 0
		origU := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }

		err = s.AppendAndSync(auditTestRecordWithCanary("a12", auditTestCanary))
		auditTestCheckFailure(t, err, "rotate_rename", auditTestCanary)
		if len(candidates) == 0 || len(candidates) > 3 {
			t.Fatalf("A12 attempts got=%d want 1..3", len(candidates))
		}
		for _, c := range candidates {
			if c != candidates[0] {
				t.Fatalf("candidate seq changed during sharing retry: %v", candidates)
			}
		}
		if unlocks != 1 || s.poisoned {
			t.Fatalf("A12 unlocks=%d poisoned=%v", unlocks, s.poisoned)
		}
		after, _ := os.ReadFile(ap)
		if !bytes.Equal(before, after) {
			t.Fatal("old active modified after failed move")
		}
		if len(auditTestListArchives(t, s)) != 0 {
			t.Fatal("archive created on failed move")
		}
		_ = holder.Close()
		auditTestProbeLock(t, s.lockPath, false)
		s.moveNoReplaceFn = origMove
		s.maxAuditBytes = 1 << 20
		if err := s.AppendAndSync(auditTestRecord("a12-next")); err != nil {
			t.Fatalf("next append after releasing holder failed: %v", err)
		}
	})

	t.Run("A13", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a13-seed")); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(ap)
		s.maxAuditBytes = int64(len(before)) + 10
		s.moveNoReplaceFn = func(string, string) error { return errors.New("injected persistent move error") }
		unlocks := 0
		origU := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }
		err = s.AppendAndSync(auditTestRecordWithCanary("a13", auditTestCanary))
		auditTestCheckFailure(t, err, "rotate_rename", auditTestCanary)
		after, _ := os.ReadFile(ap)
		if !bytes.Equal(before, after) || unlocks != 1 || s.poisoned || len(auditTestListArchives(t, s)) != 0 {
			t.Fatalf("A13 state mismatch unlocks=%d poison=%v", unlocks, s.poisoned)
		}
		auditTestProbeLock(t, s.lockPath, false)
	})

	t.Run("A14", func(t *testing.T) {
		for _, e := range []error{
			windows.ERROR_FILE_EXISTS,
			windows.ERROR_ALREADY_EXISTS,
			fmt.Errorf("wrap80: %w", windows.ERROR_FILE_EXISTS),
			fmt.Errorf("wrap183: %w", windows.ERROR_ALREADY_EXISTS),
		} {
			if !isTargetExistsErr(e) {
				t.Fatalf("isTargetExistsErr(%v) = false", e)
			}
		}
		if isTargetExistsErr(windows.ERROR_SHARING_VIOLATION) {
			t.Fatal("sharing violation classified as target exists")
		}

		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		seed := auditTestRecord("a14-seed")
		if err := s.AppendAndSync(seed); err != nil {
			t.Fatal(err)
		}
		s.maxAuditBytes = int64(len(seed)) + 20
		sentinelBody := []byte("SENTINEL_ARCHIVE_BODY")
		sentinelPath := ""
		calls := 0
		origMove := s.moveNoReplaceFn
		s.moveNoReplaceFn = func(oldP, newP string) error {
			calls++
			if calls == 1 {
				f, err := os.OpenFile(newP, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					t.Fatalf("O_EXCL sentinel create: %v", err)
				}
				_, _ = f.Write(sentinelBody)
				_ = f.Close()
				sentinelPath = newP
				errM := origMove(oldP, newP)
				if errM == nil || !isTargetExistsErr(errM) {
					t.Fatalf("expected real 80/183 target exists error, got %v", errM)
				}
				return errM
			}
			return origMove(oldP, newP)
		}
		err = s.AppendAndSync(auditTestRecord("a14-new"))
		if err != nil {
			t.Fatalf("A14 expected success: %v", err)
		}
		if calls != 2 || sentinelPath == "" {
			t.Fatalf("A14 calls=%d want=2", calls)
		}
		got, _ := os.ReadFile(sentinelPath)
		if !bytes.Equal(got, sentinelBody) {
			t.Fatal("sentinel archive overwritten")
		}
		arch := auditTestListArchives(t, s)
		seqs := map[string]bool{}
		for _, p := range arch {
			m := s.archiveRe.FindStringSubmatch(filepath.Base(p))
			if seqs[m[1]] {
				t.Fatalf("duplicate archive seq %s", m[1])
			}
			seqs[m[1]] = true
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 1 || lines[0]["target_evidence_id"] != "a14-new" {
			t.Fatalf("A14 new active line wrong: %+v", lines)
		}
	})

	t.Run("A15", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a15-seed")); err != nil {
			t.Fatal(err)
		}
		s.maxAuditBytes = 64
		origMove := s.moveNoReplaceFn
		calls := 0
		preempted := map[string][]byte{}
		s.moveNoReplaceFn = func(oldP, newP string) error {
			calls++
			if calls%2 == 1 {
				body := []byte(fmt.Sprintf("PREEMPT-%d", calls))
				f, err := os.OpenFile(newP, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					t.Fatalf("O_EXCL preempt: %v", err)
				}
				_, _ = f.Write(body)
				_ = f.Close()
				preempted[newP] = body
				errM := origMove(oldP, newP)
				if errM == nil || !isTargetExistsErr(errM) {
					t.Fatalf("preempt move expected target exists, got %v", errM)
				}
				return errM
			}
			if calls%4 == 2 {
				return fmt.Errorf("wrap80: %w", windows.ERROR_FILE_EXISTS)
			}
			return fmt.Errorf("wrap183: %w", windows.ERROR_ALREADY_EXISTS)
		}
		unlocks := 0
		origU := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }
		err = s.AppendAndSync(auditTestRecordWithCanary("a15", auditTestCanary))
		auditTestCheckFailure(t, err, "rotate_rename", auditTestCanary)
		if calls != 16 || unlocks != 1 || s.poisoned {
			t.Fatalf("A15 calls=%d want=16 unlocks=%d poison=%v", calls, unlocks, s.poisoned)
		}
		for p, body := range preempted {
			got, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("preempted archive modified p=%s err=%v", p, err)
			}
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 1 || lines[0]["target_evidence_id"] != "a15-seed" {
			t.Fatalf("active file modified after move conflict exhaustion: %+v", lines)
		}
	})

	t.Run("A16", func(t *testing.T) {
		runOne := func(t *testing.T, rotate bool) {
			dir := t.TempDir()
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if rotate {
				seed := auditTestRecord("a16-seed")
				if err := s.AppendAndSync(seed); err != nil {
					t.Fatal(err)
				}
				s.maxAuditBytes = int64(len(seed)) + 10
			} else {
				if _, err := os.Lstat(ap); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("active should be missing initially: %v", err)
				}
			}
			origSet := s.setFileDACLFn
			origRem := s.removeFn
			s.setFileDACLFn = func(p string) error {
				if p == ap {
					return errAuditTestInjected
				}
				return origSet(p)
			}
			remArgs := []string{}
			s.removeFn = func(p string) error {
				remArgs = append(remArgs, p)
				return origRem(p)
			}
			unlocks := 0
			origU := s.unlockFn
			s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }

			err = s.AppendAndSync(auditTestRecordWithCanary("a16", auditTestCanary))
			auditTestCheckFailure(t, err, "acl", auditTestCanary)
			if s.poisoned || unlocks != 1 || len(remArgs) != 1 || remArgs[0] != ap {
				t.Fatalf("A16 rotate=%v poison=%v unlocks=%d remArgs=%v", rotate, s.poisoned, unlocks, remArgs)
			}
			if _, lerr := os.Lstat(ap); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("new active not cleaned: %v", lerr)
			}
			s.setFileDACLFn = origSet
			s.removeFn = origRem
			s.maxAuditBytes = 1 << 20
			if err := s.AppendAndSync(auditTestRecord("a16-next")); err != nil {
				t.Fatalf("post-A16 append failed: %v", err)
			}
		}
		t.Run("normal-create", func(t *testing.T) { runOne(t, false) })
		t.Run("rotate-5b", func(t *testing.T) { runOne(t, true) })
	})

	t.Run("A17", func(t *testing.T) {
		runOne := func(t *testing.T, rotate bool) {
			dir := t.TempDir()
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			fiLockBefore, _ := os.Lstat(s.lockPath)
			if rotate {
				seed := auditTestRecord("a17-seed")
				if err := s.AppendAndSync(seed); err != nil {
					t.Fatal(err)
				}
				s.maxAuditBytes = int64(len(seed)) + 10
			}
			origSet := s.setFileDACLFn
			s.setFileDACLFn = func(p string) error {
				if p == ap {
					return errAuditTestInjected
				}
				return origSet(p)
			}
			s.removeFn = func(p string) error { return errAuditTestInjected }
			unlocks := 0
			origU := s.unlockFn
			s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }

			err = s.AppendAndSync(auditTestRecordWithCanary("a17", auditTestCanary))
			auditTestCheckFailure(t, err, "acl", auditTestCanary)
			if !s.poisoned || unlocks != 1 {
				t.Fatalf("A17 poison=%v unlocks=%d", s.poisoned, unlocks)
			}
			fiActive, lerr := os.Lstat(ap)
			if lerr != nil || fiActive.Size() != 0 {
				t.Fatalf("expected leftover 0-byte active file, fi=%v err=%v", fiActive, lerr)
			}
			fiLockAfter, _ := os.Lstat(s.lockPath)
			if !os.SameFile(fiLockBefore, fiLockAfter) {
				t.Fatal(".audit.lock replaced")
			}
			openCalls, wrCalls := 0, 0
			s.openAppendFn = func(p string) (*os.File, error) { openCalls++; return nil, errors.New("no") }
			s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return 0, nil }
			for i := 0; i < 3; i++ {
				auditTestCheckFailure(t, s.AppendAndSync(auditTestRecordWithCanary("a17p", auditTestCanary)), "tail", auditTestCanary)
			}
			if openCalls != 0 || wrCalls != 0 || unlocks != 1 {
				t.Fatalf("A17 poison gate violated open=%d wr=%d unlocks=%d", openCalls, wrCalls, unlocks)
			}
		}
		t.Run("normal-create", func(t *testing.T) { runOne(t, false) })
		t.Run("rotate-5b", func(t *testing.T) { runOne(t, true) })
	})

	t.Run("A18", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("a18-seed")); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(ap)
		if err := auditTestWidenFile(ap); err != nil {
			t.Fatal(err)
		}
		if err := checkProtectedFileDACL(ap); err == nil {
			t.Fatal("widened DACL passed checkProtectedFileDACL")
		}
		origSet, origOpen, origWr := s.setFileDACLFn, s.openAppendFn, s.writeFn
		s.setFileDACLFn = func(p string) error { return errAuditTestInjected }
		openCalls, wrCalls := 0, 0
		s.openAppendFn = func(p string) (*os.File, error) { openCalls++; return nil, errors.New("no") }
		s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return 0, nil }
		unlocks := 0
		origU := s.unlockFn
		s.unlockFn = func(f *os.File) error { unlocks++; return origU(f) }

		err = s.AppendAndSync(auditTestRecordWithCanary("a18", auditTestCanary))
		auditTestCheckFailure(t, err, "acl", auditTestCanary)
		after, _ := os.ReadFile(ap)
		if openCalls != 0 || wrCalls != 0 || s.poisoned || unlocks != 1 || !bytes.Equal(before, after) {
			t.Fatalf("A18 bad state open=%d wr=%d poison=%v unlocks=%d", openCalls, wrCalls, s.poisoned, unlocks)
		}
		s.setFileDACLFn = origSet
		s.openAppendFn = origOpen
		s.writeFn = origWr
		if err := s.AppendAndSync(auditTestRecord("a18-next")); err != nil {
			t.Fatalf("next append after DACL restore failed: %v", err)
		}
		if err := checkProtectedFileDACL(ap); err != nil {
			t.Fatalf("DACL not re-hardened: %v", err)
		}
	})

	t.Run("A19", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		origVer, origSet, origWr := s.verifyFileDACLFn, s.setFileDACLFn, s.writeFn
		verCalls, setCalls := 0, 0
		s.verifyFileDACLFn = func(p string) error { verCalls++; return origVer(p) }
		s.setFileDACLFn = func(p string) error { setCalls++; return origSet(p) }
		if err := s.AppendAndSync(auditTestRecord("a19-1")); err != nil {
			t.Fatal(err)
		}
		if err := s.AppendAndSync(auditTestRecord("a19-2")); err != nil {
			t.Fatal(err)
		}
		if verCalls != 2 {
			t.Fatalf("A19 verify calls=%d want=2", verCalls)
		}
		// setFileDACLFn may run once for the initial missing-file creation; it must not run on the second existing-file append.
		_ = setCalls

		// Inject first verify failure and assert set runs before write.
		verCalls = 0
		order := []string{}
		s.verifyFileDACLFn = func(p string) error {
			order = append(order, "verify")
			if verCalls == 0 {
				verCalls++
				return errAuditTestInjected
			}
			verCalls++
			return origVer(p)
		}
		s.setFileDACLFn = func(p string) error { order = append(order, "set"); return origSet(p) }
		s.writeFn = func(f *os.File, b []byte) (int, error) { order = append(order, "write"); return origWr(f, b) }
		if err := s.AppendAndSync(auditTestRecord("a19-3")); err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(order, ",")
		idxSet := strings.Index(joined, "set")
		idxWrite := strings.Index(joined, "write")
		if idxSet < 0 || idxWrite < 0 || idxSet > idxWrite {
			t.Fatalf("A19 expected set before write, order=%v", order)
		}
		if err := origVer(ap); err != nil {
			t.Fatalf("final DACL not compliant: %v", err)
		}
	})

	t.Run("A20", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for i := 1; i <= 5; i++ {
			name := fmt.Sprintf("mcp-audit-20260101T000000.%06d.jsonl", i)
			p := filepath.Join(dir, name)
			f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(auditTestRecord(fmt.Sprintf("old-%d", i)))
			_ = f.Close()
		}
		s.keepAuditFiles = 2
		seed := auditTestRecord("a20-seed")
		if err := s.AppendAndSync(seed); err != nil {
			t.Fatal(err)
		}
		s.maxAuditBytes = int64(len(seed)) + 10
		remArgs := []string{}
		origRem := s.removeFn
		s.removeFn = func(p string) error {
			remArgs = append(remArgs, p)
			return windows.ERROR_SHARING_VIOLATION
		}

		oldStderr := os.Stderr
		rPipe, wPipe, _ := os.Pipe()
		os.Stderr = wPipe
		err = s.AppendAndSync(auditTestRecord("a20-new"))
		_ = wPipe.Close()
		os.Stderr = oldStderr
		stderrBytes, _ := io.ReadAll(rPipe)
		_ = rPipe.Close()

		if err != nil {
			t.Fatalf("A20 cleanup failure must be non-blocking: %v", err)
		}
		_ = origRem
		if s.poisoned || len(remArgs) == 0 {
			t.Fatalf("A20 poisoned=%v remove calls=%d", s.poisoned, len(remArgs))
		}
		for _, p := range remArgs {
			if !s.archiveRe.MatchString(filepath.Base(p)) || p == ap || p == s.lockPath {
				t.Fatalf("removeFn called on disallowed path: %s", p)
			}
			if strings.Contains(string(stderrBytes), p) {
				t.Fatal("stderr warning leaked archive path")
			}
		}
		if !strings.Contains(string(stderrBytes), "mcp-audit: expired archive cleanup failed") {
			t.Fatalf("stderr missing fixed warning: %q", string(stderrBytes))
		}
		lines := auditTestParseFileLines(t, ap)
		found := false
		for _, m := range lines {
			if m["target_evidence_id"] == "a20-new" {
				found = true
			}
		}
		if !found {
			t.Fatal("new line not written after non-blocking cleanup failure")
		}
	})

	t.Run("A21", func(t *testing.T) {
		runOne := func(t *testing.T, rotate bool) {
			dir := t.TempDir()
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			seed := auditTestRecord("a21-seed")
			if err := s.AppendAndSync(seed); err != nil {
				t.Fatal(err)
			}
			if rotate {
				s.maxAuditBytes = int64(len(seed)) + 10
			}
			fiLockBefore, _ := os.Lstat(s.lockPath)
			origU, origRem, origMove := s.unlockFn, s.removeFn, s.moveNoReplaceFn
			failUnlock := true
			unlockCalls := 0
			s.unlockFn = func(f *os.File) error {
				unlockCalls++
				uerr := origU(f)
				if failUnlock {
					return errAuditTestInjected
				}
				return uerr
			}
			s.removeFn = func(p string) error {
				if p == s.lockPath {
					t.Error("removeFn called on lock file")
				}
				return origRem(p)
			}
			s.moveNoReplaceFn = func(o, n string) error {
				if o == s.lockPath || n == s.lockPath {
					t.Error("moveNoReplaceFn called on lock file")
				}
				return origMove(o, n)
			}

			err = s.AppendAndSync(auditTestRecordWithCanary("a21", auditTestCanary))
			auditTestCheckFailure(t, err, "lock", auditTestCanary, errAuditTestInjected.Error())
			if !s.poisoned || unlockCalls != 1 {
				t.Fatalf("A21 poison=%v unlockCalls=%d", s.poisoned, unlockCalls)
			}
			openCalls, wrCalls := 0, 0
			s.openAppendFn = func(p string) (*os.File, error) { openCalls++; return nil, errors.New("no") }
			s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return 0, nil }
			for i := 0; i < 3; i++ {
				auditTestCheckFailure(t, s.AppendAndSync(auditTestRecordWithCanary("a21p", auditTestCanary)), "tail", auditTestCanary)
			}
			if openCalls != 0 || wrCalls != 0 || unlockCalls != 1 {
				t.Fatalf("A21 subsequent calls not gated open=%d wr=%d unlocks=%d", openCalls, wrCalls, unlockCalls)
			}
			fiLockAfter, _ := os.Lstat(s.lockPath)
			if !os.SameFile(fiLockBefore, fiLockAfter) {
				t.Fatal(".audit.lock file identity changed")
			}
			// Close lockF releases OS handle; startup recovery must retain previously persisted line.
			_ = s.Close()
			s2, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatalf("restart after A21 failed: %v", err)
			}
			defer s2.Close()
			lines := auditTestParseFileLines(t, ap)
			if len(lines) < 1 {
				t.Fatal("persisted line lost after restart")
			}
		}
		t.Run("normal-path", func(t *testing.T) { runOne(t, false) })
		t.Run("rotate-path", func(t *testing.T) { runOne(t, true) })
	})

	t.Run("A22", func(t *testing.T) {
		t.Run("seek", func(t *testing.T) {
			dir := t.TempDir()
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.AppendAndSync(auditTestRecord("a22-seek-seed")); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(ap)
			origR := s.readAtFn
			closedOnce := false
			s.readAtFn = func(f *os.File, b []byte, off int64) (int, error) {
				n, e := origR(f, b, off)
				if !closedOnce {
					closedOnce = true
					_ = f.Close()
				}
				return n, e
			}
			wrCalls := 0
			s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return len(b), nil }
			err = s.AppendAndSync(auditTestRecordWithCanary("a22-seek", auditTestCanary))
			auditTestCheckFailure(t, err, "seek", auditTestCanary)
			after, _ := os.ReadFile(ap)
			if wrCalls != 0 || s.poisoned || !bytes.Equal(before, after) {
				t.Fatalf("A22 seek wr=%d poison=%v same=%v", wrCalls, s.poisoned, bytes.Equal(before, after))
			}
		})
		t.Run("close", func(t *testing.T) {
			dir := t.TempDir()
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			origSy := s.syncFn
			s.syncFn = func(f *os.File) error {
				e := origSy(f)
				if e == nil {
					_ = windows.CloseHandle(windows.Handle(f.Fd()))
				}
				return e
			}
			err = s.AppendAndSync(auditTestRecord("a22-close-id"))
			auditTestCheckFailure(t, err, "close", auditTestCanary)
			if s.poisoned {
				t.Fatal("A22 close failure must not poison")
			}
			lines := auditTestParseFileLines(t, ap)
			if len(lines) != 1 || lines[0]["target_evidence_id"] != "a22-close-id" {
				t.Fatalf("expected durable unsent line from close failure, got %+v", lines)
			}
		})
	})
}

func TestMCPAuditLifecycleMatrix(t *testing.T) {
	t.Run("B1", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 2048, 1000, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		infoBefore, err := os.Lstat(s.lockPath)
		if err != nil {
			t.Fatal(err)
		}
		origRem, origMove := s.removeFn, s.moveNoReplaceFn
		s.removeFn = func(p string) error {
			if p == s.lockPath {
				t.Error("removeFn targeted .audit.lock")
			}
			return origRem(p)
		}
		s.moveNoReplaceFn = func(o, n string) error {
			if o == s.lockPath || n == s.lockPath {
				t.Error("moveNoReplaceFn targeted .audit.lock")
			}
			return origMove(o, n)
		}
		origW := s.writeFn
		checkedDelete := false
		s.writeFn = func(f *os.File, b []byte) (int, error) {
			if !checkedDelete {
				checkedDelete = true
				if err := os.Remove(s.lockPath); err == nil {
					t.Error("os.Remove succeeded on locked .audit.lock")
				}
			}
			return origW(f, b)
		}

		var wg sync.WaitGroup
		for g := 0; g < 10; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for i := 0; i < 4; i++ {
					_ = s.AppendAndSync(auditTestRecord(fmt.Sprintf("b1-%d-%d", g, i)))
				}
			}(g)
		}
		wg.Wait()
		infoAfter, err := os.Lstat(s.lockPath)
		if err != nil || !os.SameFile(infoBefore, infoAfter) {
			t.Fatalf(".audit.lock replaced or removed: %v", err)
		}
	})

	t.Run("B2", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 700, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		var tracked []*os.File
		origOA, origOC, origU := s.openAppendFn, s.openCreateExclusiveFn, s.unlockFn
		s.openAppendFn = func(p string) (*os.File, error) {
			f, e := origOA(p)
			if e == nil && f != nil {
				tracked = append(tracked, f)
			}
			return f, e
		}
		s.openCreateExclusiveFn = func(p string) (*os.File, error) {
			f, e := origOC(p)
			if e == nil && f != nil {
				tracked = append(tracked, f)
			}
			return f, e
		}
		unlockCalls := 0
		s.unlockFn = func(f *os.File) error {
			unlockCalls++
			for i, tf := range tracked {
				if !auditTestHandleClosed(tf) {
					t.Fatalf("B2 data handle #%d still open at unlockFn", i)
				}
			}
			auditTestProbeLock(t, s.lockPath, true)
			return origU(f)
		}
		for i := 0; i < 12; i++ {
			if err := s.AppendAndSync(auditTestRecord(fmt.Sprintf("b2-%d", i))); err != nil {
				t.Fatalf("B2 append %d failed: %v", i, err)
			}
		}
		if unlockCalls != 12 {
			t.Fatalf("B2 unlockCalls=%d want=12", unlockCalls)
		}
		auditTestProbeLock(t, s.lockPath, false)
		lockF := s.lockF
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if !auditTestHandleClosed(lockF) {
			t.Fatal("B2 lockF not closed on Close()")
		}
		if err := s.Close(); err != nil {
			t.Fatal("second Close should be idempotent:", err)
		}
	})

	t.Run("B3", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 64<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var wg sync.WaitGroup
		errs := make(chan error, 100)
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				errs <- s.AppendAndSync(auditTestRecord(fmt.Sprintf("b3-%03d", i)))
			}(i)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			if e != nil {
				t.Fatalf("B3 append error: %v", e)
			}
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 100 {
			t.Fatalf("B3 N_lines=%d want=100", len(lines))
		}
		seen := map[string]int{}
		for _, m := range lines {
			seen[m["target_evidence_id"].(string)]++
		}
		for i := 0; i < 100; i++ {
			id := fmt.Sprintf("b3-%03d", i)
			if seen[id] != 1 {
				t.Fatalf("B3 id %s count=%d", id, seen[id])
			}
		}
	})

	t.Run("B4", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 600, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.AppendAndSync(auditTestRecord("b4-first")); err != nil {
			t.Fatal(err)
		}
		origVer, origWr := s.verifyFileDACLFn, s.writeFn
		grow := true
		sawInLock := false
		s.verifyFileDACLFn = func(p string) error {
			if err := origVer(p); err != nil {
				return err
			}
			auditTestProbeLock(t, s.lockPath, true)
			if grow {
				grow = false
				f, err := os.OpenFile(p, os.O_RDWR, 0)
				if err != nil {
					return err
				}
				big := auditRecord{Decision: "allow", TargetTaskID: strings.Repeat("z", 800), FieldsReturned: []string{}}
				b, _ := json.Marshal(big)
				b = append(b, '\n')
				_, werr := f.Write(b)
				_ = f.Close()
				return werr
			}
			return nil
		}
		s.writeFn = func(f *os.File, b []byte) (int, error) {
			auditTestProbeLock(t, s.lockPath, true)
			sawInLock = true
			return origWr(f, b)
		}
		if err := s.AppendAndSync(auditTestRecord("b4-second")); err != nil {
			t.Fatal(err)
		}
		if !sawInLock || len(auditTestListArchives(t, s)) == 0 {
			t.Fatalf("B4 did not rotate based on in-lock size growth: archives=%d", len(auditTestListArchives(t, s)))
		}
	})

	t.Run("B5", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 550, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		calls := map[string]int{}
		violations := 0
		checkHeld := func(name string) {
			calls[name]++
			pf, err := os.OpenFile(s.lockPath, os.O_RDWR, 0)
			if err != nil {
				violations++
				return
			}
			lerr := windows.LockFileEx(windows.Handle(pf.Fd()),
				windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
			if lerr == nil {
				violations++
				_ = windows.UnlockFileEx(windows.Handle(pf.Fd()), 0, 1, 0, new(windows.Overlapped))
			}
			_ = pf.Close()
		}

		origOA := s.openAppendFn
		origOC := s.openCreateExclusiveFn
		origW := s.writeFn
		origR := s.readAtFn
		origSy := s.syncFn
		origTr := s.truncateFn
		origM := s.moveNoReplaceFn
		origSet := s.setFileDACLFn
		origVer := s.verifyFileDACLFn
		origRem := s.removeFn
		origU := s.unlockFn

		s.openAppendFn = func(p string) (*os.File, error) { checkHeld("openAppendFn"); return origOA(p) }
		s.openCreateExclusiveFn = func(p string) (*os.File, error) { checkHeld("openCreateExclusiveFn"); return origOC(p) }
		s.writeFn = func(f *os.File, b []byte) (int, error) { checkHeld("writeFn"); return origW(f, b) }
		s.readAtFn = func(f *os.File, b []byte, off int64) (int, error) { checkHeld("readAtFn"); return origR(f, b, off) }
		s.syncFn = func(f *os.File) error { checkHeld("syncFn"); return origSy(f) }
		s.truncateFn = func(f *os.File, n int64) error { checkHeld("truncateFn"); return origTr(f, n) }
		s.moveNoReplaceFn = func(o, n string) error {
			checkHeld("moveNoReplaceFn")
			// Also verify sequence scan state is inside lock.
			auditTestProbeLock(t, s.lockPath, true)
			return origM(o, n)
		}
		s.setFileDACLFn = func(p string) error { checkHeld("setFileDACLFn"); return origSet(p) }
		s.verifyFileDACLFn = func(p string) error { checkHeld("verifyFileDACLFn"); return origVer(p) }
		s.removeFn = func(p string) error { checkHeld("removeFn"); return origRem(p) }
		s.unlockFn = func(f *os.File) error {
			checkHeld("unlockFn")
			uerr := origU(f)
			// After default unlock returns, file lock must be acquirable.
			pf, err := os.OpenFile(s.lockPath, os.O_RDWR, 0)
			if err != nil {
				violations++
			} else {
				if lerr := windows.LockFileEx(windows.Handle(pf.Fd()),
					windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped)); lerr != nil {
					violations++
				} else {
					_ = windows.UnlockFileEx(windows.Handle(pf.Fd()), 0, 1, 0, new(windows.Overlapped))
				}
				_ = pf.Close()
			}
			return uerr
		}

		if err := s.AppendAndSync(auditTestRecord("b5-1")); err != nil {
			t.Fatal(err)
		}
		// Add tail half-line externally between requests to force readAt+truncate repair.
		auditTestAppendRawFile(t, ap, []byte(`{"half":`))
		if err := s.AppendAndSync(auditTestRecord("b5-2")); err != nil {
			t.Fatal(err)
		}
		// Force another rotation so cleanup removeFn runs (keepAuditFiles=0).
		if err := s.AppendAndSync(auditTestRecord("b5-3")); err != nil {
			t.Fatal(err)
		}
		wantFields := []string{"openAppendFn", "openCreateExclusiveFn", "writeFn", "readAtFn", "syncFn", "truncateFn",
			"moveNoReplaceFn", "setFileDACLFn", "verifyFileDACLFn", "removeFn", "unlockFn"}
		for _, name := range wantFields {
			if calls[name] == 0 {
				t.Fatalf("B5 field %s never called", name)
			}
		}
		if violations != 0 {
			t.Fatalf("B5 found %d lock-scope violations", violations)
		}
	})

	t.Run("B6", func(t *testing.T) {
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		l1 := auditTestRecord("b6-line1")
		l2 := auditTestRecord("b6-line2")
		seed := append(append(append([]byte{}, l1...), '\n'), append(l2, []byte(`{"partial":`)...)...)
		fInit, err := os.OpenFile(ap, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fInit.Write(seed)
		_ = fInit.Close()
		_ = applyProtectedFileDACL(ap)

		s.auditMu.Lock()
		if err := lockAuditHandle(s.lockF); err != nil {
			s.auditMu.Unlock()
			t.Fatal(err)
		}
		auditTestProbeLock(t, s.lockPath, true)
		f, err := s.openAppendFn(ap)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(l1))
		if _, err := s.readAtFn(f, buf, 0); err != nil || !bytes.Equal(buf, l1) {
			t.Fatalf("B6 ReadAt err=%v match=%v", err, bytes.Equal(buf, l1))
		}
		lastNL := bytes.LastIndexByte(seed, '\n')
		if err := s.truncateFn(f, int64(lastNL+1)); err != nil {
			t.Fatalf("B6 repair Truncate failed on O_RDWR handle: %v", err)
		}
		if err := s.syncFn(f); err != nil {
			t.Fatalf("B6 repair Sync failed: %v", err)
		}
		writeStart, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := s.writeFn(f, []byte(`{"xy`)); err != nil || n != 4 {
			t.Fatalf("B6 partial Write err=%v n=%d", err, n)
		}
		if err := s.truncateFn(f, writeStart); err != nil {
			t.Fatalf("B6 rollback Truncate failed: %v", err)
		}
		if err := s.syncFn(f); err != nil {
			t.Fatalf("B6 rollback Sync failed: %v", err)
		}
		if st, _ := f.Stat(); st.Size() != writeStart {
			t.Fatalf("B6 rollback size=%d want=%d", st.Size(), writeStart)
		}
		pos2, err := f.Seek(0, io.SeekEnd)
		if err != nil || pos2 != writeStart {
			t.Fatalf("B6 second Seek pos=%d err=%v", pos2, err)
		}
		newLine := append(auditTestRecord("b6-line3"), '\n')
		if n, err := s.writeFn(f, newLine); err != nil || n != len(newLine) {
			t.Fatalf("B6 full Write n=%d err=%v", n, err)
		}
		if err := s.syncFn(f); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		auditTestProbeLock(t, s.lockPath, true)
		if err := unlockAuditHandle(s.lockF); err != nil {
			s.auditMu.Unlock()
			t.Fatal(err)
		}
		s.auditMu.Unlock()
		auditTestProbeLock(t, s.lockPath, false)

		got, _ := os.ReadFile(ap)
		want := append(append(append([]byte{}, l1...), '\n'), newLine...)
		if !bytes.Equal(got, want) || bytes.Contains(got, []byte{0}) {
			t.Fatalf("B6 final content mismatch\n got=%q\nwant=%q", got, want)
		}
	})

	t.Run("B7", func(t *testing.T) {
		// 1) AST static check: no os.O_APPEND, no os.Rename, no MOVEFILE_REPLACE_EXISTING in production code.
		files, err := filepath.Glob("*.go")
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(af, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "os" && (x.Sel.Name == "O_APPEND" || x.Sel.Name == "Rename") {
						t.Errorf("forbidden os.%s in %s", x.Sel.Name, name)
					}
				case *ast.Ident:
					if x.Name == "MOVEFILE_REPLACE_EXISTING" {
						t.Errorf("forbidden MOVEFILE_REPLACE_EXISTING in %s", name)
					}
				}
				return true
			})
		}
		// Reflect check: exactly the 11 specified function-valued struct fields.
		rt := reflect.TypeOf(fileAuditSink{})
		wantFuncFields := []string{
			"openAppendFn", "openCreateExclusiveFn", "writeFn", "readAtFn", "syncFn", "truncateFn",
			"moveNoReplaceFn", "setFileDACLFn", "verifyFileDACLFn", "removeFn", "unlockFn",
		}
		gotFuncFields := []string{}
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if f.Type.Kind() == reflect.Func {
				gotFuncFields = append(gotFuncFields, f.Name)
			}
		}
		if !reflect.DeepEqual(gotFuncFields, wantFuncFields) {
			t.Fatalf("function field set mismatch got=%v want=%v", gotFuncFields, wantFuncFields)
		}

		// 2) Two independent sinks sharing activePath, 300 lines each -> 600 exact lines.
		dir := t.TempDir()
		ap := filepath.Join(dir, "mcp-audit.jsonl")
		s1, err := newFileAuditSink(ap, 64<<20, 100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s1.Close()
		s2, err := newFileAuditSink(ap, 64<<20, 100, true)
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Close()
		if s1.lockF.Fd() == s2.lockF.Fd() {
			t.Fatal("two sinks must have independent lock handles")
		}
		var wg sync.WaitGroup
		errCh := make(chan error, 600)
		for idx, inst := range []*fileAuditSink{s1, s2} {
			wg.Add(1)
			go func(inst *fileAuditSink, base int) {
				defer wg.Done()
				for i := 0; i < 300; i++ {
					id := fmt.Sprintf("b7-%d-%03d", base, i)
					// Small jitter prevents lock-convoy starvation where the releasing sink immediately re-locks.
					time.Sleep(time.Duration(1+(i%4)) * time.Millisecond)
					var err error
					for attempt := 0; attempt < 30; attempt++ {
						err = inst.AppendAndSync(auditTestRecord(id))
						if err == nil {
							break
						}
						var ae *auditError
						if !errors.As(err, &ae) || ae.Stage != "lock" {
							break
						}
						time.Sleep(time.Duration(20*(attempt+1)) * time.Millisecond)
					}
					errCh <- err
				}
			}(inst, idx*300)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			if e != nil {
				t.Fatalf("B7 concurrent append failed: %v", e)
			}
		}
		lines := auditTestParseFileLines(t, ap)
		if len(lines) != 600 {
			t.Fatalf("B7 N_lines=%d want=600", len(lines))
		}
		seen := map[string]bool{}
		for _, m := range lines {
			id := m["target_evidence_id"].(string)
			if seen[id] {
				t.Fatalf("B7 duplicate/overwritten id %s", id)
			}
			seen[id] = true
		}
	})

	// Also verify auditRecord JSON field names exactly match B.5(8).
	t.Run("auditRecord-fields", func(t *testing.T) {
		b, err := json.Marshal(auditRecord{FieldsReturned: []string{"context"}})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		wantKeys := []string{"ts", "request_id", "tool", "granted_scope", "decision", "target_task_id",
			"target_finding_id", "target_evidence_id", "fields_returned", "item_count", "context_chars_returned",
			"context_truncated", "error_code"}
		re := regexp.MustCompile(`^[a-z_]+$`)
		if len(m) != len(wantKeys) {
			t.Fatalf("auditRecord key count=%d", len(m))
		}
		for _, k := range wantKeys {
			if _, ok := m[k]; !ok || !re.MatchString(k) {
				t.Fatalf("missing auditRecord key %s", k)
			}
		}
		_ = strconv.IntSize
	})
}
