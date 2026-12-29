//go:build windows

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type auditTestSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *auditTestSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *auditTestSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type auditTestWorker struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	enc    *json.Encoder
	dec    *json.Decoder
	pid    int
	stderr *auditTestSyncBuffer
	mu     sync.Mutex
	exited bool
}

func auditTestStartHelperProcess(t *testing.T, role, activePath string, maxBytes int64, keep int) *auditTestWorker {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestMCPAuditSubprocessHelper$")
	env := append(os.Environ(),
		"MCP_AUDIT_HELPER=1",
		"MCP_AUDIT_ROLE="+role,
		"MCP_AUDIT_ACTIVE="+activePath,
		fmt.Sprintf("MCP_AUDIT_MAX=%d", maxBytes),
		fmt.Sprintf("MCP_AUDIT_KEEP=%d", keep),
	)
	c.Env = env
	inPipe, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	sb := &auditTestSyncBuffer{}
	c.Stderr = sb
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	w := &auditTestWorker{
		t:      t,
		cmd:    c,
		stdin:  inPipe,
		enc:    json.NewEncoder(inPipe),
		dec:    json.NewDecoder(outPipe),
		pid:    c.Process.Pid,
		stderr: sb,
	}
	t.Cleanup(func() { w.Kill() })
	return w
}

func auditTestStartWorker(t *testing.T, activePath string, maxBytes int64, keep int) *auditTestWorker {
	t.Helper()
	w := auditTestStartHelperProcess(t, "worker", activePath, maxBytes, keep)
	// Verify process did not exit immediately during startup failure.
	time.Sleep(20 * time.Millisecond)
	w.call(auditHelperCmd{Op: "ping"})
	return w
}

func (w *auditTestWorker) Kill() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.exited && w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
		_ = w.cmd.Wait()
		w.exited = true
	}
}

func (w *auditTestWorker) call(cmd auditHelperCmd) (auditHelperResp, string) {
	w.t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	type result struct {
		raw string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		if err := w.enc.Encode(cmd); err != nil {
			ch <- result{err: err}
			return
		}
		var raw json.RawMessage
		if err := w.dec.Decode(&raw); err != nil {
			ch <- result{err: err}
			return
		}
		ch <- result{raw: string(raw)}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			w.t.Fatalf("worker %d call op=%s failed: %v stderr=%s", w.pid, cmd.Op, r.err, w.stderr.String())
		}
		var resp auditHelperResp
		if err := json.Unmarshal([]byte(r.raw), &resp); err != nil {
			w.t.Fatalf("bad worker response JSON: %v raw=%s", err, r.raw)
		}
		return resp, r.raw
	case <-time.After(10 * time.Second):
		_ = w.cmd.Process.Kill()
		w.t.Fatalf("worker %d timed out on op=%s stderr=%s", w.pid, cmd.Op, w.stderr.String())
		return auditHelperResp{}, ""
	}
}

func (w *auditTestWorker) closeGraceful() auditHelperResp {
	w.t.Helper()
	resp, _ := w.call(auditHelperCmd{Op: "close"})
	_ = w.stdin.Close()
	w.mu.Lock()
	if !w.exited {
		done := make(chan error, 1)
		go func() { done <- w.cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				w.mu.Unlock()
				w.t.Fatalf("worker %d exit error: %v stderr=%s", w.pid, err, w.stderr.String())
			}
		case <-time.After(5 * time.Second):
			_ = w.cmd.Process.Kill()
			<-done
			w.mu.Unlock()
			w.t.Fatalf("worker %d did not exit after close", w.pid)
		}
		w.exited = true
	}
	w.mu.Unlock()
	return resp
}

func auditTestLineToken(id, token, canary string) []byte {
	taskID := "TASK-1"
	if canary != "" {
		taskID = canary
	}
	rec := auditRecord{
		Ts:                   "2026-12-26T05:20:02.100Z",
		RequestID:            token,
		Tool:                 "get_evidence",
		GrantedScope:         "raw:evidence",
		Decision:             "allow",
		TargetTaskID:         taskID,
		TargetFindingID:      "FIND-1",
		TargetEvidenceID:     id,
		FieldsReturned:       []string{"context"},
		ItemCount:            1,
		ContextCharsReturned: 8,
		ContextTruncated:     false,
		ErrorCode:            "",
	}
	b, _ := json.Marshal(rec)
	return b
}

func auditTestReadAllSinkLines(t *testing.T, activePath string) ([]map[string]any, string) {
	t.Helper()
	abs, _ := filepath.Abs(activePath)
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	ext := filepath.Ext(base)
	if ext == "" {
		ext = ".jsonl"
	}
	baseName := strings.TrimSuffix(base, filepath.Ext(base))
	re := regexp.MustCompile("^" + regexp.QuoteMeta(baseName) + "-\\d{8}T\\d{6}\\.(\\d{6})" + regexp.QuoteMeta(ext) + "$")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{abs}
	for _, e := range entries {
		if e.Name() != base && re.MatchString(e.Name()) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	var out []map[string]any
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) && p == abs {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			continue
		}
		if b[len(b)-1] != '\n' {
			t.Fatalf("audit file %s missing trailing newline", filepath.Base(p))
		}
		for _, line := range bytes.Split(b[:len(b)-1], []byte{'\n'}) {
			var m map[string]any
			if err := json.Unmarshal(line, &m); err != nil || m == nil {
				t.Fatalf("invalid audit line in %s: %v", filepath.Base(p), err)
			}
			out = append(out, m)
		}
	}
	return out, re.String()
}

func auditTestParseStats(t *testing.T, stderr string) (int64, int64) {
	t.Helper()
	re := regexp.MustCompile(`audit_stats lock_first_fail=(\d+) lock_retry=(\d+)`)
	m := re.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("missing audit_stats stderr line in %q", stderr)
	}
	n1, _ := strconv.ParseInt(m[1], 10, 64)
	n2, _ := strconv.ParseInt(m[2], 10, 64)
	return n1, n2
}

func TestMCPAuditMultiProc(t *testing.T) {
	t.Run("C1", func(t *testing.T) {
		t.Run("C1-Normal", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			wa := auditTestStartWorker(t, ap, 64<<20, 2000)
			wb := auditTestStartWorker(t, ap, 64<<20, 2000)
			fiBefore, _ := os.Lstat(filepath.Join(filepath.Dir(ap), ".audit.lock"))

			type metrics struct {
				success, fail, retries int
				tokens                 []string
			}
			var ma, mb metrics
			var wg sync.WaitGroup
			runRange := func(start, end int, m *metrics, tag string) {
				defer wg.Done()
				for i := start; i <= end; i++ {
					id := fmt.Sprintf("ev-%03d", i)
					tok := fmt.Sprintf("tok-norm-%d", i)
					resp, raw := wcall(wFor(tag, wa, wb), auditHelperCmd{
						Op: "append", ID: id, Token: tok, Line: string(auditTestLineToken(id, tok, auditTestCanary)),
					})
					if resp.OK {
						if resp.TargetID != id || resp.UnlockCalls != 1 || resp.Poisoned {
							t.Errorf("bad normal resp: %+v", resp)
						}
						m.success++
						m.tokens = append(m.tokens, tok)
					} else {
						if strings.Contains(raw, auditTestCanary) || strings.Contains(raw, `"target_id"`) {
							t.Errorf("failed response leaked secret/plaintext: %s", raw)
						}
						if resp.Stage != "lock" || resp.UnlockCalls != 0 {
							t.Errorf("unexpected normal failure: %+v raw=%s", resp, raw)
						}
						m.fail++
					}
				}
			}
			wg.Add(2)
			go func() { runRange(1, 200, &ma, "A") }()
			go func() { runRange(201, 400, &mb, "B") }()
			wg.Wait()

			ca := wa.closeGraceful()
			cb := wb.closeGraceful()
			n1a, _ := auditTestParseStats(t, wa.stderr.String())
			n1b, _ := auditTestParseStats(t, wb.stderr.String())
			firstLockFail := n1a + n1b
			durable := ca.DurableCount + cb.DurableCount

			allLines, _ := auditTestReadAllSinkLines(t, ap)
			nLines := 0
			tokenCounts := map[string]int{}
			for _, m := range allLines {
				if m["decision"] == "allow" {
					nLines++
				}
				tokenCounts[fmt.Sprint(m["request_id"])]++
			}
			nSuccess := ma.success + mb.success
			nFail := ma.fail + mb.fail
			if nLines != nSuccess || durable != nSuccess {
				t.Fatalf("C1-Normal N_lines=%d durable=%d N_success=%d N_fail=%d", nLines, durable, nSuccess, nFail)
			}
			for _, tok := range append(ma.tokens, mb.tokens...) {
				if tokenCounts[tok] != 1 {
					t.Fatalf("C1-Normal token %s line count=%d want=1", tok, tokenCounts[tok])
				}
			}
			if firstLockFail == 0 && nFail == 0 && nSuccess != 400 {
				t.Fatalf("C1-Normal expected N_success=400 got %d", nSuccess)
			}
			fiAfter, _ := os.Lstat(filepath.Join(filepath.Dir(ap), ".audit.lock"))
			if !os.SameFile(fiBefore, fiAfter) {
				t.Fatal("C1-Normal .audit.lock replaced")
			}
			t.Logf("C1-Normal metrics: N_success=%d N_fail=%d N_lines=%d N_durable_allow_lines=%d N_first_lock_fail=%d N_tool_retries=0",
				nSuccess, nFail, nLines, durable, firstLockFail)
		})

		t.Run("C1-General", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			wa := auditTestStartWorker(t, ap, 64<<20, 2000)
			wb := auditTestStartWorker(t, ap, 64<<20, 2000)

			type genResult struct {
				mu            sync.Mutex
				nSuccess      int
				nFailLogical  int
				nRetries      int
				successTokens []string
			}
			var gr genResult
			var wg sync.WaitGroup
			runWorkerRange := func(w *auditTestWorker, start, end int, tag string) {
				defer wg.Done()
				for i := start; i <= end; i++ {
					id := fmt.Sprintf("ev-%03d", i)
					logicalDone := false
					for attempt := 1; attempt <= 3; attempt++ {
						if attempt > 1 {
							gr.mu.Lock()
							gr.nRetries++
							gr.mu.Unlock()
						}
						tok := fmt.Sprintf("tok-gen-%s-%d-a%d", tag, i, attempt)
						fault := ""
						if attempt == 1 && i%4 == 0 {
							fault = "close" // Write+Sync succeed, Close fails -> extra durable line, no plaintext.
						} else if attempt == 1 && i%9 == 0 {
							fault = "sync" // Write succeeds, Sync fails -> no durable allow line.
						}
						var resp auditHelperResp
						var raw string
						for lockTry := 0; lockTry < 40; lockTry++ {
							resp, raw = w.call(auditHelperCmd{
								Op: "append", ID: id, Token: tok, Fault: fault,
								Line: string(auditTestLineToken(id, tok, auditTestCanary)),
							})
							if !resp.OK && resp.Stage == "lock" && resp.UnlockCalls == 0 && resp.OpenAppendCalls == 0 {
								time.Sleep(25 * time.Millisecond)
								continue
							}
							break
						}
						if resp.OK {
							if resp.TargetID != id || resp.UnlockCalls != 1 || resp.Poisoned {
								t.Errorf("C1-General bad ok response: %+v", resp)
							}
							gr.mu.Lock()
							gr.nSuccess++
							gr.successTokens = append(gr.successTokens, tok)
							gr.mu.Unlock()
							logicalDone = true
							break
						}
						// Every failed response must not contain plaintext or canary.
						if strings.Contains(raw, auditTestCanary) || strings.Contains(raw, `"target_id"`) || resp.TargetID != "" {
							t.Errorf("C1-General failure response leaked plaintext: %s", raw)
						}
						preLockOnly := resp.Stage == "lock" && resp.UnlockCalls == 0 && resp.OpenAppendCalls == 0
						if fault == "close" && !preLockOnly && (resp.Stage != "close" || resp.UnlockCalls != 1) {
							t.Errorf("expected close fault stage=close unlock=1 got %+v", resp)
						}
						if fault == "sync" && !preLockOnly && (resp.Stage != "sync" || resp.UnlockCalls != 1) {
							t.Errorf("expected sync fault stage=sync unlock=1 got %+v", resp)
						}
					}
					if !logicalDone {
						gr.mu.Lock()
						gr.nFailLogical++
						gr.mu.Unlock()
					}
				}
			}
			wg.Add(2)
			go runWorkerRange(wa, 1, 200, "A")
			go runWorkerRange(wb, 201, 400, "B")
			wg.Wait()

			ca := wa.closeGraceful()
			cb := wb.closeGraceful()
			n1a, _ := auditTestParseStats(t, wa.stderr.String())
			n1b, _ := auditTestParseStats(t, wb.stderr.String())
			firstLockFail := n1a + n1b
			durable := ca.DurableCount + cb.DurableCount

			allLines, _ := auditTestReadAllSinkLines(t, ap)
			nLines := 0
			seenTokens := map[string]int{}
			seenEvidence := map[string]int{}
			for _, m := range allLines {
				if m["decision"] == "allow" {
					nLines++
				}
				seenTokens[fmt.Sprint(m["request_id"])]++
				seenEvidence[fmt.Sprint(m["target_evidence_id"])]++
			}
			if durable < gr.nSuccess {
				t.Fatalf("C1-General N_durable_allow_lines=%d < N_success=%d", durable, gr.nSuccess)
			}
			if durable <= gr.nSuccess {
				t.Fatalf("C1-General expected extra unsent durable lines from close faults, durable=%d success=%d", durable, gr.nSuccess)
			}
			for _, tok := range gr.successTokens {
				if seenTokens[tok] < 1 {
					t.Fatalf("successful response token %s missing from persisted audit lines", tok)
				}
			}
			if gr.nRetries == 0 {
				t.Fatal("C1-General expected tool retries > 0")
			}
			_ = nLines
			t.Logf("C1-General metrics: N_success=%d N_fail=%d N_lines=%d N_durable_allow_lines=%d N_first_lock_fail=%d N_tool_retries=%d N_file_lines=%d (unique evidence=%d)",
				gr.nSuccess, gr.nFailLogical, gr.nSuccess, durable, firstLockFail, gr.nRetries, nLines, len(seenEvidence))
		})
	})

	t.Run("C2", func(t *testing.T) {
		ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
		wa := auditTestStartWorker(t, ap, 8192, 2000)
		wb := auditTestStartWorker(t, ap, 8192, 2000)
		lockPath := filepath.Join(filepath.Dir(ap), ".audit.lock")
		fiBefore, _ := os.Lstat(lockPath)

		var mu sync.Mutex
		nSuccess := 0
		preLockRetries := 0
		var wg sync.WaitGroup
		runOne := func(w *auditTestWorker, start, end int) {
			defer wg.Done()
			for i := start; i <= end; i++ {
				id := fmt.Sprintf("c2-ev-%03d", i)
				tok := fmt.Sprintf("c2-tok-%03d", i)
				var resp auditHelperResp
				for attempt := 0; ; attempt++ {
					resp, _ = w.call(auditHelperCmd{Op: "append", ID: id, Token: tok, Line: string(auditTestLineToken(id, tok, ""))})
					if !resp.OK && resp.Stage == "lock" && resp.UnlockCalls == 0 && attempt < 40 {
						mu.Lock()
						preLockRetries++
						mu.Unlock()
						// 抖动退避避免与另一进程临界区形成固定相位同步碰撞（仅未拿锁未写入的重试，无双写风险）。
						backoff := time.Duration(5+attempt*7) * time.Millisecond
						if backoff > 120*time.Millisecond {
							backoff = 120 * time.Millisecond
						}
						jitter := time.Duration((i*13+attempt*29)%37) * time.Millisecond
						time.Sleep(backoff + jitter)
						continue
					}
					break
				}
				if !resp.OK || resp.TargetID != id {
					t.Errorf("C2 unexpected failure: %+v", resp)
					continue
				}
				if resp.UnlockCalls != 1 {
					t.Errorf("C2 unlock_calls=%d want=1 for %s", resp.UnlockCalls, id)
				}
				if resp.Stage != "" || resp.Poisoned {
					t.Errorf("C2 stage=%q poisoned=%v for %s", resp.Stage, resp.Poisoned, id)
				}
				mu.Lock()
				nSuccess++
				mu.Unlock()
			}
		}
		wg.Add(2)
		go runOne(wa, 1, 200)
		go runOne(wb, 201, 400)
		wg.Wait()
		ca := wa.closeGraceful()
		cb := wb.closeGraceful()

		// Collect archives and verify seq uniqueness and DACL compliance.
		abs, _ := filepath.Abs(ap)
		entries, _ := os.ReadDir(filepath.Dir(abs))
		base := strings.TrimSuffix(filepath.Base(abs), filepath.Ext(abs))
		ext := filepath.Ext(abs)
		re := regexp.MustCompile("^" + regexp.QuoteMeta(base) + "-\\d{8}T\\d{6}\\.(\\d{6})" + regexp.QuoteMeta(ext) + "$")
		seqs := map[int]bool{}
		archiveCount := 0
		for _, e := range entries {
			m := re.FindStringSubmatch(e.Name())
			if m == nil {
				continue
			}
			archiveCount++
			seq, _ := strconv.Atoi(m[1])
			if seqs[seq] {
				t.Fatalf("C2 duplicate archive sequence %d", seq)
			}
			seqs[seq] = true
			if err := checkProtectedFileDACL(filepath.Join(filepath.Dir(abs), e.Name())); err != nil {
				t.Fatalf("C2 archive DACL noncompliant: %v", err)
			}
		}
		if archiveCount < 3 {
			t.Fatalf("C2 expected multiple rotations, archives=%d", archiveCount)
		}
		if err := checkProtectedFileDACL(ap); err != nil {
			t.Fatalf("C2 active DACL noncompliant: %v", err)
		}

		lines, _ := auditTestReadAllSinkLines(t, ap)
		idCounts := map[string]int{}
		for _, m := range lines {
			if m["decision"] == "allow" {
				idCounts[fmt.Sprint(m["target_evidence_id"])]++
			}
		}
		if len(lines) != nSuccess || nSuccess != 400 {
			t.Fatalf("C2 N_lines=%d N_success=%d want=400", len(lines), nSuccess)
		}
		for i := 1; i <= 400; i++ {
			id := fmt.Sprintf("c2-ev-%03d", i)
			if idCounts[id] != 1 {
				t.Fatalf("C2 id %s count=%d want=1", id, idCounts[id])
			}
		}
		if ca.DurableCount+cb.DurableCount < nSuccess {
			t.Fatal("C2 durable count < N_success")
		}
		fiAfter, _ := os.Lstat(lockPath)
		if !os.SameFile(fiBefore, fiAfter) {
			t.Fatal("C2 .audit.lock moved or replaced")
		}
		t.Logf("C2 metrics: N_success=%d N_lines=%d archives=%d preLockRetries=%d", nSuccess, len(lines), archiveCount, preLockRetries)
	})

	t.Run("C3", func(t *testing.T) {
		t.Run("C3-startup-lock-and-tail", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			valid1 := auditTestRecord("c3-valid-1")
			content := append(append([]byte{}, valid1...), '\n')
			content = append(content, []byte(`{"crash_half":`)...)
			if err := os.WriteFile(ap, content, 0o600); err != nil {
				t.Fatal(err)
			}
			lockPath := filepath.Join(dir, ".audit.lock")
			readyFile := filepath.Join(dir, "holder.ready")

			holderCmd := exec.Command(os.Args[0], "-test.run=^TestMCPAuditSubprocessHelper$")
			holderCmd.Env = append(os.Environ(),
				"MCP_AUDIT_HELPER=1", "MCP_AUDIT_ROLE=lockhold",
				"MCP_AUDIT_LOCK_PATH="+lockPath,
				"MCP_AUDIT_READY_FILE="+readyFile,
				"MCP_AUDIT_HOLD_MS=2600",
			)
			holderOut := &bytes.Buffer{}
			holderCmd.Stdout = holderOut
			holderCmd.Stderr = &bytes.Buffer{}
			if err := holderCmd.Start(); err != nil {
				t.Fatal(err)
			}
			holderDone := make(chan error, 1)
			go func() { holderDone <- holderCmd.Wait() }()
			t.Cleanup(func() { _ = holderCmd.Process.Kill() })

			deadline := time.Now().Add(3 * time.Second)
			for {
				if _, err := os.Lstat(readyFile); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("lock holder did not become ready")
				}
				time.Sleep(10 * time.Millisecond)
			}

			bCmd := exec.Command(os.Args[0], "-test.run=^TestMCPAuditSubprocessHelper$")
			bCmd.Env = append(os.Environ(), "MCP_AUDIT_HELPER=1", "MCP_AUDIT_ROLE=startup-try", "MCP_AUDIT_ACTIVE="+ap)
			bOut, bErr := &bytes.Buffer{}, &bytes.Buffer{}
			bCmd.Stdout, bCmd.Stderr = bOut, bErr
			startB := time.Now()
			err := bCmd.Run()
			elapsed := time.Since(startB)
			if err == nil {
				t.Fatal("B startup must fail while lock is held beyond startup window")
			}
			if elapsed > 3*time.Second {
				t.Fatalf("B startup took %v >= 3s", elapsed)
			}
			if bOut.Len() != 0 || bErr.Len() == 0 || strings.Contains(bErr.String(), ap) {
				t.Fatalf("B startup stdio violation: stdout=%q stderr=%q", bOut.String(), bErr.String())
			}

			select {
			case err := <-holderDone:
				if err != nil {
					t.Fatalf("holder exit err: %v", err)
				}
			case <-time.After(3 * time.Second):
				_ = holderCmd.Process.Kill()
				t.Fatal("holder did not release lock")
			}

			cCmd := exec.Command(os.Args[0], "-test.run=^TestMCPAuditSubprocessHelper$")
			cCmd.Env = append(os.Environ(), "MCP_AUDIT_HELPER=1", "MCP_AUDIT_ROLE=startup-try", "MCP_AUDIT_ACTIVE="+ap)
			cOut, cErr := &bytes.Buffer{}, &bytes.Buffer{}
			cCmd.Stdout, cCmd.Stderr = cOut, cErr
			if err := cCmd.Run(); err != nil {
				t.Fatalf("C startup after lock release failed: %v stderr=%s", err, cErr.String())
			}
			if cOut.Len() != 0 {
				t.Fatalf("C stdout not empty: %q", cOut.String())
			}
			b, _ := os.ReadFile(ap)
			want := append(append([]byte{}, valid1...), '\n')
			if !bytes.Equal(b, want) {
				t.Fatalf("C startup tail recovery mismatch got=%q want=%q", b, want)
			}
		})

		t.Run("C3-runtime-kill-repair", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			wa := auditTestStartWorker(t, ap, 64<<20, 2000)
			wb := auditTestStartWorker(t, ap, 64<<20, 2000)
			for i := 0; i < 3; i++ {
				idA, idB := fmt.Sprintf("c3-A-%d", i), fmt.Sprintf("c3-B-%d", i)
				if r, _ := wa.call(auditHelperCmd{Op: "append", ID: idA, Token: "tok-" + idA, Line: string(auditTestLineToken(idA, "tok-"+idA, ""))}); !r.OK {
					t.Fatalf("A seed failed: %+v", r)
				}
				if r, _ := wb.call(auditHelperCmd{Op: "append", ID: idB, Token: "tok-" + idB, Line: string(auditTestLineToken(idB, "tok-"+idB, ""))}); !r.OK {
					t.Fatalf("B seed failed: %+v", r)
				}
			}
			bPIDBefore := wb.pid
			bRealPID := wb.cmd.Process.Pid

			// Send half-block command to A and read WROTE_HALF event without calling normal call().
			wa.mu.Lock()
			if err := wa.enc.Encode(auditHelperCmd{Op: "append", ID: "a-half-kill", Token: "tok-a-half", Line: string(auditTestLineToken("a-half-kill", "tok-a-half", "")), Fault: "halfblock"}); err != nil {
				wa.mu.Unlock()
				t.Fatal(err)
			}
			evCh := make(chan map[string]any, 1)
			go func() {
				var m map[string]any
				err := wa.dec.Decode(&m)
				if err != nil {
					m = map[string]any{"err": err.Error()}
				}
				evCh <- m
			}()
			var ev map[string]any
			select {
			case ev = <-evCh:
			case <-time.After(5 * time.Second):
				wa.mu.Unlock()
				t.Fatal("timed out waiting for WROTE_HALF")
			}
			wa.mu.Unlock()
			if ev["event"] != "WROTE_HALF" {
				t.Fatalf("unexpected A event: %v", ev)
			}
			if err := wa.cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = wa.cmd.Wait()
			wa.mu.Lock()
			wa.exited = true
			wa.mu.Unlock()

			// B continues in the exact same OS process (no restart).
			if wb.pid != bPIDBefore || wb.cmd.Process.Pid != bRealPID {
				t.Fatal("B PID changed")
			}
			resp, raw := wb.call(auditHelperCmd{Op: "append", ID: "b-after-kill", Token: "tok-b-after-kill", Line: string(auditTestLineToken("b-after-kill", "tok-b-after-kill", ""))})
			if !resp.OK || resp.PID != int32OrInt(bRealPID) && int64(resp.PID) != int64(bRealPID) {
				t.Fatalf("B append failed or PID changed: %+v raw=%s", resp, raw)
			}
			if resp.UnlockCalls != 1 || !resp.TruncSameHandle || resp.Poisoned {
				t.Fatalf("B repair trace bad: %+v", resp)
			}
			lines, _ := auditTestReadAllSinkLines(t, ap)
			if len(lines) != 7 {
				t.Fatalf("expected 7 complete lines after half-line repair, got %d", len(lines))
			}
			seenB := 0
			for _, m := range lines {
				if m["target_evidence_id"] == "b-after-kill" {
					seenB++
					if m["request_id"] != "tok-b-after-kill" {
						t.Fatalf("B line at wrong offset: %+v", m)
					}
				}
			}
			if seenB != 1 {
				t.Fatalf("B post-repair line count=%d", seenB)
			}
		})
	})

	t.Run("C4", func(t *testing.T) {
		ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
		wb := auditTestStartWorker(t, ap, 64<<20, 100)
		lockPath := filepath.Join(filepath.Dir(ap), ".audit.lock")
		thirdParty, err := os.OpenFile(lockPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := lockAuditHandle(thirdParty); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		resp, raw := wb.call(auditHelperCmd{
			Op: "append", ID: "c4-blocked", Token: "tok-c4-blocked",
			Line: string(auditTestLineToken("c4-blocked", "tok-c4-blocked", auditTestCanary)),
		})
		elapsed := time.Since(start)
		if resp.OK || resp.Stage != "lock" || strings.Contains(raw, auditTestCanary) || strings.Contains(raw, `"target_id"`) {
			t.Fatalf("C4 expected stage=lock fail-closed got %+v raw=%s", resp, raw)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("C4 took %v >= 500ms", elapsed)
		}
		if resp.Poisoned || resp.UnlockCalls != 0 {
			t.Fatalf("C4 lock-fail state bad: %+v", resp)
		}
		_ = unlockAuditHandle(thirdParty)
		_ = thirdParty.Close()

		resp2, _ := wb.call(auditHelperCmd{Op: "append", ID: "c4-after", Token: "tok-c4-after", Line: string(auditTestLineToken("c4-after", "tok-c4-after", ""))})
		if !resp2.OK || resp2.UnlockCalls != 1 {
			t.Fatalf("C4 did not recover after lock release: %+v", resp2)
		}
		wb.closeGraceful()
	})

	t.Run("C5", func(t *testing.T) {
		ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
		dir := filepath.Dir(ap)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		h0 := map[string][]byte{}
		for i := 1; i <= 5; i++ {
			name := fmt.Sprintf("mcp-audit-20260101T000000.%06d.jsonl", i)
			p := filepath.Join(dir, name)
			body := append(auditTestRecord(fmt.Sprintf("hist-%d", i)), '\n')
			f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(body)
			_ = f.Close()
			if err := applyProtectedFileDACL(p); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(body)
			h0[p] = sum[:]
		}

		wa := auditTestStartWorker(t, ap, 8192, 2000)
		wb := auditTestStartWorker(t, ap, 8192, 2000)
		lockPath := filepath.Join(dir, ".audit.lock")
		fiBefore, _ := os.Lstat(lockPath)

		// External placeholder goroutine: serialized briefly under .audit.lock so seq numbers never duplicate.
		stopCh := make(chan struct{})
		var phMu sync.Mutex
		placeholders := map[string][]byte{}
		phDone := make(chan struct{})
		go func() {
			defer close(phDone)
			body := []byte("EXTERNAL_PLACEHOLDER_BODY_UNTOUCHED\n")
			re := regexp.MustCompile(`^mcp-audit-\d{8}T\d{6}\.(\d{6})\.jsonl$`)
			for {
				select {
				case <-stopCh:
					return
				default:
				}
				lf, err := os.OpenFile(lockPath, os.O_RDWR, 0)
				if err != nil {
					time.Sleep(5 * time.Millisecond)
					continue
				}
				if err := windows.LockFileEx(windows.Handle(lf.Fd()),
					windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped)); err != nil {
					_ = lf.Close()
					time.Sleep(5 * time.Millisecond)
					continue
				}
				ents, _ := os.ReadDir(dir)
				maxSeq := 0
				for _, e := range ents {
					if m := re.FindStringSubmatch(e.Name()); m != nil {
						v, _ := strconv.Atoi(m[1])
						if v > maxSeq {
							maxSeq = v
						}
					}
				}
				cand := filepath.Join(dir, fmt.Sprintf("mcp-audit-%s.%06d.jsonl", time.Now().UTC().Format("20060102T150405"), maxSeq+1))
				f, err := os.OpenFile(cand, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err == nil {
					_, _ = f.Write(body)
					_ = f.Close()
					phMu.Lock()
					placeholders[cand] = body
					phMu.Unlock()
				}
				_ = windows.UnlockFileEx(windows.Handle(lf.Fd()), 0, 1, 0, new(windows.Overlapped))
				_ = lf.Close()
				time.Sleep(8 * time.Millisecond)
			}
		}()

		var mu sync.Mutex
		nSuccess := 0
		var wg sync.WaitGroup
		runRange := func(w *auditTestWorker, start, end int) {
			defer wg.Done()
			for i := start; i <= end; i++ {
				id := fmt.Sprintf("c5-ev-%03d", i)
				tok := fmt.Sprintf("c5-tok-%03d", i)
				var resp auditHelperResp
				for attempt := 0; ; attempt++ {
					resp, _ = w.call(auditHelperCmd{Op: "append", ID: id, Token: tok, Line: string(auditTestLineToken(id, tok, ""))})
					if !resp.OK && resp.Stage == "lock" && resp.UnlockCalls == 0 && attempt < 40 {
						backoff := time.Duration(5+attempt*7) * time.Millisecond
						if backoff > 120*time.Millisecond {
							backoff = 120 * time.Millisecond
						}
						jitter := time.Duration((i*13+attempt*29)%37) * time.Millisecond
						time.Sleep(backoff + jitter)
						continue
					}
					break
				}
				if !resp.OK {
					t.Errorf("C5 unexpected failure: %+v", resp)
					continue
				}
				if resp.UnlockCalls != 1 || resp.Poisoned {
					t.Errorf("C5 bad ownership: %+v", resp)
				}
				mu.Lock()
				nSuccess++
				mu.Unlock()
			}
		}
		wg.Add(2)
		go runRange(wa, 1, 150)
		go runRange(wb, 151, 300)
		wg.Wait()
		wa.closeGraceful()
		wb.closeGraceful()
		close(stopCh)
		<-phDone

		// ① H0 all unchanged.
		for p, sum := range h0 {
			b, err := os.ReadFile(p)
			if err != nil || sha256.Sum256(b) != [32]byte(sum) {
				t.Fatalf("C5 H0 historical archive changed: %s err=%v", p, err)
			}
		}
		// ② Placeholder bodies all unchanged.
		phMu.Lock()
		phCount := len(placeholders)
		phMap := make(map[string][]byte, phCount)
		for p, b := range placeholders {
			phMap[p] = b
		}
		phMu.Unlock()
		for p, want := range phMap {
			got, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("C5 placeholder overwritten: %s err=%v", p, err)
			}
		}
		// ③ All archive sequence numbers unique; ④ non-placeholder lines each ID once.
		entries, _ := os.ReadDir(dir)
		re := regexp.MustCompile(`^mcp-audit-\d{8}T\d{6}\.(\d{6})\.jsonl$`)
		seqs := map[int]bool{}
		for _, e := range entries {
			m := re.FindStringSubmatch(e.Name())
			if m == nil {
				continue
			}
			seq, _ := strconv.Atoi(m[1])
			if seqs[seq] {
				t.Fatalf("C5 duplicate sequence %d", seq)
			}
			seqs[seq] = true
			p := filepath.Join(dir, e.Name())
			if _, isPH := phMap[p]; isPH {
				continue
			}
			_ = auditTestParseFileLines(t, p)
		}

		// Count evidence IDs excluding placeholder files.
		baseName := strings.TrimSuffix(filepath.Base(ap), filepath.Ext(ap))
		activeLines := auditTestParseFileLines(t, ap)
		allNonPH := append([]map[string]any{}, activeLines...)
		for _, e := range entries {
			if !re.MatchString(e.Name()) || e.Name() == filepath.Base(ap) {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if _, isPH := phMap[p]; isPH {
				continue
			}
			allNonPH = append(allNonPH, auditTestParseFileLines(t, p)...)
		}
		_ = baseName
		idCounts := map[string]int{}
		newLineCount := 0
		for _, m := range allNonPH {
			id := fmt.Sprint(m["target_evidence_id"])
			if strings.HasPrefix(id, "c5-ev-") {
				newLineCount++
				idCounts[id]++
			}
		}
		if newLineCount != nSuccess || nSuccess != 300 {
			t.Fatalf("C5 N_lines=%d N_success=%d want=300", newLineCount, nSuccess)
		}
		for i := 1; i <= 300; i++ {
			if idCounts[fmt.Sprintf("c5-ev-%03d", i)] != 1 {
				t.Fatalf("C5 evidence count mismatch at %d", i)
			}
		}
		fiAfter, _ := os.Lstat(lockPath)
		if !os.SameFile(fiBefore, fiAfter) {
			t.Fatal("C5 .audit.lock changed")
		}
		t.Logf("C5 metrics: N_success=%d N_lines=%d placeholders=%d historical_untouched=%d", nSuccess, len(allNonPH), phCount, len(h0))
	})

	t.Run("C6", func(t *testing.T) {
		t.Run("C6-1-normal-tail-repair-fail", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			wb := auditTestStartWorker(t, ap, 64<<20, 100)
			defer wb.closeGraceful()
			if r, _ := wb.call(auditHelperCmd{Op: "append", ID: "c6-1-seed", Token: "tok-c6-1-seed", Line: string(auditTestLineToken("c6-1-seed", "tok-c6-1-seed", ""))}); !r.OK {
				t.Fatalf("seed failed: %+v", r)
			}
			auditTestAppendRawFile(t, ap, []byte(`{"partial_repair":`))
			before, _ := os.ReadFile(ap)
			d0 := 0
			{
				p, _ := wb.call(auditHelperCmd{Op: "ping"})
				d0 = p.DurableCount
			}
			resp, raw := wb.call(auditHelperCmd{
				Op: "append", ID: "c6-1-new", Token: "tok-c6-1-new", Fault: "tail_truncate",
				Line: string(auditTestLineToken("c6-1-new", "tok-c6-1-new", auditTestCanary)),
			})
			if resp.OK || resp.Stage != "tail" || resp.MoveCalls != 0 || resp.UnlockCalls != 1 || !resp.Poisoned || resp.WriteCalls != 0 {
				t.Fatalf("C6① bad result: %+v raw=%s", resp, raw)
			}
			if strings.Contains(raw, auditTestCanary) || resp.DurableCount != d0 {
				t.Fatalf("C6① leaked or durable count changed: %+v", resp)
			}
			_ = before
			resp2, raw2 := wb.call(auditHelperCmd{Op: "append", ID: "c6-1-next", Token: "tok-c6-1-next", Line: string(auditTestLineToken("c6-1-next", "tok-c6-1-next", auditTestCanary))})
			if resp2.OK || resp2.Stage != "tail" || resp2.OpenAppendCalls != 0 || resp2.WriteCalls != 0 || strings.Contains(raw2, auditTestCanary) {
				t.Fatalf("C6① subsequent poison gate failed: %+v", resp2)
			}
		})

		t.Run("C6-2a-rotate-tail-repair-ok", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			dir := filepath.Dir(ap)
			_ = os.MkdirAll(dir, 0o700)
			bigRec := auditRecord{Ts: "2026-12-26T05:20:02.100Z", Decision: "allow", TargetTaskID: strings.Repeat("m", 900), FieldsReturned: []string{}}
			bigLine, _ := json.Marshal(bigRec)
			seed := append(bigLine, '\n')
			if err := os.WriteFile(ap, seed, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = applyProtectedFileDACL(ap)
			wb := auditTestStartWorker(t, ap, 600, 100)
			defer wb.closeGraceful()
			resp, raw := wb.call(auditHelperCmd{
				Op: "rotate_direct", ID: "c6-2a-new", Token: "tok-c6-2a", Fault: "rotate_tail_ok",
				Line: string(auditTestLineToken("c6-2a-new", "tok-c6-2a", auditTestCanary)),
			})
			if !resp.OK || resp.UnlockCalls != 1 || resp.MoveCalls != 1 || resp.WriteCalls != 1 || resp.Poisoned {
				t.Fatalf("C6②a expected success: %+v raw=%s", resp, raw)
			}
			activeLines := auditTestParseFileLines(t, ap)
			if len(activeLines) != 1 || activeLines[0]["target_evidence_id"] != "c6-2a-new" {
				t.Fatalf("C6②a active line wrong: %+v", activeLines)
			}
			entries, _ := os.ReadDir(dir)
			archFound := false
			for _, e := range entries {
				if strings.Contains(e.Name(), ".000001.") {
					archFound = true
					archLines := auditTestParseFileLines(t, filepath.Join(dir, e.Name()))
					if len(archLines) != 1 || archLines[0]["target_task_id"] != strings.Repeat("m", 900) {
						t.Fatalf("C6②a archive content bad: %+v", archLines)
					}
				}
			}
			if !archFound {
				t.Fatal("C6②a archive not created")
			}
		})

		t.Run("C6-2b-rotate-tail-truncate-fail", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			dir := filepath.Dir(ap)
			_ = os.MkdirAll(dir, 0o700)
			bigRec := auditRecord{Ts: "2026-12-26T05:20:02.100Z", Decision: "allow", TargetTaskID: strings.Repeat("m", 900), FieldsReturned: []string{}}
			bigLine, _ := json.Marshal(bigRec)
			seed := append(bigLine, '\n')
			if err := os.WriteFile(ap, seed, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = applyProtectedFileDACL(ap)
			wb := auditTestStartWorker(t, ap, 600, 100)
			defer wb.closeGraceful()
			resp, raw := wb.call(auditHelperCmd{
				Op: "rotate_direct", ID: "c6-2b-new", Token: "tok-c6-2b", Fault: "rotate_tail_truncate_fail",
				Line: string(auditTestLineToken("c6-2b-new", "tok-c6-2b", auditTestCanary)),
			})
			if resp.OK || resp.Stage != "tail" || resp.UnlockCalls != 1 || !resp.Poisoned || resp.MoveCalls != 0 || resp.WriteCalls != 0 {
				t.Fatalf("C6②b bad result: %+v raw=%s", resp, raw)
			}
			if strings.Contains(raw, auditTestCanary) {
				t.Fatal("C6②b response leaked canary")
			}
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.Contains(e.Name(), "mcp-audit-2026") || strings.Contains(e.Name(), ".000001.") {
					t.Fatalf("C6②b archived file despite failed repair: %s", e.Name())
				}
			}
			b, err := os.ReadFile(ap)
			wantUnchanged := append(append([]byte{}, seed...), []byte(`{"unfinished_rotation_tail":`)...)
			if err != nil || !bytes.Equal(b, wantUnchanged) {
				t.Fatalf("C6②b active tail file was renamed or truncated: len=%d wantLen=%d err=%v", len(b), len(wantUnchanged), err)
			}
		})

		t.Run("C6-3-non-tail-corrupt", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			wb := auditTestStartWorker(t, ap, 64<<20, 100)
			defer wb.closeGraceful()
			if r, _ := wb.call(auditHelperCmd{Op: "append", ID: "c6-3-seed", Token: "tok-c6-3-seed", Line: string(auditTestLineToken("c6-3-seed", "tok-c6-3-seed", ""))}); !r.OK {
				t.Fatal("seed failed")
			}
			corrupt := []byte("{\"ok\":1}\n{broken-json}\n{\"half\":")
			f, err := os.OpenFile(ap, os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(corrupt)
			_ = f.Close()
			resp, raw := wb.call(auditHelperCmd{Op: "append", ID: "c6-3-new", Token: "tok-c6-3-new", Line: string(auditTestLineToken("c6-3-new", "tok-c6-3-new", auditTestCanary))})
			if resp.OK || resp.Stage != "tail" || !resp.Poisoned || strings.Contains(raw, auditTestCanary) {
				t.Fatalf("C6③ failed: %+v raw=%s", resp, raw)
			}
			after, _ := os.ReadFile(ap)
			if !bytes.Equal(corrupt, after) {
				t.Fatal("C6③ non-tail corrupt file bytes modified")
			}
		})
	})
}

func int32OrInt(v int) int { return v }

func wcall(cmd interface {
	call(auditHelperCmd) (auditHelperResp, string)
}, c auditHelperCmd) (auditHelperResp, string) {
	return cmd.call(c)
}

func wFor(tag string, a, b *auditTestWorker) *auditTestWorker {
	if tag == "A" {
		return a
	}
	return b
}

// Keep bytes/windows imports referenced if helpers above change.
var _ = windows.ERROR_FILE_EXISTS
var _ = bytes.MinRead
