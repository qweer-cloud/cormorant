//go:build windows

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func auditTestCurSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func auditTestSetDirDACL(t *testing.T, dir, sddl string, protected bool) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("bad SDDL %s: %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var flags windows.SECURITY_INFORMATION = windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	if protected {
		flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo dir: %v", err)
	}
}

func auditTestDirProtectedOK(dir, curSID string) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("missing dir owner")
	}
	if owner.String() != curSID && owner.String() != "S-1-5-18" && owner.String() != "S-1-5-32-544" {
		return errors.New("dir owner not whitelisted")
	}
	ctrl, _, _ := sd.Control()
	if ctrl&windows.SE_DACL_PROTECTED == 0 || ctrl&windows.SE_DACL_PRESENT == 0 {
		return errors.New("dir DACL not protected")
	}
	dacl, _, _ := sd.DACL()
	if dacl == nil || dacl.AceCount != 2 {
		return errors.New("dir DACL must have 2 aces")
	}
	s := sd.String()
	if !strings.Contains(s, "(A;OICI;FA;;;SY)") || !strings.Contains(s, "(A;OICI;FA;;;"+curSID+")") {
		return fmt.Errorf("dir SDDL mismatch: %s", s)
	}
	return nil
}

func TestMCPAuditACLMatrix(t *testing.T) {
	curSID := auditTestCurSID(t)

	t.Run("D1", func(t *testing.T) {
		runCase := func(t *testing.T, protected bool) {
			base := t.TempDir()
			customDir := filepath.Join(base, "custom-audit")
			if err := os.Mkdir(customDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if protected {
				auditTestSetDirDACL(t, customDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")", true)
			} else {
				// Create inside a clean parent that only grants inheritable SY and curSID access,
				// so customDir inherits only whitelisted Allow ACEs while keeping inheritance enabled.
				if err := os.Remove(customDir); err != nil {
					t.Fatal(err)
				}
				parent := filepath.Join(base, "clean-parent")
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				auditTestSetDirDACL(t, parent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")", true)
				customDir = filepath.Join(parent, "custom-audit")
				if err := os.Mkdir(customDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			sdBefore, ownerBefore, err := auditTestSDAndOwner(customDir)
			if err != nil {
				t.Fatal(err)
			}
			ap := filepath.Join(customDir, "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, true)
			if err != nil {
				t.Fatalf("compliant custom dir rejected: %v", err)
			}
			defer s.Close()
			if err := s.AppendAndSync(auditTestRecord("d1-ev")); err != nil {
				t.Fatal(err)
			}
			sdAfter, ownerAfter, err := auditTestSDAndOwner(customDir)
			if err != nil {
				t.Fatal(err)
			}
			if sdBefore != sdAfter || ownerBefore != ownerAfter {
				t.Fatalf("D1 custom dir SD/Owner modified: before=%s after=%s", sdBefore, sdAfter)
			}
			if err := checkProtectedFileDACL(filepath.Join(customDir, ".audit.lock")); err != nil {
				t.Fatalf("lock DACL noncompliant: %v", err)
			}
			if err := checkProtectedFileDACL(ap); err != nil {
				t.Fatalf("active DACL noncompliant: %v", err)
			}
		}
		t.Run("protected-whitelist", func(t *testing.T) { runCase(t, true) })
		t.Run("unprotected-inheritance-whitelist", func(t *testing.T) { runCase(t, false) })
	})

	t.Run("D2", func(t *testing.T) {
		for _, tc := range []struct{ name, sddlSID string }{
			{"BU", "BU"}, {"WD", "WD"}, {"AU", "AU"},
			{"SID-Users", "S-1-5-32-545"}, {"SID-Everyone", "S-1-1-0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				customDir := filepath.Join(t.TempDir(), "bad-custom")
				if err := os.Mkdir(customDir, 0o700); err != nil {
					t.Fatal(err)
				}
				auditTestSetDirDACL(t, customDir,
					"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")(A;OICI;FA;;;"+tc.sddlSID+")", true)
				sdBefore, ownerBefore, _ := auditTestSDAndOwner(customDir)
				ap := filepath.Join(customDir, "mcp-audit.jsonl")
				s, err := newFileAuditSink(ap, 1<<20, 100, true)
				if err == nil {
					_ = s.Close()
					t.Fatal("D2 non-whitelist custom dir allowed")
				}
				sdAfter, ownerAfter, _ := auditTestSDAndOwner(customDir)
				if sdBefore != sdAfter || ownerBefore != ownerAfter {
					t.Fatal("D2 directory DACL/Owner was modified on rejection")
				}
				ents, _ := os.ReadDir(customDir)
				if len(ents) != 0 {
					t.Fatalf("D2 leftover files in rejected custom dir: %v", ents)
				}
			})
		}
	})

	t.Run("D3", func(t *testing.T) {
		root := t.TempDir()
		ap := filepath.Join(root, "newSub", "sub", "my.jsonl")
		s, err := newFileAuditSink(ap, 1<<20, 1, true)
		if err != nil {
			t.Fatalf("D3 create non-existent custom dir failed: %v", err)
		}
		if err := auditTestDirProtectedOK(filepath.Dir(ap), curSID); err != nil {
			t.Fatalf("D3 newly created dir DACL noncompliant: %v", err)
		}
		_ = s.Close()

		otherPath := filepath.Join(filepath.Dir(ap), "other-20260101T000000.000001.jsonl")
		otherBody := append(auditTestRecord("other-prefix"), '\n')
		if err := os.WriteFile(otherPath, otherBody, 0o600); err != nil {
			t.Fatal(err)
		}
		otherSDBefore, _, _ := auditTestSDAndOwner(otherPath)

		s2, err := newFileAuditSink(ap, 700, 1, true)
		if err != nil {
			t.Fatalf("D3 reopen failed: %v", err)
		}
		defer s2.Close()
		remCalls := []string{}
		origRem, origSet := s2.removeFn, s2.setFileDACLFn
		s2.removeFn = func(p string) error { remCalls = append(remCalls, p); return origRem(p) }
		s2.setFileDACLFn = func(p string) error { remCalls = append(remCalls, "set:"+p); return origSet(p) }
		for i := 0; i < 8; i++ {
			if err := s2.AppendAndSync(auditTestRecord(fmt.Sprintf("d3-%d", i))); err != nil {
				t.Fatalf("D3 append %d: %v", i, err)
			}
		}
		for _, entry := range remCalls {
			if strings.Contains(entry, otherPath) {
				t.Fatalf("other-* prefix file touched by ACL/cleanup: %s", entry)
			}
		}
		gotOther, _ := os.ReadFile(otherPath)
		otherSDAfter, _, _ := auditTestSDAndOwner(otherPath)
		if !bytes.Equal(gotOther, otherBody) || otherSDBefore != otherSDAfter {
			t.Fatal("other-* file content or DACL changed")
		}
		arch := auditTestListArchives(t, s2)
		if len(arch) == 0 || len(arch) > 1 {
			t.Fatalf("expected keepAuditFiles=1 retention on my-* archives, got %d", len(arch))
		}
		for _, a := range arch {
			if !strings.HasPrefix(filepath.Base(a), "my-") {
				t.Fatalf("wrong archive prefix: %s", a)
			}
		}
	})

	t.Run("D4", func(t *testing.T) {
		t.Run("loose-archive-tightened", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s0, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = s0.Close()
			arch := filepath.Join(dir, "mcp-audit-20260101T000000.000001.jsonl")
			body := append(auditTestRecord("d4-arch"), '\n')
			f, _ := os.OpenFile(arch, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			_, _ = f.Write(body)
			_ = f.Close()
			if err := auditTestSetSDDL(arch, "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-32-545)(A;;FA;;;"+curSID+")", windows.UNPROTECTED_DACL_SECURITY_INFORMATION); err != nil {
				t.Fatal(err)
			}
			if checkProtectedFileDACL(arch) == nil {
				t.Fatal("precondition failed: loose archive accepted as protected")
			}
			_, ownerBefore, _ := auditTestSDAndOwner(arch)
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatalf("D4① startup failed: %v", err)
			}
			defer s.Close()
			if err := checkProtectedFileDACL(arch); err != nil {
				t.Fatalf("D4① archive not tightened: %v", err)
			}
			_, ownerAfter, _ := auditTestSDAndOwner(arch)
			if ownerBefore != ownerAfter {
				t.Fatal("D4① owner changed")
			}
			if b, _ := os.ReadFile(arch); !bytes.Equal(b, body) {
				t.Fatal("D4① archive content changed")
			}
		})

		t.Run("junction-archive-rejected", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			extDir := t.TempDir()
			archLink := filepath.Join(dir, "mcp-audit-20260101T000000.000001.jsonl")
			auditTestMakeJunction(t, archLink, extDir)
			fiBefore, _ := os.Lstat(archLink)
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			if s, err := newFileAuditSink(ap, 1<<20, 100, false); err == nil {
				_ = s.Close()
				t.Fatal("D4② junction archive accepted at startup")
			}
			fiAfter, err := os.Lstat(archLink)
			if err != nil || !os.SameFile(fiBefore, fiAfter) {
				t.Fatal("junction archive was removed or replaced")
			}
		})

		t.Run("injected-setDACL-archive-fail", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s0, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = s0.Close()
			arch := filepath.Join(dir, "mcp-audit-20260101T000000.000001.jsonl")
			if err := os.WriteFile(arch, auditTestRecord("d4③"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := applyProtectedFileDACL(arch); err != nil {
				t.Fatal(err)
			}
			s := auditTestNewBare(ap, 1<<20, 100, false)
			origSet := s.setFileDACLFn
			s.setFileDACLFn = func(p string) error {
				if p == arch {
					return errAuditTestInjected
				}
				return origSet(p)
			}
			if err := s.initAndRecover(); err == nil {
				_ = s.Close()
				t.Fatal("D4③ startup succeeded despite archive DACL set failure")
			}
			if s.lockF != nil {
				t.Fatal("D4③ lockF not closed on failed startup")
			}
		})

		t.Run("non-whitelist-owner-or-verify-rejected", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			ap := filepath.Join(dir, "mcp-audit.jsonl")
			s0, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = s0.Close()
			arch := filepath.Join(dir, "mcp-audit-20260101T000000.000001.jsonl")
			if err := os.WriteFile(arch, auditTestRecord("d4④"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := applyProtectedFileDACL(arch); err != nil {
				t.Fatal(err)
			}
			sid545, _ := windows.StringToSid("S-1-5-32-545")
			ownerSetErr := windows.SetNamedSecurityInfo(arch, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid545, nil, nil, nil)
			if ownerSetErr == nil {
				_, ownerBefore, _ := auditTestSDAndOwner(arch)
				if s, err := newFileAuditSink(ap, 1<<20, 100, false); err == nil {
					_ = s.Close()
					t.Fatal("D4④ non-whitelist owner accepted after DACL rewrite")
				}
				_, ownerAfter, _ := auditTestSDAndOwner(arch)
				if ownerBefore != ownerAfter || ownerAfter != "S-1-5-32-545" {
					t.Fatalf("D4④ MCP changed Owner: before=%s after=%s", ownerBefore, ownerAfter)
				}
				// Restore owner for cleanup (best effort).
				u, _ := windows.GetCurrentProcessToken().GetTokenUser()
				_ = windows.SetNamedSecurityInfo(arch, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil)
			} else {
				t.Logf("OS denied direct non-whitelist Owner set (%v); exercising verify rejection path", ownerSetErr)
				s := auditTestNewBare(ap, 1<<20, 100, false)
				origVer := s.verifyFileDACLFn
				s.verifyFileDACLFn = func(p string) error {
					if p == arch {
						return errors.New("owner not in allowedOwnerSIDs")
					}
					return origVer(p)
				}
				if err := s.initAndRecover(); err == nil {
					_ = s.Close()
					t.Fatal("D4④ verify rejection not honored at startup")
				}
			}
		})
	})

	t.Run("D5", func(t *testing.T) {
		t.Run("null-dacl-custom-dir", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "null-dacl")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
				t.Fatalf("set NULL DACL failed: %v", err)
			}
			if err := checkCustomDirSecurity(dir); err == nil {
				t.Fatal("NULL DACL passed checkCustomDirSecurity")
			}
			if s, err := newFileAuditSink(filepath.Join(dir, "mcp-audit.jsonl"), 1<<20, 100, true); err == nil {
				_ = s.Close()
				t.Fatal("NULL DACL custom dir accepted at startup")
			}
			_ = applyProtectedDirDACL(dir)
		})

		t.Run("empty-dacl-custom-dir", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "empty-dacl")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			sd, err := windows.SecurityDescriptorFromString("D:P")
			if err != nil {
				t.Fatal(err)
			}
			dacl, _, _ := sd.DACL()
			if dacl == nil || dacl.AceCount != 0 {
				t.Fatalf("expected empty dacl, got %v", dacl)
			}
			if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
				t.Fatalf("set empty DACL: %v", err)
			}
			if err := checkCustomDirSecurity(dir); err == nil {
				t.Fatal("empty DACL passed checkCustomDirSecurity")
			}
			if s, err := newFileAuditSink(filepath.Join(dir, "mcp-audit.jsonl"), 1<<20, 100, true); err == nil {
				_ = s.Close()
				t.Fatal("empty DACL custom dir accepted at startup")
			}
			_ = applyProtectedDirDACL(dir)
		})

		t.Run("lock-path-directory", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			if err := os.MkdirAll(filepath.Join(dir, ".audit.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
			lockP := filepath.Join(dir, ".audit.lock")
			fiBefore, _ := os.Lstat(lockP)
			if s, err := newFileAuditSink(filepath.Join(dir, "mcp-audit.jsonl"), 1<<20, 100, false); err == nil {
				_ = s.Close()
				t.Fatal(".audit.lock directory accepted")
			}
			fiAfter, err := os.Lstat(lockP)
			if err != nil || !fiAfter.IsDir() || !os.SameFile(fiBefore, fiAfter) {
				t.Fatal(".audit.lock directory was replaced/removed")
			}
		})

		t.Run("lock-path-junction", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			lockP := filepath.Join(dir, ".audit.lock")
			target := t.TempDir()
			auditTestMakeJunction(t, lockP, target)
			fiBefore, _ := os.Lstat(lockP)
			if s, err := newFileAuditSink(filepath.Join(dir, "mcp-audit.jsonl"), 1<<20, 100, false); err == nil {
				_ = s.Close()
				t.Fatal(".audit.lock junction accepted")
			}
			fiAfter, err := os.Lstat(lockP)
			if err != nil || !os.SameFile(fiBefore, fiAfter) {
				t.Fatal(".audit.lock junction was replaced/removed")
			}
		})
	})

	t.Run("D6", func(t *testing.T) {
		root := t.TempDir()
		absRoot, _ := filepath.Abs(root)
		failReasonSecret := "FAIL_REASON_SECRET_DO_NOT_PERSIST"
		warnSecret := "WARNINGS_SECRET_DO_NOT_PERSIST"
		_ = failReasonSecret
		_ = warnSecret

		// Scenario sink 1: normal appends, rotations, retention cleanup, DACL re-harden and fault-injected rollback.
		s1, err := newFileAuditSink(filepath.Join(absRoot, "audit1", "mcp-audit.jsonl"), 1000, 3, false)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 14; i++ {
			rec := auditRecord{
				Ts: "2026-12-26T05:20:02.100Z", RequestID: fmt.Sprintf("d6-%d", i), Tool: "get_evidence",
				GrantedScope: "raw:evidence", Decision: "allow", TargetTaskID: "T1", TargetFindingID: "F1",
				TargetEvidenceID: fmt.Sprintf("d6-ev-%d", i), FieldsReturned: []string{"context", "req_url"},
				ItemCount: 1, ContextCharsReturned: 20, ContextTruncated: false, ErrorCode: "",
			}
			b, _ := json.Marshal(rec)
			if err := s1.AppendAndSync(b); err != nil {
				t.Fatal(err)
			}
		}
		origW := s1.writeFn
		s1.writeFn = func(f *os.File, b []byte) (int, error) {
			n, _ := f.Write(b[:5])
			return n, errAuditTestInjected
		}
		_ = s1.AppendAndSync(auditTestRecord("d6-failed-write"))
		s1.writeFn = origW
		_ = s1.Close()

		// Scenario sink 2: DACL failure on new 0-byte file cleanup + success.
		ap2 := filepath.Join(absRoot, "audit2", "mcp-audit.jsonl")
		s2, err := newFileAuditSink(ap2, 1<<20, 5, false)
		if err != nil {
			t.Fatal(err)
		}
		origSet := s2.setFileDACLFn
		s2.setFileDACLFn = func(p string) error { return errAuditTestInjected }
		_ = s2.AppendAndSync(auditTestRecord("d6-acl-fail"))
		s2.setFileDACLFn = origSet
		if err := s2.AppendAndSync(auditTestRecord("d6-final-ok")); err != nil {
			t.Fatal(err)
		}
		_ = s2.Close()

		// Collect all files and verify DACL, JSON parse and zero secret/path/error-text leakage.
		forbidden := []string{auditTestCanary, errAuditTestInjected.Error(), "FAIL_REASON_SECRET_DO_NOT_PERSIST", "WARNINGS_SECRET_DO_NOT_PERSIST", absRoot, filepath.ToSlash(absRoot)}
		allowedAuditDirs := map[string]bool{}
		err = filepath.WalkDir(absRoot, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			dir := filepath.Dir(p)
			name := filepath.Base(p)
			allowedAuditDirs[dir] = true
			if name != ".audit.lock" {
				// Must be active or strict archive name; no temporary replacement files.
				isArchive := strings.Contains(name, "-20") && regexp.MustCompile(`^.+-\d{8}T\d{6}\.\d{6}\..+$`).MatchString(name)
				if name != "mcp-audit.jsonl" && !isArchive {
					t.Errorf("unexpected temporary/replacement file in audit dir: %s", p)
				}
			}
			if err := checkProtectedFileDACL(p); err != nil {
				t.Errorf("file %s not protected DACL: %v", filepath.Base(p), err)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				t.Errorf("read %s: %v", p, err)
				return nil
			}
			if name == ".audit.lock" && len(b) != 0 {
				t.Errorf(".audit.lock content non-empty: %d", len(b))
			}
			if name != ".audit.lock" && len(b) > 0 {
				if b[len(b)-1] != '\n' {
					t.Errorf("audit file %s missing newline", p)
				}
				for _, ln := range bytes.Split(b[:len(b)-1], []byte{'\n'}) {
					m := map[string]any{}
					if err := json.Unmarshal(ln, &m); err != nil || m == nil {
						t.Errorf("non-parseable audit line in %s: %v", p, err)
					}
					if fr, ok := m["fields_returned"].([]any); ok {
						for _, f := range fr {
							if f == "fail_reason" {
								// fail_reason itself is a field name only when configured; D6 values must never appear.
								_ = f
							}
						}
					}
				}
			}
			for _, bad := range forbidden {
				if strings.Contains(string(b), bad) {
					t.Errorf("file %s leaked forbidden content %q", filepath.Base(p), bad)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for dir := range allowedAuditDirs {
			if err := auditTestDirProtectedOK(dir, curSID); err != nil {
				t.Errorf("audit dir %s DACL noncompliant: %v", dir, err)
			}
		}
	})

	t.Run("D11", func(t *testing.T) {
		t.Run("zero-byte-leftover-compliant-and-inherited", func(t *testing.T) {
			for _, sub := range []string{"compliant", "inherited"} {
				dir := filepath.Join(t.TempDir(), sub)
				_ = os.MkdirAll(dir, 0o700)
				ap := filepath.Join(dir, "mcp-audit.jsonl")
				f, err := os.OpenFile(ap, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				_ = f.Close()
				if sub == "compliant" {
					_ = applyProtectedFileDACL(ap)
				}
				s, err := newFileAuditSink(ap, 1<<20, 100, false)
				if err != nil {
					t.Fatalf("0-byte leftover startup failed (%s): %v", sub, err)
				}
				if err := s.AppendAndSync(auditTestRecord("d11-" + sub)); err != nil {
					t.Fatalf("0-byte leftover append failed (%s): %v", sub, err)
				}
				if err := checkProtectedFileDACL(ap); err != nil {
					t.Fatal(err)
				}
				if lines := auditTestParseFileLines(t, ap); len(lines) != 1 {
					t.Fatalf("expected 1 line got %d", len(lines))
				}
				_ = s.Close()
			}
		})

		t.Run("online-widened-auto-reset", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.AppendAndSync(auditTestRecord("d11-2-first")); err != nil {
				t.Fatal(err)
			}
			_, ownerBefore, _ := auditTestSDAndOwner(ap)
			if err := auditTestWidenFile(ap); err != nil {
				t.Fatal(err)
			}
			if checkProtectedFileDACL(ap) == nil {
				t.Fatal("widen did not loosen DACL")
			}
			if err := s.AppendAndSync(auditTestRecord("d11-2-second")); err != nil {
				t.Fatalf("online auto-reset append failed: %v", err)
			}
			if err := checkProtectedFileDACL(ap); err != nil {
				t.Fatalf("DACL not restored after online widen: %v", err)
			}
			_, ownerAfter, _ := auditTestSDAndOwner(ap)
			if ownerBefore != ownerAfter {
				t.Fatal("D11② Owner changed")
			}
			if lines := auditTestParseFileLines(t, ap); len(lines) != 2 {
				t.Fatalf("D11② expected 2 lines got %d", len(lines))
			}
		})

		t.Run("restore-fail-rejects", func(t *testing.T) {
			ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
			s, err := newFileAuditSink(ap, 1<<20, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.AppendAndSync(auditTestRecord("d11-3-seed")); err != nil {
				t.Fatal(err)
			}
			auditTestWidenFile(ap)
			before, _ := os.ReadFile(ap)
			origSet, origWr := s.setFileDACLFn, s.writeFn
			s.setFileDACLFn = func(string) error { return errAuditTestInjected }
			wrCalls := 0
			s.writeFn = func(f *os.File, b []byte) (int, error) { wrCalls++; return origWr(f, b) }
			err = s.AppendAndSync(auditTestRecordWithCanary("d11-3-new", auditTestCanary))
			auditTestCheckFailure(t, err, "acl", auditTestCanary)
			after, _ := os.ReadFile(ap)
			if wrCalls != 0 || !bytes.Equal(before, after) || s.poisoned {
				t.Fatalf("D11③ state bad wr=%d same=%v poison=%v", wrCalls, bytes.Equal(before, after), s.poisoned)
			}
			s.setFileDACLFn = origSet
			s.writeFn = origWr
			if err := s.AppendAndSync(auditTestRecord("d11-3-recovered")); err != nil {
				t.Fatalf("D11③ recovery failed: %v", err)
			}
		})
	})

	t.Run("D12", func(t *testing.T) {
		ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
		wa := auditTestStartWorker(t, ap, 64<<20, 100)
		wb := auditTestStartWorker(t, ap, 64<<20, 100)

		// ① New active setFileDACL fails, real removeFn cleans up 0-byte file; both A and B can recover.
		r1, raw1 := wa.call(auditHelperCmd{
			Op: "append", ID: "d12-1-fail", Token: "tok-d12-1-f", Fault: "new_dacl_fail",
			Line: string(auditTestLineToken("d12-1-fail", "tok-d12-1-f", auditTestCanary)),
		})
		if r1.OK || r1.Stage != "acl" || r1.Poisoned || r1.UnlockCalls != 1 || strings.Contains(raw1, auditTestCanary) {
			t.Fatalf("D12① bad result: %+v raw=%s", r1, raw1)
		}
		if _, err := os.Lstat(ap); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("D12① new active not removed: %v", err)
		}
		if ra, _ := wa.call(auditHelperCmd{Op: "append", ID: "d12-1-a-ok", Token: "tok-d12-1-ao", Line: string(auditTestLineToken("d12-1-a-ok", "tok-d12-1-ao", ""))}); !ra.OK {
			t.Fatalf("D12① A recovery failed: %+v", ra)
		}
		if rb, _ := wb.call(auditHelperCmd{Op: "append", ID: "d12-1-b-ok", Token: "tok-d12-1-bo", Line: string(auditTestLineToken("d12-1-b-ok", "tok-d12-1-bo", ""))}); !rb.OK {
			t.Fatalf("D12① B recovery failed: %+v", rb)
		}

		// ② setFileDACL fails AND removeFn fails -> A poisoned, leftover 0-byte file, healthy B reuses safely.
		if err := os.Remove(ap); err != nil {
			t.Fatal(err)
		}
		r2, raw2 := wa.call(auditHelperCmd{
			Op: "append", ID: "d12-2-fail", Token: "tok-d12-2-f", Fault: "new_dacl_fail_cleanup",
			Line: string(auditTestLineToken("d12-2-fail", "tok-d12-2-f", auditTestCanary)),
		})
		if r2.OK || r2.Stage != "acl" || !r2.Poisoned || r2.UnlockCalls != 1 || strings.Contains(raw2, auditTestCanary) {
			t.Fatalf("D12② bad A result: %+v", r2)
		}
		fiLeft, err := os.Lstat(ap)
		if err != nil || fiLeft.Size() != 0 {
			t.Fatalf("D12② expected leftover 0-byte active file: fi=%v err=%v", fiLeft, err)
		}
		rNext, rawNext := wa.call(auditHelperCmd{Op: "append", ID: "d12-2-a-poison", Token: "tok-d12-2-p", Line: string(auditTestLineToken("d12-2-a-poison", "tok-d12-2-p", auditTestCanary))})
		if rNext.OK || rNext.Stage != "tail" || rNext.WriteCalls != 0 || strings.Contains(rawNext, auditTestCanary) {
			t.Fatalf("D12② A not fail-closed after poison: %+v", rNext)
		}
		rb, rawB := wb.call(auditHelperCmd{Op: "append", ID: "d12-2-b-survives", Token: "tok-d12-2-b", Line: string(auditTestLineToken("d12-2-b-survives", "tok-d12-2-b", ""))})
		if !rb.OK {
			t.Fatalf("D12② healthy B could not use leftover 0-byte file: %+v raw=%s", rb, rawB)
		}
		lines2 := auditTestParseFileLines(t, ap)
		if len(lines2) != 1 || lines2[0]["target_evidence_id"] != "d12-2-b-survives" {
			t.Fatalf("D12② leftover empty file content wrong: %+v", lines2)
		}
		bAfter, _ := os.ReadFile(ap)
		if bytes.Contains(bAfter, []byte(auditTestCanary)) {
			t.Fatal("D12② secret from A poisoned file appeared on disk")
		}

		// ③ Pre-existing compliant 0-byte file written directly by B.
		if err := os.Remove(ap); err != nil {
			t.Fatal(err)
		}
		fZero, err := os.OpenFile(ap, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_ = fZero.Close()
		if err := applyProtectedFileDACL(ap); err != nil {
			t.Fatal(err)
		}
		rb3, _ := wb.call(auditHelperCmd{Op: "append", ID: "d12-3-b-first", Token: "tok-d12-3-b", Line: string(auditTestLineToken("d12-3-b-first", "tok-d12-3-b", ""))})
		if !rb3.OK {
			t.Fatalf("D12③ B append to compliant 0-byte failed: %+v", rb3)
		}
		lines3 := auditTestParseFileLines(t, ap)
		if len(lines3) != 1 || lines3[0]["target_evidence_id"] != "d12-3-b-first" {
			t.Fatalf("D12③ first line mismatch: %+v", lines3)
		}
		wa.closeGraceful()
		wb.closeGraceful()
	})

	t.Run("D13", func(t *testing.T) {
		ap := filepath.Join(t.TempDir(), "audit", "mcp-audit.jsonl")
		s, err := newFileAuditSink(ap, 900, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		type remRecord struct {
			path string
			size int64
		}
		var remRecords []remRecord
		moveTargets := []string{}
		moveSources := []string{}
		origRem, origMove := s.removeFn, s.moveNoReplaceFn
		s.removeFn = func(p string) error {
			sz := int64(-1)
			if fi, err := os.Lstat(p); err == nil {
				sz = fi.Size()
			}
			remRecords = append(remRecords, remRecord{path: p, size: sz})
			return origRem(p)
		}
		s.moveNoReplaceFn = func(o, n string) error {
			moveSources = append(moveSources, o)
			moveTargets = append(moveTargets, n)
			return origMove(o, n)
		}

		// Multiple normal appends + rotations -> retention cleanup invokes removeFn on old archives.
		for i := 0; i < 10; i++ {
			if err := s.AppendAndSync(auditTestRecord(fmt.Sprintf("d13-%d", i))); err != nil {
				t.Fatal(err)
			}
		}
		// Candidate conflict target-exists once (O_EXCL preemption) -> removeFn must not touch conflict candidate.
		// Disable retention during this sub-step so the later cleanup assertion is isolated from normal retention.
		s.keepAuditFiles = 1000
		conflictPaths := map[string]bool{}
		s.moveNoReplaceFn = func(o, n string) error {
			moveSources = append(moveSources, o)
			moveTargets = append(moveTargets, n)
			if len(conflictPaths) == 0 {
				f, err := os.OpenFile(n, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					t.Fatalf("preempt candidate: %v", err)
				}
				_, _ = f.Write([]byte("KEEP-CONFLICT\n"))
				_ = f.Close()
				conflictPaths[n] = true
			}
			return origMove(o, n)
		}
		if err := s.AppendAndSync(auditTestRecord("d13-after-preempt")); err != nil {
			t.Fatalf("D13 post-preempt append: %v", err)
		}

		// New-active DACL failure cleanup -> removeFn on 0-byte activePath.
		if err := os.Remove(ap); err != nil {
			t.Fatal(err)
		}
		origSet := s.setFileDACLFn
		s.setFileDACLFn = func(p string) error {
			if p == ap {
				return errAuditTestInjected
			}
			return origSet(p)
		}
		err = s.AppendAndSync(auditTestRecord("d13-acl-fail"))
		auditTestCheckFailure(t, err, "acl")
		s.setFileDACLFn = origSet

		if len(remRecords) == 0 {
			t.Fatal("D13 expected removeFn calls")
		}
		archiveRemovals := 0
		activeZeroCleanup := false
		for _, rr := range remRecords {
			if rr.path == s.lockPath || rr.path == s.lockPath+".tmp" {
				t.Fatalf("removeFn touched lock path: %s", rr.path)
			}
			if conflictPaths[rr.path] {
				t.Fatalf("removeFn touched candidate conflict archive: %s", rr.path)
			}
			if rr.path == s.activePath {
				if rr.size != 0 {
					t.Fatalf("removeFn touched non-empty active file (size=%d)", rr.size)
				}
				activeZeroCleanup = true
				continue
			}
			if !s.archiveRe.MatchString(filepath.Base(rr.path)) || filepath.Dir(rr.path) != s.auditDir {
				t.Fatalf("removeFn received out-of-scope path: %s", rr.path)
			}
			archiveRemovals++
		}
		if archiveRemovals == 0 || !activeZeroCleanup {
			t.Fatalf("D13 missing expected categories: archiveRemovals=%d activeZero=%v", archiveRemovals, activeZeroCleanup)
		}
		for i, src := range moveSources {
			if src != s.activePath || moveTargets[i] == s.lockPath || !s.archiveRe.MatchString(filepath.Base(moveTargets[i])) {
				t.Fatalf("moveNoReplaceFn bad src/dst: %s -> %s", src, moveTargets[i])
			}
		}

		// Confirm injected field names and numbering correspond exactly to §10.2 B.5(9).
		rt := reflect.TypeOf(fileAuditSink{})
		wantNames := []string{
			"openAppendFn", "openCreateExclusiveFn", "writeFn", "readAtFn", "syncFn", "truncateFn",
			"moveNoReplaceFn", "setFileDACLFn", "verifyFileDACLFn", "removeFn", "unlockFn",
		}
		gotNames := []string{}
		for i := 0; i < rt.NumField(); i++ {
			if rt.Field(i).Type.Kind() == reflect.Func {
				gotNames = append(gotNames, rt.Field(i).Name)
			}
		}
		if !reflect.DeepEqual(gotNames, wantNames) {
			t.Fatalf("injected field set mismatch: %v", gotNames)
		}
	})
}
