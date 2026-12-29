//go:build windows

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type auditHelperCmd struct {
	Op    string `json:"op"`
	ID    string `json:"id"`
	Token string `json:"token"`
	Line  string `json:"line"`
	Fault string `json:"fault"`
}

type auditHelperResp struct {
	Event           string `json:"event,omitempty"`
	OK              bool   `json:"ok"`
	Stage           string `json:"stage"`
	TargetID        string `json:"target_id,omitempty"`
	UnlockCalls     int    `json:"unlock_calls"`
	OpenAppendCalls int    `json:"open_append_calls"`
	WriteCalls      int    `json:"write_calls"`
	MoveCalls       int    `json:"move_calls"`
	TruncSameHandle bool   `json:"trunc_same_handle"`
	DurableCount    int    `json:"durable_count"`
	Poisoned        bool   `json:"poisoned"`
	PID             int    `json:"pid"`
	FirstLockFail   int64  `json:"first_lock_fail"`
	LockRetries     int64  `json:"lock_retries"`
}

func auditHelperEnvInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// TestMCPAuditSubprocessHelper 是 C 系列与 D12 跨进程测试的真实 OS 子进程入口。
func TestMCPAuditSubprocessHelper(t *testing.T) {
	if os.Getenv("MCP_AUDIT_HELPER") != "1" {
		return
	}
	role := os.Getenv("MCP_AUDIT_ROLE")
	switch role {
	case "lockhold":
		lockPath := os.Getenv("MCP_AUDIT_LOCK_PATH")
		holdMs := auditHelperEnvInt("MCP_AUDIT_HOLD_MS", 2600)
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper lock open failed")
			os.Exit(2)
		}
		if err := lockAuditHandle(f); err != nil {
			_ = f.Close()
			fmt.Fprintln(os.Stderr, "helper lock acquire failed")
			os.Exit(3)
		}
		if rf := os.Getenv("MCP_AUDIT_READY_FILE"); rf != "" {
			_ = os.WriteFile(rf, []byte("ready"), 0o600)
		}
		time.Sleep(time.Duration(holdMs) * time.Millisecond)
		_ = unlockAuditHandle(f)
		_ = f.Close()
		os.Exit(0)

	case "startup-try":
		ap := os.Getenv("MCP_AUDIT_ACTIVE")
		s, err := newFileAuditSink(ap, int64(auditHelperEnvInt("MCP_AUDIT_MAX", 1<<20)), auditHelperEnvInt("MCP_AUDIT_KEEP", 100), false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "audit startup rejected")
			os.Exit(4)
		}
		_ = s.Close()
		os.Exit(0)

	case "worker":
		ap := os.Getenv("MCP_AUDIT_ACTIVE")
		s, err := newFileAuditSink(ap, int64(auditHelperEnvInt("MCP_AUDIT_MAX", 1<<20)), auditHelperEnvInt("MCP_AUDIT_KEEP", 2000), false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "worker audit startup failed")
			os.Exit(4)
		}
		enc := json.NewEncoder(os.Stdout)
		dec := json.NewDecoder(os.Stdin)

		origOA, origW, origSy, origTr := s.openAppendFn, s.writeFn, s.syncFn, s.truncateFn
		origMove, origSet, origRem, origU := s.moveNoReplaceFn, s.setFileDACLFn, s.removeFn, s.unlockFn

		durableSet := map[string]bool{}
		pendingReqID := ""
		var curOpenF *os.File
		openAppendCalls, writeCalls, moveCalls, unlockCalls := 0, 0, 0, 0
		truncSame := false
		injectCloseAfterSyncOnce := false
		injectSyncFailOnce := false
		injectTailTruncateFail := false
		halfBlock := false
		failNewDACL := false
		failCleanupOnce := false
		cmdIDForWrite := ""

		s.openAppendFn = func(p string) (*os.File, error) {
			f, err := origOA(p)
			if err == nil && f != nil {
				openAppendCalls++
				curOpenF = f
			}
			return f, err
		}
		s.truncateFn = func(f *os.File, n int64) error {
			if injectTailTruncateFail {
				injectTailTruncateFail = false
				return errAuditTestInjected
			}
			err := origTr(f, n)
			if f == curOpenF && curOpenF != nil {
				truncSame = true
			}
			return err
		}
		s.moveNoReplaceFn = func(o, n string) error {
			moveCalls++
			return origMove(o, n)
		}
		s.setFileDACLFn = func(p string) error {
			if failNewDACL && p == s.activePath {
				return errAuditTestInjected
			}
			return origSet(p)
		}
		s.removeFn = func(p string) error {
			if failCleanupOnce {
				failCleanupOnce = false
				return errAuditTestInjected
			}
			return origRem(p)
		}
		s.writeFn = func(f *os.File, b []byte) (int, error) {
			writeCalls++
			if halfBlock {
				// Write a non-newline-terminated prefix and block until the driver kills this process.
				_, _ = f.Write(b[:20])
				_ = f.Sync()
				_ = enc.Encode(auditHelperResp{Event: "WROTE_HALF", PID: os.Getpid()})
				time.Sleep(10 * time.Minute)
				return 0, errors.New("unreachable after kill")
			}
			n, err := origW(f, b)
			if err == nil && n == len(b) {
				pendingReqID = cmdIDForWrite
			} else {
				pendingReqID = ""
			}
			return n, err
		}
		s.syncFn = func(f *os.File) error {
			if injectSyncFailOnce {
				injectSyncFailOnce = false
				return errAuditTestInjected
			}
			err := origSy(f)
			if err == nil && pendingReqID != "" {
				durableSet[pendingReqID] = true
				pendingReqID = ""
			}
			if err == nil && injectCloseAfterSyncOnce {
				injectCloseAfterSyncOnce = false
				_ = windows.CloseHandle(windows.Handle(f.Fd()))
			}
			return err
		}
		s.unlockFn = func(f *os.File) error {
			unlockCalls++
			return origU(f)
		}

		for {
			var cmd auditHelperCmd
			if err := dec.Decode(&cmd); err != nil {
				_ = s.Close()
				os.Exit(0)
			}
			openAppendCalls, writeCalls, moveCalls, unlockCalls = 0, 0, 0, 0
			curOpenF = nil
			truncSame = false
			pendingReqID = ""
			injectCloseAfterSyncOnce = false
			injectSyncFailOnce = false
			injectTailTruncateFail = false
			halfBlock = false
			failNewDACL = false
			failCleanupOnce = false
			cmdIDForWrite = cmd.Token
			if cmdIDForWrite == "" {
				cmdIDForWrite = cmd.ID
			}

			switch cmd.Fault {
			case "close":
				injectCloseAfterSyncOnce = true
			case "sync":
				injectSyncFailOnce = true
			case "halfblock":
				halfBlock = true
			case "tail_truncate", "rotate_tail_truncate_fail":
				injectTailTruncateFail = true
			case "new_dacl_fail":
				failNewDACL = true
			case "new_dacl_fail_cleanup":
				failNewDACL = true
				failCleanupOnce = true
			}

			resp := auditHelperResp{PID: os.Getpid(), DurableCount: len(durableSet)}
			switch cmd.Op {
			case "append":
				line := []byte(cmd.Line)
				if len(line) == 0 {
					line = auditTestRecord(cmd.ID)
				}
				err := s.AppendAndSync(line)
				resp.DurableCount = len(durableSet)
				resp.Poisoned = s.poisoned
				if err != nil {
					var ae *auditError
					if errors.As(err, &ae) && ae != nil {
						resp.Stage = ae.Stage
					} else {
						resp.Stage = "write"
					}
				} else {
					resp.OK = true
					resp.TargetID = cmd.ID
				}
				resp.UnlockCalls = unlockCalls
				resp.OpenAppendCalls = openAppendCalls
				resp.WriteCalls = writeCalls
				resp.MoveCalls = moveCalls
				resp.TruncSameHandle = truncSame
				fl, lr := s.AuditStats()
				resp.FirstLockFail, resp.LockRetries = fl, lr
				_ = enc.Encode(resp)

			case "rotate_direct":
				line := []byte(cmd.Line)
				if len(line) == 0 {
					line = auditTestRecord(cmd.ID)
				}
				fullLine := append(line, '\n')
				if len(line) > 0 && line[len(line)-1] == '\n' {
					fullLine = line
				}
				s.auditMu.Lock()
				if err := lockAuditHandle(s.lockF); err != nil {
					s.auditMu.Unlock()
					resp.Stage = "lock"
					resp.UnlockCalls = 0
					_ = enc.Encode(resp)
					continue
				}
				f, errO := s.openAppendFn(s.activePath)
				if errO != nil {
					_ = unlockAuditHandle(s.lockF)
					s.auditMu.Unlock()
					resp.Stage = "open"
					_ = enc.Encode(resp)
					continue
				}
				if cmd.Fault == "rotate_tail_ok" || cmd.Fault == "rotate_tail_truncate_fail" {
					if _, err := f.Seek(0, io.SeekEnd); err != nil {
						fmt.Fprintln(os.Stderr, "helper seek failed")
						os.Exit(8)
					}
					_, _ = f.Write([]byte(`{"unfinished_rotation_tail":`))
					_ = f.Sync()
				}
				err := s.rotateLocked(f, fullLine)
				resp.DurableCount = len(durableSet)
				resp.Poisoned = s.poisoned
				if err != nil {
					var ae *auditError
					if errors.As(err, &ae) && ae != nil {
						resp.Stage = ae.Stage
					} else {
						resp.Stage = "write"
					}
				} else {
					resp.OK = true
					resp.TargetID = cmd.ID
				}
				resp.UnlockCalls = unlockCalls
				resp.OpenAppendCalls = openAppendCalls
				resp.WriteCalls = writeCalls
				resp.MoveCalls = moveCalls
				resp.TruncSameHandle = truncSame
				_ = enc.Encode(resp)

			case "ping":
				resp.OK = true
				resp.UnlockCalls = 0
				_ = enc.Encode(resp)

			case "close":
				err := s.Close()
				fl, lr := s.AuditStats()
				fmt.Fprintf(os.Stderr, "audit_stats lock_first_fail=%d lock_retry=%d\n", fl, lr)
				resp.DurableCount = len(durableSet)
				resp.Poisoned = s.poisoned
				resp.FirstLockFail, resp.LockRetries = fl, lr
				if err == nil {
					resp.OK = true
				}
				_ = enc.Encode(resp)
				os.Exit(0)
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown helper role")
		os.Exit(9)
	}
}
