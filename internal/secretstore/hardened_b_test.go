package secretstore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// C-04：轮换全流程——新钥生效、旧钥退役并存、旧指纹经 Candidates 命中。
func TestRotateKeyFlow(t *testing.T) {
	withSecretDir(t)
	p1 := mustOpen(t)
	oldID := p1.KeyID()
	svc1, cur1, _, err := LoadFingerprintServiceWithIDs()
	if err != nil || cur1 != oldID {
		t.Fatalf("svc1 cur=%s err=%v", cur1, err)
	}
	oldFP, err := svc1.Compute("rule", "value-1")
	if err != nil {
		t.Fatal(err)
	}

	p2, err := RotateKey()
	if err != nil {
		t.Fatal(err)
	}
	if p2.KeyID() == oldID {
		t.Fatal("轮换后 key_id 应变化")
	}
	if got := p2.RetiredKeyIDs(); len(got) != 1 || got[0] != oldID {
		t.Fatalf("退役钥=%v want [%s]", got, oldID)
	}
	svc2, cur2, retired, err := LoadFingerprintServiceWithIDs()
	if err != nil || cur2 != p2.KeyID() || len(retired) != 1 {
		t.Fatalf("svc2 cur=%s retired=%v err=%v", cur2, retired, err)
	}
	cands, err := svc2.Candidates("rule", "value-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 || cands[0].Current != true || cands[1].Value != oldFP || cands[1].KeyID != oldID {
		t.Fatalf("candidates=%+v oldFP=%s", cands, oldFP)
	}
	// 重开稳定。
	p3 := mustOpen(t)
	if p3.KeyID() != p2.KeyID() {
		t.Fatal("重开 key_id 不稳定")
	}
}

// C-04：Begin 后 pending，普通 Open 拒绝；Abort 后恢复旧钥。
func TestRotationPendingAbort(t *testing.T) {
	withSecretDir(t)
	p1 := mustOpen(t)
	rot, err := BeginRotation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("pending 时 Open 应拒绝: %v", err)
	}
	oldID, newID, pending, err := PendingRotation()
	if err != nil || !pending || oldID != p1.KeyID() || newID == "" || newID == oldID {
		t.Fatalf("PendingRotation old=%s new=%s pending=%v err=%v", oldID, newID, pending, err)
	}
	if err := rot.Abort(); err != nil {
		t.Fatal(err)
	}
	p2 := mustOpen(t)
	if p2.KeyID() != p1.KeyID() {
		t.Fatal("Abort 后应仍为旧钥")
	}
}

// C-04：Begin 后经 CommitPendingRotation 收尾（模拟崩溃后恢复）。
func TestRotationPendingCommitRecovery(t *testing.T) {
	withSecretDir(t)
	p1 := mustOpen(t)
	if _, err := BeginRotation(); err != nil {
		t.Fatal(err)
	}
	p2, err := CommitPendingRotation()
	if err != nil {
		t.Fatal(err)
	}
	if p2.KeyID() == p1.KeyID() {
		t.Fatal("提交后应为新钥")
	}
	if got := p2.RetiredKeyIDs(); len(got) != 1 || got[0] != p1.KeyID() {
		t.Fatalf("退役=%v", got)
	}
}

// C-04：销毁退役钥后 Candidates 只剩当前钥；销毁当前钥拒绝。
func TestDestroyRetiredKey(t *testing.T) {
	withSecretDir(t)
	p1 := mustOpen(t)
	p2, err := RotateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := DestroyRetiredKey(p2.KeyID()); err == nil {
		t.Fatal("销毁当前钥应拒绝")
	}
	if err := DestroyRetiredKey(p1.KeyID()); err != nil {
		t.Fatal(err)
	}
	p3 := mustOpen(t)
	if len(p3.RetiredKeyIDs()) != 0 {
		t.Fatalf("退役钥未销毁: %v", p3.RetiredKeyIDs())
	}
	if err := DestroyRetiredKey(p1.KeyID()); err == nil {
		t.Fatal("重复销毁应报错")
	}
}

// C-16：账本严格语法——前缀宽松行/多 COMMIT/未知记录拒绝。
func TestLedgerStrictGrammar(t *testing.T) {
	dir := withSecretDir(t)
	p1 := mustOpen(t)
	ledger := filepath.Join(dir, ledgerFileName)
	orig, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(string) string{
		"prefix-loose": func(s string) string { return strings.Replace(s, "CORMSEC1-START", "CORMSEC1-STARTXYZ", 1) },
		"unknown":      func(s string) string { return s + "CORMSEC1-BOGUS\n" },
		"dup-commit": func(s string) string {
			for _, line := range strings.Split(s, "\n") {
				if strings.HasPrefix(line, "CORMSEC1-COMMIT") {
					return s + line + "\n"
				}
			}
			return s
		},
	} {
		if err := os.WriteFile(ledger, []byte(mutate(string(orig))), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(); err == nil {
			t.Errorf("%s: 篡改账本应拒绝打开", name)
		}
		if err := os.WriteFile(ledger, orig, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p2 := mustOpen(t)
	if p2.KeyID() != p1.KeyID() {
		t.Fatal("恢复账本后 key_id 应稳定")
	}
}

// C-16：崩溃残留 tmp 清理（密钥有效时）。
func TestStaleTmpCleanup(t *testing.T) {
	dir := withSecretDir(t)
	_ = mustOpen(t)
	for _, name := range []string{"secret.bin.tmp.0123456789abcdef01234567", "secret.ledger.tmp.0123456789abcdef01234567"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = mustOpen(t)
	for _, name := range []string{"secret.bin.tmp.0123456789abcdef01234567", "secret.ledger.tmp.0123456789abcdef01234567"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("残留 %s 未清理", name)
		}
	}
}

// C-17：POSIX 宽权限修复而非砖化。
func TestWidePermRepairPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows DACL 实机验证")
	}
	dir := withSecretDir(t)
	p1 := mustOpen(t)
	secret := filepath.Join(dir, secretFileName)
	if err := os.Chmod(secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p2 := mustOpen(t)
	if p2.KeyID() != p1.KeyID() {
		t.Fatal("宽权限修复后 key_id 应稳定")
	}
	fi, _ := os.Stat(secret)
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("secret 权限未修复: %o", fi.Mode().Perm())
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm()&0o077 != 0 {
		t.Fatalf("目录权限未修复: %o", di.Mode().Perm())
	}
}

// C-26：Provider 格式化不泄钥；Close 后 Secret 失败。
func TestProviderRedactionAndClose(t *testing.T) {
	withSecretDir(t)
	p := mustOpen(t)
	key, err := p.Secret()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{p.String(), p.GoString()} {
		if strings.Contains(s, string(key)) {
			t.Fatal("格式化泄钥")
		}
	}
	p.Close()
	if _, err := p.Secret(); err == nil {
		t.Fatal("Close 后 Secret 应失败")
	}
}
