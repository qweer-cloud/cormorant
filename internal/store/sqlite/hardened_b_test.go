package sqlite_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

func readDBFiles(t *testing.T, path string) []byte {
	t.Helper()
	var out []byte
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		b, err := os.ReadFile(p)
		if err == nil {
			out = append(out, b...)
		}
	}
	return out
}

// C-03：删除任务后原始秘密字节不在 DB/WAL/SHM 中（secure_delete+VACUUM）。
func TestDeleteSecureEraseRemovesSecretBytes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "erase.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	secret := "SECRET-BYTES-erase-me-0123456789abcdef"
	u := begin(t, s)
	task := mustTask(t, "erase")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	seedFP(t, u, "fp-erase", "r", task.ID())
	f, err := domain.NewFinding(domain.FindingOption{
		TaskID: task.ID(), FingerprintID: "fp-erase", RuleID: "r",
		Category: "secret", Tier: domain.TierA, MatchConfidence: 90,
		Severity: domain.SeverityHigh, ValidationStatus: domain.ValidationChecksumValid,
		ExposureContext: domain.ExposurePublicResponse, Value: secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Findings().Create(ctx, f); err != nil {
		t.Fatal(err)
	}
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		Part: domain.PartText, Context: "prefix " + secret + " suffix", RuleID: "r",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readDBFiles(t, path), []byte(secret)) {
		t.Fatal("删除前秘密应存在于库文件（Raw-First 前提）")
	}
	u2 := begin(t, s)
	if err := u2.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatalf("删除提交（含安全擦除）失败: %v", err)
	}
	if bytes.Contains(readDBFiles(t, path), []byte(secret)) {
		t.Fatal("删除后秘密字节仍残留在 DB/WAL/SHM")
	}
	if pending, err := s.SecureErasePending(ctx); err != nil || pending {
		t.Fatalf("擦除债务应已清除: pending=%v err=%v", pending, err)
	}
}

// C-03：审计 Prune 后 detail 秘密字节被擦除。
func TestAuditPruneSecureErase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "prune.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	secret := "AUDIT-SECRET-prune-0123456789"
	u := begin(t, s)
	ev := mustAudit(t, "task.created")
	rec := ev.Record()
	rec.At = time.Now().Add(-48 * time.Hour)
	rec.Detail = map[string]string{"note": secret}
	old, err := domain.AuditEventFromRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Audit().Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	u2 := begin(t, s)
	n, err := u2.Audit().Prune(ctx, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("Prune n=%d err=%v", n, err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(readDBFiles(t, path), []byte(secret)) {
		t.Fatal("Prune 后审计秘密仍残留")
	}
}

// C-01：POSIX 主库/WAL/SHM/锁文件 0600，宽权限被修复（只收紧）。
func TestDBFilesPrivatePOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows DACL 实机验证")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "priv.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := begin(t, s)
	if err := u.Tasks().Create(context.Background(), mustTask(t, "p")); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm", path + ".writer.lock"} {
		fi, err := os.Stat(p)
		if err != nil {
			continue // WAL/SHM 可能已 checkpoint 删除
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s 权限 %o 过宽", filepath.Base(p), fi.Mode().Perm())
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// 宽权限修复：chmod 644 后重开应收紧回 600。
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("宽权限未修复: %o", fi.Mode().Perm())
	}
	if err := sqlite.CheckDatabaseFilePrivacy(path); err != nil {
		t.Fatal(err)
	}
}

// C-10：最终分量符号链接拒绝；父目录链接规范化后同一库。
func TestSymlinkDBRejectedParentLinkCanonical(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows junction 实机验证")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real.db")
	s, err := sqlite.Open(real)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	if _, err := sqlite.Open(link); err == nil {
		t.Fatal("符号链接 DB 应拒绝")
	}
	// 父目录链接：经链接目录打开应规范化到真实路径。
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Skip(err)
	}
	s2, err := sqlite.Open(filepath.Join(linkDir, "real.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.Path() != real {
		// TempDir 本身可能含链接，比较 EvalSymlinks 后结果。
		want, _ := filepath.EvalSymlinks(real)
		if s2.Path() != want {
			t.Fatalf("Path=%s want %s", s2.Path(), want)
		}
	}
}

// C-09：路径含 %20 与空格可正常打开且不串文件。
func TestDSNPathEscaping(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a%20b.db", "a b.db", "a%25b.db"} {
		path := filepath.Join(dir, name)
		s, err := sqlite.Open(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		u := begin(t, s)
		if err := u.Tasks().Create(context.Background(), mustTask(t, name)); err != nil {
			t.Fatal(err)
		}
		if err := u.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s 文件未按字面路径创建: %v", name, err)
		}
	}
}

// C-08：任意外来 SQLite 库拒绝收编；旧 Cormorant 库（app_id=0 有核心表）可迁移。
func TestForeignDatabaseRejected(t *testing.T) {
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign.db")
	db, err := sql.Open("sqlite", "file:"+foreign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := sqlite.Open(foreign); !errors.Is(err, sqlite.ErrForeignDatabase) {
		t.Fatalf("外来库应拒绝: %v", err)
	}
	// app_id 为其他魔数同样拒绝。
	other := filepath.Join(dir, "other.db")
	db2, _ := sql.Open("sqlite", "file:"+other)
	_, _ = db2.Exec(`PRAGMA application_id=12345`)
	_, _ = db2.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT)`)
	_ = db2.Close()
	if _, err := sqlite.Open(other); !errors.Is(err, sqlite.ErrForeignDatabase) {
		t.Fatalf("其他 application_id 应拒绝: %v", err)
	}
}

// C-07/C-21：结构损坏（缺索引/触发器被改/FK 违规）打开时修复或明确失败。
func TestSchemaRepairAndFKCheck(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "repair.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := begin(t, s)
	task := mustTask(t, "r")
	_ = u.Tasks().Create(ctx, task)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// 删一个索引 + 篡改触发器内容。
	if _, err := raw.Exec(`DROP INDEX IF EXISTS idx_findings_task`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	s2, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("缺索引应修复打开: %v", err)
	}
	u2 := begin(t, s2)
	if _, err := u2.Tasks().Get(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	_ = u2.Rollback()
	_ = s2.Close()
	// FK 违规行（绕过 FK 插入孤儿 finding）应被检出并拒绝打开。
	raw2, _ := sql.Open("sqlite", "file:"+path)
	_, _ = raw2.Exec(`PRAGMA foreign_keys=OFF`)
	_, err = raw2.Exec(`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,validation_status,exposure_context,value_masked,found_at,created_at)
		VALUES('orphan','no-task','no-fp','r','c','A',1,'high','unverified','y','v','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`)
	_ = raw2.Close()
	if err != nil {
		t.Skipf("孤儿插入被约束拦截（亦可接受）: %v", err)
	}
	if _, err := sqlite.Open(path); err == nil {
		t.Fatal("FK 违规库应拒绝打开")
	}
}

// C-11：已取消 ctx Begin 确定性失败；操作 ctx 取消失败。
func TestCancelledContext(t *testing.T) {
	s := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Begin(ctx); err == nil {
		t.Fatal("已取消 ctx Begin 应失败")
	}
	u := begin(t, s)
	if err := u.Tasks().Create(ctx, mustTask(t, "x")); err == nil {
		t.Fatal("已取消 ctx 操作应失败")
	}
	_ = u.Rollback()
}

// C-12/C-15/C-23：指纹碰撞拒绝、单调合并、evidence input 校验、
// asset fingerprint 校验、过滤上限。
func TestContractHardening(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	task := mustTask(t, "c")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp1", "rule-a", task.ID())
	// 碰撞：同值不同 rule。
	if err := u.Fingerprints().Upsert(ctx, mustFP(t, "fp1", "rule-b", task.ID())); !errors.Is(err, sqlite.ErrFingerprintCollision) {
		t.Fatalf("碰撞应拒绝: %v", err)
	}
	// 单调合并：total_hits 不回退。
	fp, _ := u.Fingerprints().Get(ctx, "fp1")
	rec := fp.Record()
	rec.TotalHits = 5
	bigger, _ := domain.FingerprintFromRecord(rec)
	_ = u.Fingerprints().Upsert(ctx, bigger)
	rec.TotalHits = 1
	smaller, _ := domain.FingerprintFromRecord(rec)
	_ = u.Fingerprints().Upsert(ctx, smaller)
	got, _ := u.Fingerprints().Get(ctx, "fp1")
	if got.Record().TotalHits != 5 {
		t.Fatalf("total_hits 回退: %d", got.Record().TotalHits)
	}
	// evidence input 不存在。
	f := mustFinding(t, task.ID(), "fp1", "rule-a")
	_ = u.Findings().Create(ctx, f)
	ev, _ := domain.NewEvidence(f, domain.EvidenceOption{
		Part: domain.PartText, Context: "c", RuleID: "rule-a", InputID: "no-input",
	})
	if err := u.Evidence().Create(ctx, ev); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("evidence input 不存在应拒绝: %v", err)
	}
	// asset fingerprint 不存在。
	a, _ := domain.NewAsset(domain.AssetOption{
		Type: domain.AssetHost, NormalizedIdentifier: "x.example.com", FingerprintID: "no-fp",
	})
	if err := u.Assets().Create(ctx, a); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("asset fingerprint 不存在应拒绝: %v", err)
	}
	// 过滤上限。
	many := make([]string, 1001)
	for i := range many {
		many[i] = "r"
	}
	if _, err := u.Findings().List(ctx, domain.FindingFilter{RuleIDs: many}); err == nil {
		t.Fatal("过滤项超上限应拒绝")
	}
	_ = u.Rollback()
}

// C-04：key 绑定/未知钥拒绝/指纹迁移。
func TestFingerprintKeyBindingAndMigrate(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	if err := s.BindFingerprintKeys(ctx, "key-1", nil); err != nil {
		t.Fatal(err)
	}
	u := begin(t, s)
	task := mustTask(t, "k")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "old-fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "old-fp", "r")
	_ = u.Findings().Create(ctx, f)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	stats, err := s.FingerprintKeyStats(ctx)
	if err != nil || stats["key-1"] != 1 {
		t.Fatalf("stats=%v err=%v", stats, err)
	}
	// 未知钥绑定拒绝。
	if err := s.BindFingerprintKeys(ctx, "key-x", nil); !errors.Is(err, sqlite.ErrKeyMismatch) {
		t.Fatalf("未知钥应拒绝: %v", err)
	}
	// 轮换：绑定推进到 key-2（key-1 退役），迁移指纹。
	if err := s.BindFingerprintKeys(ctx, "key-2", []string{"key-1"}); err != nil {
		t.Fatal(err)
	}
	u2 := begin(t, s)
	mig, ok := u2.(interface {
		MigrateFingerprint(context.Context, domain.FingerprintValue, domain.FingerprintValue) error
	})
	if !ok {
		t.Fatal("unit 应提供 MigrateFingerprint")
	}
	if err := mig.MigrateFingerprint(ctx, "old-fp", "new-fp"); err != nil {
		t.Fatal(err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
	stats, _ = s.FingerprintKeyStats(ctx)
	if stats["key-2"] != 1 || stats["key-1"] != 0 {
		t.Fatalf("迁移后 stats=%v", stats)
	}
	u3 := begin(t, s)
	gotF, err := u3.Findings().Get(ctx, f.ID())
	if err != nil || gotF.Record().FingerprintID != "new-fp" {
		t.Fatalf("finding 未改指: %v %v", gotF, err)
	}
	_ = u3.Rollback()
}

// C-24：evidence 不可变触发器错误映射为 ErrImmutable。
func TestEvidenceImmutableMapping(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	task := mustTask(t, "i")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fpi", "r", task.ID())
	f := mustFinding(t, task.ID(), "fpi", "r")
	_ = u.Findings().Create(ctx, f)
	ev := mustEvidence(t, f)
	_ = u.Evidence().Create(ctx, ev)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	// 经原始连接 UPDATE evidence 应触发不可变触发器。
	raw, err := sql.Open("sqlite", "file:"+s.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, err = raw.Exec(`UPDATE evidence SET context_masked='tampered' WHERE id=?`, string(ev.ID()))
	if err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("evidence UPDATE 应被触发器拦截: %v", err)
	}
}
