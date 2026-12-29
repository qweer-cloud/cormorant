package sqlite_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// writeJunk 写入非 SQLite 内容，用于损坏库测试。
func writeJunk(path string) error {
	return os.WriteFile(path, []byte("this is not a sqlite database at all!!!!"), 0o600)
}

func openStore(t *testing.T) *sqlite.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cormorant.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		// Windows 下 WAL 旁路文件可能仍被占用，尽力清理避免 TempDir 报错。
		_ = os.Remove(path)
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	})
	return s
}

func begin(t *testing.T, s *sqlite.Store) domain.UnitOfWork {
	t.Helper()
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// 确保连接归还，避免 Windows 文件占用导致 TempDir 清理失败。
	t.Cleanup(func() {
		_ = u.Rollback()
	})
	return u
}

func mustTask(t *testing.T, name string) *domain.ScanTask {
	t.Helper()
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name:           name,
		InputType:      domain.InputTypeFile,
		InputPath:      "C:/tmp/" + name,
		EngineVersion:  "v0.3.0",
		RuleSetVersion: "v1",
		SchemaVersion:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return task
}

func mustFP(t *testing.T, v domain.FingerprintValue, rule string, taskID domain.TaskID) *domain.Fingerprint {
	t.Helper()
	fp, err := domain.NewFingerprint(v, rule, 1, time.Now(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func seedFP(t *testing.T, u domain.UnitOfWork, v domain.FingerprintValue, rule string, taskID domain.TaskID) {
	t.Helper()
	if err := u.Fingerprints().Upsert(context.Background(), mustFP(t, v, rule, taskID)); err != nil {
		t.Fatal(err)
	}
}

func mustFinding(t *testing.T, taskID domain.TaskID, fp domain.FingerprintValue, rule string) *domain.Finding {
	t.Helper()
	f, err := domain.NewFinding(domain.FindingOption{
		TaskID:           taskID,
		FingerprintID:    fp,
		RuleID:           rule,
		Category:         "secret",
		Tier:             domain.TierA,
		MatchConfidence:  90,
		Severity:         domain.SeverityHigh,
		ValidationStatus: domain.ValidationChecksumValid,
		ExposureContext:  domain.ExposurePublicResponse,
		Value:            "abc***xyz",
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mustEvidence(t *testing.T, f *domain.Finding) *domain.Evidence {
	t.Helper()
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		Part:    domain.PartText,
		Context: "ctx***",
		RuleID:  f.Record().RuleID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func mustInput(t *testing.T, taskID domain.TaskID) *domain.ScanInput {
	t.Helper()
	in, err := domain.NewScanInput(taskID, domain.ScanInputOption{
		Path:      "a.har",
		SHA256:    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		ChunkKind: domain.ChunkHAREntry,
	})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

var assetSeq atomic.Int64

func mustAsset(t *testing.T) *domain.Asset {
	t.Helper()
	a, err := domain.NewAsset(domain.AssetOption{
		Type:                 domain.AssetHost,
		NormalizedIdentifier: fmt.Sprintf("api-%d.example.com", assetSeq.Add(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mustRel(t *testing.T, fromK domain.EntityKind, fromID string, toK domain.EntityKind, toID string, ev domain.EvidenceID) *domain.Relationship {
	t.Helper()
	rel, err := domain.NewRelationship(domain.RelationshipOption{
		FromKind: fromK, FromID: fromID,
		ToKind: toK, ToID: toID,
		Rel:         domain.RelFoundIn,
		EvidenceRef: ev,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

func mustAudit(t *testing.T, action domain.AuditAction) *domain.AuditEvent {
	t.Helper()
	e, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor:  domain.ActorCLI,
		Action: action,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func countAudit(t *testing.T, u domain.UnitOfWork, action domain.AuditAction) int {
	t.Helper()
	list, err := u.Audit().List(context.Background(), domain.AuditFilter{Actions: []domain.AuditAction{action}})
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// setupDeleteFixture 一套完整的可删任务数据。
type deleteFixture struct {
	task  *domain.ScanTask
	in    *domain.ScanInput
	f     *domain.Finding
	ev    *domain.Evidence
	rel   *domain.Relationship
	fp    *domain.Fingerprint
	asset *domain.Asset
}

func setupDeleteFixture(t *testing.T, u domain.UnitOfWork) *deleteFixture {
	t.Helper()
	ctx := context.Background()
	task := mustTask(t, "victim")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	in := mustInput(t, task.ID())
	if err := u.Inputs().Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	seedFP(t, u, "fpfix", "r", task.ID())
	f := mustFinding(t, task.ID(), "fpfix", "r")
	if err := u.Findings().Create(ctx, f); err != nil {
		t.Fatal(err)
	}
	ev := mustEvidence(t, f)
	if err := u.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}
	as := mustAsset(t)
	if err := u.Assets().Create(ctx, as); err != nil {
		t.Fatal(err)
	}
	rel := mustRel(t, domain.EntityFinding, string(f.ID()), domain.EntityAsset, string(as.ID()), ev.ID())
	if err := u.Relationships().Create(ctx, rel); err != nil {
		t.Fatal(err)
	}
	fp, err := u.Fingerprints().Get(ctx, domain.FingerprintValue("fpfix"))
	if err != nil {
		t.Fatal(err)
	}
	return &deleteFixture{task: task, in: in, f: f, ev: ev, rel: rel, fp: fp, asset: as}
}

func assertFixtureIntact(t *testing.T, u domain.UnitOfWork, fx *deleteFixture) {
	t.Helper()
	ctx := context.Background()
	if _, err := u.Tasks().Get(ctx, fx.task.ID()); err != nil {
		t.Errorf("task 应保留: %v", err)
	}
	if _, err := u.Inputs().Get(ctx, fx.in.ID()); err != nil {
		t.Errorf("input 应保留: %v", err)
	}
	if _, err := u.Findings().Get(ctx, fx.f.ID()); err != nil {
		t.Errorf("finding 应保留: %v", err)
	}
	if _, err := u.Evidence().Get(ctx, fx.ev.ID()); err != nil {
		t.Errorf("evidence 应保留: %v", err)
	}
	if _, err := u.Relationships().Get(ctx, fx.rel.ID()); err != nil {
		t.Errorf("relationship 应保留: %v", err)
	}
	got, err := u.Fingerprints().Get(ctx, fx.fp.Value())
	if err != nil {
		t.Errorf("fingerprint 行应保留: %v", err)
	} else if got.Record().FirstTaskID != fx.task.ID() {
		t.Errorf("指纹 first_task_id 不应被改动: %q", got.Record().FirstTaskID)
	}
	if n := countAudit(t, u, domain.AuditRelationshipPurged); n != 0 {
		t.Errorf("不得写 relationship.purged 审计，实际 %d", n)
	}
	if n := countAudit(t, u, domain.AuditTaskRemoved); n != 0 {
		t.Errorf("不得写 task.removed 审计，实际 %d", n)
	}
}
