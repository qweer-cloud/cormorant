package memory_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

func newStore() *memory.Store { return memory.New() }

func begin(t *testing.T, s *memory.Store) domain.UnitOfWork {
	t.Helper()
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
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

func mustFP(t *testing.T, v domain.FingerprintValue, rule string, taskID domain.TaskID) *domain.Fingerprint {
	t.Helper()
	fp, err := domain.NewFingerprint(v, rule, 1, time.Now(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// seedFP 预置 Fingerprint（Finding 创建的前置条件，F1 引用完整性）。
func seedFP(t *testing.T, u domain.UnitOfWork, v domain.FingerprintValue, rule string, taskID domain.TaskID) {
	t.Helper()
	if err := u.Fingerprints().Upsert(context.Background(), mustFP(t, v, rule, taskID)); err != nil {
		t.Fatal(err)
	}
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

func countAudit(t *testing.T, u domain.UnitOfWork, action domain.AuditAction) int {
	t.Helper()
	list, err := u.Audit().List(context.Background(), domain.AuditFilter{Actions: []domain.AuditAction{action}})
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}
