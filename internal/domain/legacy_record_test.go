package domain_test

import (
	"testing"
	"time"

	"cormorant/internal/domain"
)

// F2：旧库读取宽容、新写入严格。严格版 FromRecord 拒绝撕裂/旧枚举/假哈希，
// Legacy 版重建保留或规范化，不丢数据。
func TestLegacyRecordReconstruction(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	started := created
	finished := created.Add(time.Second)

	// completed + fail_reason：严格拒绝，legacy 原样保留展示。
	taskRec := domain.ScanTaskRecord{
		ID: "LEGACYTASK", Status: domain.TaskStatusCompleted,
		InputType: domain.InputTypeFile, CreatedAt: created,
		StartedAt: &started, FinishedAt: &finished,
		FailReason: "connect token=legacy", SchemaVersion: 1,
	}
	if _, err := domain.ScanTaskFromRecord(taskRec); err == nil {
		t.Error("严格版应拒绝 completed+fail_reason")
	}
	task, err := domain.ScanTaskFromLegacyRecord(taskRec)
	if err != nil {
		t.Fatalf("legacy 版应保留 completed+fail_reason: %v", err)
	}
	if task.Record().FailReason != "connect token=legacy" {
		t.Errorf("legacy fail_reason 应原样保留: %q", task.Record().FailReason)
	}

	// exposure_context 旧值：public 映射 public-response，未知映射为空。
	findingRec := domain.FindingRecord{
		ID: "F1", TaskID: "LEGACYTASK", FingerprintID: "FP1", RuleID: "cn_mobile",
		Tier: domain.TierA, MatchConfidence: 90, Severity: domain.SeverityHigh,
		ValidationStatus: domain.ValidationFormatValid,
		ExposureContext:  "public", Status: domain.FindingOpen,
		Value: "139****5678", FoundAt: created, CreatedAt: created,
	}
	if _, err := domain.FindingFromRecord(findingRec); err == nil {
		t.Error("严格版应拒绝未知 exposure_context public")
	}
	f, err := domain.FindingFromLegacyRecord(findingRec)
	if err != nil {
		t.Fatalf("legacy 版应映射 public: %v", err)
	}
	if f.Record().ExposureContext != domain.ExposurePublicResponse {
		t.Errorf("public 应映射为 public-response: %q", f.Record().ExposureContext)
	}
	findingRec.ExposureContext = "some-unknown-value"
	f2, err := domain.FindingFromLegacyRecord(findingRec)
	if err != nil {
		t.Fatalf("legacy 版未知 exposure 不应失败: %v", err)
	}
	if f2.Record().ExposureContext != "" {
		t.Errorf("未知 exposure 应映射为空（未知）: %q", f2.Record().ExposureContext)
	}

	// 旧 sha256 非 64 位：严格拒绝，legacy 原样保留。
	inputRec := domain.ScanInputRecord{
		ID: "IN1", TaskID: "LEGACYTASK", Path: "old.har", SHA256: "deadbeef",
	}
	if _, err := domain.ScanInputFromRecord(inputRec); err == nil {
		t.Error("严格版应拒绝非 64 位 sha256")
	}
	in, err := domain.ScanInputFromLegacyRecord(inputRec)
	if err != nil {
		t.Fatalf("legacy 版应保留旧 sha256: %v", err)
	}
	if in.Record().SHA256 != "deadbeef" {
		t.Errorf("legacy sha256 应原样保留: %q", in.Record().SHA256)
	}
}
