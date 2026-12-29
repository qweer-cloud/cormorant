package domain_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"cormorant/internal/domain"
)

func newFindingForEvidence(t *testing.T, taskID domain.TaskID) *domain.Finding {
	t.Helper()
	o := findingOpt(taskID)
	f, err := domain.NewFinding(o)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// 验收 7：Evidence 的任务与 Finding 关联一致性。
func TestEvidenceOwnershipConsistency(t *testing.T) {
	fA := newFindingForEvidence(t, taskA)
	fB := newFindingForEvidence(t, taskB)

	ev, err := domain.NewEvidence(fA, domain.EvidenceOption{
		Part: domain.PartRespBody,
		Line: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := ev.Record()
	if rec.FindingID != fA.ID() {
		t.Errorf("finding_id 必须绑定所属 Finding: %s", rec.FindingID)
	}
	if rec.TaskID != taskA {
		t.Errorf("task_id 必须与 Finding 同任务（复合外键语义）: %s", rec.TaskID)
	}
	if !ev.BelongsTo(fA) {
		t.Error("BelongsTo(fA) 应为 true")
	}
	if ev.BelongsTo(fB) {
		t.Error("证据不得跨任务归属")
	}
	if ev.BelongsTo(nil) {
		t.Error("BelongsTo(nil) 应为 false")
	}
}

func TestEvidenceRequiresFinding(t *testing.T) {
	if _, err := domain.NewEvidence(nil, domain.EvidenceOption{}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("无 Finding 不得创建 Evidence: %v", err)
	}
}

func TestEvidenceValidation(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	if _, err := domain.NewEvidence(f, domain.EvidenceOption{Part: "weird"}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("未知 part 应拒绝: %v", err)
	}
}

// 验收 8：Evidence 不可变约束。
// 1) 字段全部不导出——外部代码无法直接改写；
// 2) 类型不暴露任何修改方法（Set*/Update*/Save*）。
func TestEvidenceImmutable(t *testing.T) {
	et := reflect.TypeOf(domain.Evidence{})
	for i := 0; i < et.NumField(); i++ {
		if et.Field(i).IsExported() {
			t.Errorf("Evidence 字段 %s 必须不导出（创建后完全不可变）", et.Field(i).Name)
		}
	}
	for i := 0; i < et.NumMethod(); i++ {
		m := et.Method(i).Name
		if strings.HasPrefix(m, "Set") || strings.HasPrefix(m, "Update") || strings.HasPrefix(m, "Save") {
			t.Errorf("Evidence 不得暴露修改方法 %s", m)
		}
	}
	// 行为面：Record 快照稳定，两次读取逐字段一致（B8：字段级值比较，
	// 不用结构体 ==——含指针字段时 == 比较的是地址而非指向值）
	f := newFindingForEvidence(t, taskA)
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		Part:    domain.PartText,
		Context: "password = \"S3cretP@ss\"",
		RuleID:  "hardcoded_cred",
	})
	if err != nil {
		t.Fatal(err)
	}
	r1 := ev.Record()
	r2 := ev.Record()
	if !evidenceRecordEqual(r1, r2) {
		t.Errorf("Evidence 快照必须稳定:\n%+v\n%+v", r1, r2)
	}
}

// evidenceRecordEqual 逐字段比较（指针比较指向值）。
func evidenceRecordEqual(a, b domain.EvidenceRecord) bool {
	if a.ID != b.ID || a.FindingID != b.FindingID || a.TaskID != b.TaskID ||
		a.InputID != b.InputID || a.SourceSHA256 != b.SourceSHA256 ||
		a.ReqMethod != b.ReqMethod || a.ReqURL != b.ReqURL ||
		a.RespStatus != b.RespStatus || a.MimeType != b.MimeType ||
		a.Part != b.Part || a.JSONPath != b.JSONPath ||
		a.Line != b.Line || a.Column != b.Column ||
		a.Context != b.Context || a.RuleID != b.RuleID ||
		!a.FoundAt.Equal(b.FoundAt) {
		return false
	}
	if (a.EntryIndex == nil) != (b.EntryIndex == nil) {
		return false
	}
	if a.EntryIndex != nil && *a.EntryIndex != *b.EntryIndex {
		return false
	}
	if (a.ByteOffset == nil) != (b.ByteOffset == nil) {
		return false
	}
	if a.ByteOffset != nil && *a.ByteOffset != *b.ByteOffset {
		return false
	}
	return true
}

// B7：定位字段负数拒绝（New* 与 FromRecord 一致）。
func TestEvidenceLocatorValidation(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	negIdx, negOff, negLine := -1, int64(-2), -3
	if _, err := domain.NewEvidence(f, domain.EvidenceOption{EntryIndex: &negIdx}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("NewEvidence 负 entry_index 应拒绝: %v", err)
	}
	if _, err := domain.NewEvidence(f, domain.EvidenceOption{ByteOffset: &negOff}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("NewEvidence 负 byte_offset 应拒绝: %v", err)
	}
	if _, err := domain.NewEvidence(f, domain.EvidenceOption{Line: negLine}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("NewEvidence 负 line 应拒绝: %v", err)
	}
	good, _ := domain.NewEvidence(f, domain.EvidenceOption{Part: domain.PartText, Line: 1, Column: 2})
	rec := good.Record()
	bad := rec
	bad.Line = -1
	if _, err := domain.EvidenceFromRecord(bad); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("FromRecord 负 line 应拒绝: %v", err)
	}
	bad2 := rec
	idx := -5
	bad2.EntryIndex = &idx
	if _, err := domain.EvidenceFromRecord(bad2); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("FromRecord 负 entry_index 应拒绝: %v", err)
	}
}

func TestEvidenceRecordRoundTrip(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	entry := 3
	off := int64(128)
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		InputID:      "INPUTAAAAAAAAAAAAAAAAAAAAAAAA",
		SourceSHA256: "deadbeef",
		EntryIndex:   &entry,
		ReqMethod:    "GET",
		ReqURL:       "https://api.example.com/user",
		RespStatus:   200,
		MimeType:     "application/json",
		Part:         domain.PartRespBody,
		JSONPath:     "$.data.phone",
		Line:         9,
		Column:       4,
		ByteOffset:   &off,
		Context:      "phone: \"138****8000\"",
		RuleID:       "cn_mobile",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := ev.Record()
	restored, err := domain.EvidenceFromRecord(rec)
	if err != nil {
		t.Fatalf("FromRecord: %v", err)
	}
	got := restored.Record()
	if got.ID != rec.ID || got.FindingID != rec.FindingID || got.TaskID != rec.TaskID ||
		got.JSONPath != rec.JSONPath || got.Line != rec.Line || got.ByteOffset == nil || *got.ByteOffset != off {
		t.Errorf("往返不一致:\n got %+v\nwant %+v", got, rec)
	}

	bad := rec
	bad.FindingID = ""
	if _, err := domain.EvidenceFromRecord(bad); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("缺 finding_id 应拒绝")
	}
	bad2 := rec
	bad2.TaskID = ""
	if _, err := domain.EvidenceFromRecord(bad2); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("缺 task_id 应拒绝")
	}
}
