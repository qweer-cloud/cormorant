package domain_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
)

const (
	taskA = domain.TaskID("TASKAAAAAAAAAAAAAAAAAAAAAAAAA")
	taskB = domain.TaskID("TASKBBBBBBBBBBBBBBBBBBBBBBBBB")
)

func findingOpt(taskID domain.TaskID) domain.FindingOption {
	return domain.FindingOption{
		TaskID:           taskID,
		FingerprintID:    "a1b2c3d4e5f60718293a4b5c6d7e8f90",
		RuleID:           "hardcoded_cred",
		Category:         "凭据",
		Tier:             domain.TierB,
		MatchConfidence:  75,
		Severity:         domain.SeverityHigh,
		ValidationStatus: domain.ValidationUnverified,
		Value:            "S3cr3tPass!Raw",
	}
}

// 验收 6：Finding 的任务归属。
func TestFindingTaskOwnership(t *testing.T) {
	fa, err := domain.NewFinding(findingOpt(taskA))
	if err != nil {
		t.Fatal(err)
	}
	fb, err := domain.NewFinding(findingOpt(taskB))
	if err != nil {
		t.Fatal(err)
	}
	if fa.Record().TaskID != taskA {
		t.Errorf("Finding 必须归属创建时指定的任务: %s", fa.Record().TaskID)
	}
	if fb.Record().TaskID != taskB {
		t.Errorf("Finding 必须归属创建时指定的任务: %s", fb.Record().TaskID)
	}
	// 同指纹不同任务：互不影响（独立实体，不合并）
	if fa.Record().FingerprintID != fb.Record().FingerprintID {
		t.Fatal("测试前提：两 Finding 同指纹")
	}
	if fa.ID() == fb.ID() {
		t.Fatal("不同任务的 Finding 必须是独立实体（不同 id）")
	}
	if err := fa.SetStatus(domain.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if fb.Status() != domain.FindingOpen {
		t.Error("修改任务 A 的 Finding 不得影响任务 B 的 Finding")
	}
}

func TestFindingCreationValidation(t *testing.T) {
	mutate := func(f func(*domain.FindingOption)) domain.FindingOption {
		o := findingOpt(taskA)
		f(&o)
		return o
	}
	cases := []struct {
		name string
		opt  domain.FindingOption
	}{
		{"task_id 缺失", mutate(func(o *domain.FindingOption) { o.TaskID = "" })},
		{"fingerprint 缺失", mutate(func(o *domain.FindingOption) { o.FingerprintID = "" })},
		{"rule_id 缺失", mutate(func(o *domain.FindingOption) { o.RuleID = "" })},
		{"未知 tier", mutate(func(o *domain.FindingOption) { o.Tier = "D" })},
		{"confidence 越界-1", mutate(func(o *domain.FindingOption) { o.MatchConfidence = -1 })},
		{"confidence 越界101", mutate(func(o *domain.FindingOption) { o.MatchConfidence = 101 })},
		{"未知 severity", mutate(func(o *domain.FindingOption) { o.Severity = "urgent" })},
		{"未知 validation", mutate(func(o *domain.FindingOption) { o.ValidationStatus = "maybe" })},
		{"未知 status", mutate(func(o *domain.FindingOption) { o.Status = "closed" })},
		{"value_masked 缺失", mutate(func(o *domain.FindingOption) { o.Value = "" })},
	}
	for _, c := range cases {
		if _, err := domain.NewFinding(c.opt); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Errorf("%s: 期望 ErrInvalidArgument，实际 %v", c.name, err)
		}
	}
}

// 验收 9：Confidence / Severity / ValidationStatus 相互独立。
func TestFindingDimensionsIndependent(t *testing.T) {
	cases := []domain.FindingOption{
		{MatchConfidence: 5, Severity: domain.SeverityCritical, ValidationStatus: domain.ValidationUnverified},
		{MatchConfidence: 95, Severity: domain.SeverityInfo, ValidationStatus: domain.ValidationChecksumValid},
		{MatchConfidence: 50, Severity: domain.SeverityMedium, ValidationStatus: domain.ValidationVerifiedAuthorized},
		{MatchConfidence: 0, Severity: domain.SeverityLow, ValidationStatus: domain.ValidationFormatValid},
	}
	for i, o := range cases {
		base := findingOpt(taskA)
		base.MatchConfidence = o.MatchConfidence
		base.Severity = o.Severity
		base.ValidationStatus = o.ValidationStatus
		f, err := domain.NewFinding(base)
		if err != nil {
			t.Fatalf("case %d: 维度组合应合法（互不推导）: %v", i, err)
		}
		rec := f.Record()
		if rec.MatchConfidence != o.MatchConfidence {
			t.Errorf("case %d: confidence 被改写 %d → %d", i, o.MatchConfidence, rec.MatchConfidence)
		}
		if rec.Severity != o.Severity {
			t.Errorf("case %d: severity 被推导/改写 %s → %s", i, o.Severity, rec.Severity)
		}
		if rec.ValidationStatus != o.ValidationStatus {
			t.Errorf("case %d: validation 被改写 %s → %s", i, o.ValidationStatus, rec.ValidationStatus)
		}
	}
}

func TestFindingStatusTransitions(t *testing.T) {
	f, err := domain.NewFinding(findingOpt(taskA))
	if err != nil {
		t.Fatal(err)
	}
	if f.Status() != domain.FindingOpen {
		t.Errorf("默认 status = %s", f.Status())
	}
	// 合法取值间任意流转（人工处置语义）
	for _, s := range []domain.FindingStatus{
		domain.FindingConfirmed, domain.FindingFalsePositive,
		domain.FindingResolved, domain.FindingOpen,
	} {
		if err := f.SetStatus(s); err != nil {
			t.Errorf("→ %s: %v", s, err)
		}
	}
	// 同态空转拒绝
	if err := f.SetStatus(domain.FindingOpen); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Errorf("同态空转应拒绝: %v", err)
	}
	// 非法取值拒绝
	if err := f.SetStatus("closed"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("非法取值应拒绝: %v", err)
	}
}

// Finding 冻结约束：检测字段不可绕过 SetStatus 修改（字段全部不导出）。
func TestFindingFrozenFields(t *testing.T) {
	ft := reflect.TypeOf(domain.Finding{})
	if ft.NumField() == 0 {
		t.Fatal("Finding 应有字段")
	}
	for i := 0; i < ft.NumField(); i++ {
		if ft.Field(i).IsExported() {
			t.Errorf("Finding 字段 %s 必须不导出（创建后冻结，仅 status 可流转）", ft.Field(i).Name)
		}
	}
}

// Raw-First 数据契约：领域实体通过统一的 Value / Context 字段保存原始内容，
// 不再存在 ValueMasked / ContextMasked / RawValue 等用于区分原始值与掩码值的第二套字段。
func TestFindingRawFirstSingleValueFields(t *testing.T) {
	forbidden := []string{"Masked", "RawValue", "RawContext", "Sanitized", "Normalized"}
	for _, typ := range []reflect.Type{
		reflect.TypeOf(domain.Finding{}),
		reflect.TypeOf(domain.FindingRecord{}),
		reflect.TypeOf(domain.Evidence{}),
		reflect.TypeOf(domain.EvidenceRecord{}),
	} {
		foundPrimary := false
		for i := 0; i < typ.NumField(); i++ {
			name := typ.Field(i).Name
			if name == "Value" || name == "Context" || name == "value" || name == "context" {
				foundPrimary = true
			}
			for _, bad := range forbidden {
				if strings.Contains(name, bad) {
					t.Errorf("%s.%s 存在旧双值/脱敏专用字段", typ.Name(), name)
				}
			}
		}
		if !foundPrimary {
			t.Errorf("%s 必须包含统一原始值字段（Value 或 Context）", typ.Name())
		}
	}
}

// Meta 快照隔离：外部 map 改动不影响实体。
func TestFindingMetaIsolation(t *testing.T) {
	meta := map[string]string{"provider": "aliyun"}
	o := findingOpt(taskA)
	o.Meta = meta
	f, err := domain.NewFinding(o)
	if err != nil {
		t.Fatal(err)
	}
	meta["provider"] = "evil"
	if f.Record().Meta["provider"] != "aliyun" {
		t.Error("构造必须拷贝 meta，防止外部改写冻结字段")
	}
	rec := f.Record()
	rec.Meta["provider"] = "evil2"
	if f.Record().Meta["provider"] != "aliyun" {
		t.Error("Record 快照必须拷贝 meta")
	}
}

// B7：FromRecord 拒绝零值时间（与 New* 语义一致）。
func TestFindingFromRecordTimeValidation(t *testing.T) {
	f, err := domain.NewFinding(findingOpt(taskA))
	if err != nil {
		t.Fatal(err)
	}
	rec := f.Record()

	badFound := rec
	badFound.FoundAt = time.Time{}
	if _, err := domain.FindingFromRecord(badFound); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("缺 found_at 应拒绝: %v", err)
	}
	badCreated := rec
	badCreated.CreatedAt = time.Time{}
	if _, err := domain.FindingFromRecord(badCreated); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("缺 created_at 应拒绝: %v", err)
	}
}
