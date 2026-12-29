package domain_test

import (
	"errors"
	"testing"
	"time"

	"cormorant/internal/domain"
)

// ---- B1：引用类型隔离（构造器 / Record / FromRecord 三向）----

// ValueEnc：构造器传入切片被外部改写，不得影响实体。
func TestFindingValueEncConstructorIsolation(t *testing.T) {
	enc := []byte{1, 2, 3, 4}
	o := findingOpt(taskA)
	o.ValueEnc = enc
	f, err := domain.NewFinding(o)
	if err != nil {
		t.Fatal(err)
	}
	enc[0] = 99 // 外部改写
	got := f.Record().ValueEnc
	if got == nil || got[0] != 1 {
		t.Errorf("构造器必须复制 ValueEnc 底层数组，实体被外部改写: %v", got)
	}
}

// ValueEnc：Record 返回切片被改写，不得影响实体。
func TestFindingValueEncRecordIsolation(t *testing.T) {
	o := findingOpt(taskA)
	o.ValueEnc = []byte{1, 2, 3}
	f, err := domain.NewFinding(o)
	if err != nil {
		t.Fatal(err)
	}
	rec := f.Record()
	rec.ValueEnc[0] = 99
	again := f.Record()
	if again.ValueEnc[0] != 1 {
		t.Errorf("Record 返回切片必须隔离，实体被改写: %v", again.ValueEnc)
	}
}

// ValueEnc：FromRecord 输入被改写，不得影响恢复的实体；实体 Record 也不得回写输入。
func TestFindingValueEncFromRecordIsolation(t *testing.T) {
	enc := []byte{7, 8, 9}
	rec := findingOpt(taskA)
	f0, _ := domain.NewFinding(rec)
	r := f0.Record()
	r.ValueEnc = enc

	f, err := domain.FindingFromRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	enc[0] = 99 // 改写 FromRecord 的输入
	if got := f.Record().ValueEnc; got[0] != 7 {
		t.Errorf("FromRecord 必须复制 ValueEnc，实体被输入改写: %v", got)
	}
	out := f.Record()
	out.ValueEnc[1] = 99
	if enc[1] != 8 {
		t.Error("实体 Record 不得回写输入切片")
	}
}

// Evidence：EntryIndex/ByteOffset 构造器指针隔离。
func TestEvidencePointerConstructorIsolation(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	idx, off := 5, int64(100)
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		Part: domain.PartText, EntryIndex: &idx, ByteOffset: &off,
	})
	if err != nil {
		t.Fatal(err)
	}
	idx = 99
	off = 999
	rec := ev.Record()
	if rec.EntryIndex == nil || *rec.EntryIndex != 5 {
		t.Errorf("EntryIndex 必须复制指向值: %v", rec.EntryIndex)
	}
	if rec.ByteOffset == nil || *rec.ByteOffset != 100 {
		t.Errorf("ByteOffset 必须复制指向值: %v", rec.ByteOffset)
	}
}

// Evidence：Record 返回指针解引用改写，不得影响实体。
func TestEvidencePointerRecordIsolation(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	idx := 5
	ev, _ := domain.NewEvidence(f, domain.EvidenceOption{Part: domain.PartText, EntryIndex: &idx})
	rec := ev.Record()
	*rec.EntryIndex = 99
	again := ev.Record()
	if *again.EntryIndex != 5 {
		t.Errorf("Record 指针必须隔离，实体被改写: %v", *again.EntryIndex)
	}
}

// Evidence：FromRecord 输入指针改写，不得影响恢复的实体。
func TestEvidencePointerFromRecordIsolation(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	off := int64(3)
	ev, _ := domain.NewEvidence(f, domain.EvidenceOption{Part: domain.PartText, ByteOffset: &off})
	r := ev.Record()
	r2, err := domain.EvidenceFromRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	*r.ByteOffset = 999 // 改写输入
	if got := r2.Record(); *got.ByteOffset != 3 {
		t.Errorf("FromRecord 必须复制指针: %v", *got.ByteOffset)
	}
}

// ScanInput：SizeBytes/EntryIndex 双向隔离。
func TestScanInputPointerIsolation(t *testing.T) {
	size, idx := int64(42), 3
	in, err := domain.NewScanInput(taskA, domain.ScanInputOption{
		Path: "a.txt", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", SizeBytes: &size, EntryIndex: &idx,
	})
	if err != nil {
		t.Fatal(err)
	}
	size, idx = 999, 99
	rec := in.Record()
	if *rec.SizeBytes != 42 || *rec.EntryIndex != 3 {
		t.Errorf("构造器必须复制指针: %+v", rec)
	}
	*rec.SizeBytes = 111
	again := in.Record()
	if *again.SizeBytes != 42 {
		t.Error("Record 指针必须隔离")
	}
	restored, err := domain.ScanInputFromRecord(in.Record())
	if err != nil {
		t.Fatal(err)
	}
	*in.Record().SizeBytes = 555
	if got := restored.Record(); *got.SizeBytes != 42 {
		t.Error("FromRecord 必须复制指针")
	}
}

// Asset：Confidence 指针双向隔离。
func TestAssetConfidencePointerIsolation(t *testing.T) {
	c := 80
	a, err := domain.NewAsset(domain.AssetOption{
		Type: domain.AssetHost, NormalizedIdentifier: "h.example.com", Confidence: &c,
	})
	if err != nil {
		t.Fatal(err)
	}
	c = 10
	if got := a.Record().Confidence; got == nil || *got != 80 {
		t.Errorf("构造器必须复制 Confidence: %v", got)
	}
	rec := a.Record()
	*rec.Confidence = 5
	if again := a.Record(); *again.Confidence != 80 {
		t.Error("Record 指针必须隔离")
	}
	restored, err := domain.AssetFromRecord(a.Record())
	if err != nil {
		t.Fatal(err)
	}
	*a.Record().Confidence = 7
	if got := restored.Record().Confidence; *got != 80 {
		t.Error("FromRecord 必须复制 Confidence")
	}
}

// ScanTask：Record 返回时间指针隔离。
func TestScanTaskTimePointerIsolation(t *testing.T) {
	task := mustTask(t)
	_ = task.Start()
	_ = task.Complete()
	rec := task.Record()
	if rec.StartedAt != nil {
		*rec.StartedAt = time.Unix(0, 0)
	}
	*rec.FinishedAt = time.Unix(0, 0)
	again := task.Record()
	if again.StartedAt.Before(again.CreatedAt) {
		t.Error("Record 时间指针必须隔离（startedAt 被改写）")
	}
	if again.FinishedAt.Before(*again.StartedAt) {
		t.Error("Record 时间指针必须隔离（finishedAt 被改写）")
	}
}

// AuditEvent：Detail map 输入/输出隔离（全实体引用类型覆盖）。
func TestAuditEventDetailIsolationFull(t *testing.T) {
	d := map[string]string{"count": "3"}
	ev, _ := domain.NewAuditEvent(domain.AuditEventOption{
		Actor: domain.ActorCLI, Action: domain.AuditTaskRemoved, Detail: d,
	})
	d["count"] = "mutated-input"
	rec := ev.Record()
	rec.Detail["count"] = "mutated-output"
	if got := ev.Record().Detail["count"]; got != "3" {
		t.Errorf("Detail 双向隔离失败: %q", got)
	}
}

// B7：ScanInput 负数定位/大小拒绝（New* 与 FromRecord 一致）。
func TestScanInputNegativeValidation(t *testing.T) {
	negSize, negIdx := int64(-1), -2
	if _, err := domain.NewScanInput(taskA, domain.ScanInputOption{
		Path: "a", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", SizeBytes: &negSize,
	}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("NewScanInput 负 size 应拒绝: %v", err)
	}
	if _, err := domain.NewScanInput(taskA, domain.ScanInputOption{
		Path: "a", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", EntryIndex: &negIdx,
	}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("NewScanInput 负 entry_index 应拒绝: %v", err)
	}
	in, _ := domain.NewScanInput(taskA, domain.ScanInputOption{Path: "a", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})
	rec := in.Record()
	bad := rec
	n := int64(-3)
	bad.SizeBytes = &n
	if _, err := domain.ScanInputFromRecord(bad); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("FromRecord 负 size 应拒绝: %v", err)
	}
}
