package sqlite_test

import (
	"context"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

// S2 回归（Store 行为层）：Prune/过滤边界与双后端排序一致性。
// 时间列均为定宽 UTC 文本，字典序 == 时间序；与 memory（真时间比较）必须一致。

func mustAuditAt(t *testing.T, action domain.AuditAction, at time.Time) *domain.AuditEvent {
	t.Helper()
	e, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor:  domain.ActorCLI,
		Action: action,
		At:     at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mustFindingAt(t *testing.T, taskID domain.TaskID, fp domain.FingerprintValue, rule string, at time.Time) *domain.Finding {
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
		FoundAt:          at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestSQLiteAuditPruneTimeBoundary Prune 截止时间边界（严格 <，混合精度时间戳）。
func TestSQLiteAuditPruneTimeBoundary(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))

	cutoff := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC) // 整秒截止
	before := cutoff.Add(-time.Nanosecond)                   // .999999999（前 1ns）
	exact := cutoff                                          // 整秒（等于截止）
	after := cutoff.Add(time.Nanosecond)                     // .000000001（后 1ns）

	eBefore := mustAuditAt(t, domain.AuditTaskCreated, before)
	eExact := mustAuditAt(t, domain.AuditTaskCreated, exact)
	eAfter := mustAuditAt(t, domain.AuditTaskCreated, after)
	for _, e := range []*domain.AuditEvent{eAfter, eBefore, eExact} { // 乱序插入
		if err := u.Audit().Create(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	n, err := u.Audit().Prune(ctx, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("Prune 应只删 cutoff 之前 1 条，实际 %d", n)
	}
	list, err := u.Audit().List(ctx, domain.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("应剩 2 条，实际 %d", len(list))
	}
	for _, e := range list {
		if e.ID() == eBefore.ID() {
			t.Error("cutoff 之前 1ns 的事件必须被 Prune")
		}
	}

	// 过滤边界与 memory 语义一致：After 含等于、Before 不含等于。
	afterFilter := cutoff
	ls, err := u.Audit().List(ctx, domain.AuditFilter{After: &afterFilter})
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 { // exact + after
		t.Errorf("After=cutoff 应含等于边界共 2 条，实际 %d", len(ls))
	}
	ls, err = u.Audit().List(ctx, domain.AuditFilter{Before: &afterFilter})
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 0 { // exact 不含、after 不含
		t.Errorf("Before=cutoff 应不含等于边界共 0 条，实际 %d", len(ls))
	}
}

// TestTimeOrderingMatchesMemoryStore 混合精度时间戳乱序写入，
// SQLite（字典序）与 Memory（时间序）List 结果必须一致（含同刻 ID 决胜）。
func TestTimeOrderingMatchesMemoryStore(t *testing.T) {
	ctx := context.Background()
	ss := openStore(t)
	ms := memory.New()

	base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	ats := []time.Time{
		base.Add(2 * time.Second),               // 整秒
		base.Add(1500 * time.Millisecond),       // .5
		base.Add(time.Second + time.Nanosecond), // .000000001
		base.Add(2 * time.Second),               // 与第一条同刻（ID 决胜）
		base.Add(1999999999 * time.Nanosecond),  // .999999999
		base.Add(1500 * time.Millisecond),       // 与 .5 同刻（ID 决胜）
	}

	var audits []*domain.AuditEvent
	for _, at := range ats {
		audits = append(audits, mustAuditAt(t, domain.AuditTaskStatusChanged, at))
	}
	// 同一批实体对象写入两个后端（ID 相同，排序可逐项对照）。
	for _, s := range []domain.Store{ss, ms} {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range audits {
			if err := u.Audit().Create(ctx, e); err != nil {
				t.Fatal(err)
			}
		}
		if err := u.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// 各自短事务读取（不跨阶段持有事务，避免单写者阻塞）。
	listAuditIDs := func(s domain.Store) []domain.AuditEventID {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Rollback()
		list, err := u.Audit().List(ctx, domain.AuditFilter{})
		if err != nil {
			t.Fatal(err)
		}
		out := make([]domain.AuditEventID, 0, len(list))
		for _, e := range list {
			out = append(out, e.ID())
		}
		return out
	}
	idS, idM := listAuditIDs(ss), listAuditIDs(ms)
	if len(idS) != len(audits) || len(idM) != len(audits) {
		t.Fatalf("条数不一致: sqlite=%d memory=%d want=%d", len(idS), len(idM), len(audits))
	}
	for i := range idS {
		if idS[i] != idM[i] {
			t.Fatalf("第 %d 项排序不一致: sqlite=%s memory=%s", i, idS[i], idM[i])
		}
	}
	// 与真时间序独立对照（oracle）：At ASC, ID ASC。
	uO, err := ss.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	listO, err := uO.Audit().List(ctx, domain.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	_ = uO.Rollback()
	for i := 1; i < len(listO); i++ {
		pi, ci := listO[i-1].Record(), listO[i].Record()
		if pi.At.After(ci.At) {
			t.Errorf("时间序错误: %v 出现在 %v 之前", pi.At, ci.At)
		}
		if pi.At.Equal(ci.At) && pi.ID > ci.ID {
			t.Errorf("同刻 ID 决胜顺序错误: %s > %s", pi.ID, ci.ID)
		}
	}

	// Finding（found_at）同样对照。
	task := mustTask(t, "ord")
	fpV := domain.FingerprintValue("fp-ord")
	finds := []*domain.Finding{
		mustFindingAt(t, task.ID(), fpV, "r", base.Add(500*time.Millisecond)),
		mustFindingAt(t, task.ID(), fpV, "r", base),
		mustFindingAt(t, task.ID(), fpV, "r", base.Add(time.Second+time.Nanosecond)),
		mustFindingAt(t, task.ID(), fpV, "r", base.Add(500*time.Millisecond)),
	}
	for _, s := range []domain.Store{ss, ms} {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Tasks().Create(ctx, task); err != nil {
			t.Fatal(err)
		}
		seedFP(t, u, fpV, "r", task.ID())
		for _, f := range finds {
			if err := u.Findings().Create(ctx, f); err != nil {
				t.Fatal(err)
			}
		}
		if err := u.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	listFindingIDs := func(s domain.Store) []domain.FindingID {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Rollback()
		list, err := u.Findings().List(ctx, domain.FindingFilter{TaskID: task.ID()})
		if err != nil {
			t.Fatal(err)
		}
		out := make([]domain.FindingID, 0, len(list))
		for _, f := range list {
			out = append(out, f.ID())
		}
		return out
	}
	fidS, fidM := listFindingIDs(ss), listFindingIDs(ms)
	if len(fidS) != len(finds) || len(fidM) != len(finds) {
		t.Fatalf("finding 条数不一致: sqlite=%d memory=%d want=%d", len(fidS), len(fidM), len(finds))
	}
	for i := range fidS {
		if fidS[i] != fidM[i] {
			t.Fatalf("finding 第 %d 项排序不一致: sqlite=%s memory=%s", i, fidS[i], fidM[i])
		}
	}
}
