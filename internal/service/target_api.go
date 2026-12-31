package service

import (
	"context"
	"sort"
	"time"

	"cormorant/internal/domain"
)

// TargetSummary 一个目标分区的聚合视图（供 MCP list_targets/get_context）。
type TargetSummary struct {
	Name          string
	Note          string
	NoteUpdatedAt time.Time
	TaskCount     int
	FindingCount  int
	PendingCount  int // 注册表 verdict=pending 条数（待处理）
	LastTaskAt    time.Time
	LastTaskID    string
	Sessions      []string
}

// ListTargetSummaries 聚合全部目标（含 unassigned 暂存与只有备注的目标）。
// 条数经任务/发现/注册表查询聚合；单目标发现与待处理计数各封顶 5000 行读取，
// 超出时计数为下限（MCP 层会标注）。
func (s *Service) ListTargetSummaries(ctx context.Context) ([]TargetSummary, error) {
	tasks, err := s.ListTasks(ctx, domain.TaskFilter{Limit: 100000})
	if err != nil {
		return nil, err
	}
	byName := map[string]*TargetSummary{}
	get := func(name string) *TargetSummary {
		if name == "" {
			name = "unassigned"
		}
		ts, ok := byName[name]
		if !ok {
			ts = &TargetSummary{Name: name}
			byName[name] = ts
		}
		return ts
	}
	sessions := map[string]map[string]bool{}
	for _, t := range tasks {
		ts := get(t.Target)
		ts.TaskCount++
		if t.CreatedAt.After(ts.LastTaskAt) {
			ts.LastTaskAt = t.CreatedAt
			ts.LastTaskID = string(t.ID)
		}
		if t.SessionID != "" {
			if sessions[ts.Name] == nil {
				sessions[ts.Name] = map[string]bool{}
			}
			sessions[ts.Name][t.SessionID] = true
		}
	}
	// 备注登记的目标即使暂无任务也列出。
	_ = s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		recs, err := uow.Targets().List(ctx)
		if err != nil {
			return err
		}
		for _, r := range recs {
			ts := get(r.Name)
			ts.Note = r.Note
			ts.NoteUpdatedAt = r.UpdatedAt
		}
		return nil
	})
	out := make([]TargetSummary, 0, len(byName))
	for _, ts := range byName {
		for sid := range sessions[ts.Name] {
			ts.Sessions = append(ts.Sessions, sid)
		}
		sort.Strings(ts.Sessions)
		findings, ferr := s.ListFindings(ctx, domain.FindingFilter{Target: ts.Name, Limit: 5000})
		if ferr == nil {
			ts.FindingCount = len(findings)
		}
		pending, perr := s.ListRegistry(ctx, domain.RegistryFilter{
			Target: ts.Name, Verdicts: []domain.Verdict{domain.VerdictPending}, Limit: 5000,
		})
		if perr == nil {
			ts.PendingCount = len(pending)
		}
		out = append(out, *ts)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == "unassigned" {
			return false
		}
		if out[j].Name == "unassigned" {
			return true
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// SetTargetNote 保存目标进度备注（agent 重连后经 get_context 回显）。
func (s *Service) SetTargetNote(ctx context.Context, target, note string) error {
	return s.withTx(ctx, func(uow domain.UnitOfWork) error {
		return uow.Targets().Upsert(ctx, domain.TargetRecord{
			Name: target, Note: note, UpdatedAt: time.Now(),
		})
	})
}

// ClaimUnassigned 把 unassigned 暂存任务认领到 target，返回迁移条数。
func (s *Service) ClaimUnassigned(ctx context.Context, target string) (int, error) {
	n := 0
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		var err error
		n, err = uow.Tasks().RetargetUnassigned(ctx, target)
		return err
	})
	return n, err
}

// DedupKeysByFindings 批量查 finding→dedup_keys 映射（list_findings 互查用）。
func (s *Service) DedupKeysByFindings(ctx context.Context, ids []domain.FindingID) (map[domain.FindingID][]string, error) {
	out := map[domain.FindingID][]string{}
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		for _, id := range ids {
			keys, err := uow.Registry().KeysByFinding(ctx, id)
			if err != nil {
				return err
			}
			for _, k := range keys {
				out[id] = append(out[id], string(k))
			}
		}
		return nil
	})
	return out, err
}
