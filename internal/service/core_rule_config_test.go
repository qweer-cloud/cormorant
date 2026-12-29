package service_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

// D：Rules==nil 默认 rule.All()（零值调用方完全不变）；非 nil 空切片为显式 0 条规则。
func TestCoreDServiceNilVsExplicitEmptyRules(t *testing.T) {
	t.Run("nil_rules_default_all", func(t *testing.T) {
		forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
			ctx := context.Background()
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			_, _ = s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: `{"password":"DefaultAllSecret99"}`}})
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			waitDone(t, s, dto.ID)
			d, _ := s.GetTask(ctx, dto.ID)
			fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
			if d.Status != domain.TaskStatusCompleted || len(fs) == 0 || d.TotalFindings != len(fs) {
				t.Fatalf("Rules=nil 默认全量规则应正常产出 Finding: status=%s rows=%d", d.Status, len(fs))
			}
			var snap struct {
				RuleCount int      `json:"rule_count"`
				RuleIDs   []string `json:"rule_ids"`
			}
			if err := json.Unmarshal([]byte(d.ConfigSnapshot), &snap); err != nil {
				t.Fatal(err)
			}
			if snap.RuleCount != len(rule.All()) || snap.RuleCount == 0 {
				t.Fatalf("Rules=nil 快照规则数应等于 rule.All()，实际 %d (want %d)", snap.RuleCount, len(rule.All()))
			}
			seen := map[string]bool{}
			for _, id := range snap.RuleIDs {
				if seen[id] {
					t.Errorf("config_snapshot rule_ids 重复: %s", id)
				}
				seen[id] = true
			}
			if snap.RuleCount != len(seen) || len(snap.RuleIDs) != len(seen) {
				t.Errorf("rule_count=%d rule_ids=%d 唯一数=%d 应一致", snap.RuleCount, len(snap.RuleIDs), len(seen))
			}
		})
	})

	t.Run("explicit_empty_rules_zero_matches", func(t *testing.T) {
		forEachBackend(t, service.Config{Rules: []*rule.Rule{}}, func(t *testing.T, s *service.Service) {
			ctx := context.Background()
			// 纯文本含密码与 JWT。
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			_, _ = s.AddInputs(ctx, dto.ID, []service.InputSpec{{
				Text: `{"password":"SecretPass12345","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}`,
			}})
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.Wait(ctx, dto.ID); err != nil {
				t.Fatalf("0 条规则扫描非空文本不应报错: %v", err)
			}
			d, _ := s.GetTask(ctx, dto.ID)
			fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
			if d.Status != domain.TaskStatusCompleted || !d.Status.IsTerminal() || d.FailReason != "" ||
				len(fs) != 0 || d.TotalFindings != 0 || d.TotalRawHits != 0 {
				t.Fatalf("显式 0 条规则应 completed 且 0 命中: status=%s fail=%q rows=%d TotalFindings=%d RawHits=%d",
					d.Status, d.FailReason, len(fs), d.TotalFindings, d.TotalRawHits)
			}
			var snap struct {
				RuleCount int `json:"rule_count"`
			}
			if err := json.Unmarshal([]byte(d.ConfigSnapshot), &snap); err != nil || snap.RuleCount != 0 {
				t.Fatalf("显式 0 规则快照 rule_count 应为 0: %s err=%v", d.ConfigSnapshot, err)
			}

			// JS 文件在 0 条规则下安全跳过（jsRule=nil 不触发 JS 分析、不 panic）。
			jsPath := filepath.Join(t.TempDir(), "app.js")
			if err := os.WriteFile(jsPath, []byte(`fetch("/api/internal/users"); const password="JsSecretPass123";`), 0o600); err != nil {
				t.Fatal(err)
			}
			dtoJS := mustCreate(t, s, service.CreateTaskRequest{InputPath: jsPath})
			if err := s.StartScan(ctx, dtoJS.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.Wait(ctx, dtoJS.ID); err != nil {
				t.Fatalf("0 条规则扫描 JS 文件不应报错: %v", err)
			}
			dj, _ := s.GetTask(ctx, dtoJS.ID)
			fsj, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dtoJS.ID})
			if dj.Status != domain.TaskStatusCompleted || len(fsj) != 0 || dj.TotalFindings != 0 {
				t.Fatalf("0 条规则扫描 JS 应 completed 0 命中: status=%s rows=%d TotalFindings=%d", dj.Status, len(fsj), dj.TotalFindings)
			}
		})
	})
}
