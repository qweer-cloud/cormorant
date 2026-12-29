package app_test

import (
	"context"
	"path/filepath"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
)

func coreAppFP(t *testing.T) *fingerprint.Service {
	t.Helper()
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(i + 13)
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// D：app.Open 对 Rules=nil 保持全量默认（GUI/MCP 零值兼容），对非 nil 空切片执行 0 条规则。
func TestCoreAppOpenNilVsExplicitEmptyRules(t *testing.T) {
	t.Run("nil_rules_default_all", func(t *testing.T) {
		dir := t.TempDir()
		rt, err := app.Open(app.Options{DBPath: filepath.Join(dir, "default.db"), Fingerprint: coreAppFP(t)})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		res, err := rt.RunScan(context.Background(), app.ScanRequest{
			Name:  "nil-rules",
			Texts: []app.TextInput{{Path: "<text>", Text: `{"password":"AppDefaultPass123"}`}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Detail.Status != domain.TaskStatusCompleted || len(res.Report.Findings) == 0 {
			t.Fatalf("Rules=nil 默认应全量扫描并命中凭据: status=%s findings=%d", res.Detail.Status, len(res.Report.Findings))
		}
		// 与 MCP 传 rule.All() 的结果数一致。
		rtAll, err := app.Open(app.Options{DBPath: filepath.Join(dir, "all.db"), Fingerprint: coreAppFP(t), Rules: rule.All()})
		if err != nil {
			t.Fatal(err)
		}
		defer rtAll.Close()
		resAll, err := rtAll.RunScan(context.Background(), app.ScanRequest{
			Name:  "all-rules",
			Texts: []app.TextInput{{Path: "<text>", Text: `{"password":"AppDefaultPass123"}`}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(resAll.Report.Findings) != len(res.Report.Findings) {
			t.Fatalf("Rules=nil 与显式 rule.All() 结果数应一致: %d vs %d", len(res.Report.Findings), len(resAll.Report.Findings))
		}
	})

	t.Run("explicit_empty_rules_zero_findings", func(t *testing.T) {
		rt, err := app.Open(app.Options{
			DBPath:      filepath.Join(t.TempDir(), "empty.db"),
			Fingerprint: coreAppFP(t),
			Rules:       []*rule.Rule{},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		res, err := rt.RunScan(context.Background(), app.ScanRequest{
			Name:  "empty-rules",
			Texts: []app.TextInput{{Path: "<text>", Text: `{"password":"AppShouldNotHitPass9"}`}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Detail.Status != domain.TaskStatusCompleted || len(res.Report.Findings) != 0 ||
			res.Report.Findings == nil || res.Detail.TotalFindings != 0 {
			t.Fatalf("非 nil 空 Rules 应 0 命中且 completed、JSON 数组非 nil: status=%s findings=%v", res.Detail.Status, res.Report.Findings)
		}
		// 历史报告重建同样 0 条。
		histRep, err := rt.TaskReport(context.Background(), res.TaskID)
		if err != nil {
			t.Fatal(err)
		}
		if len(histRep.Findings) != 0 || histRep.Stats.TotalFindings != 0 {
			t.Fatalf("空规则任务历史报告应为 0 条: %+v", histRep.Stats)
		}
	})
}
