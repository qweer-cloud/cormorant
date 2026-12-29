package app_test

import (
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreH23KnownTokenMultiEntryCountAndEvidence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h2-multi.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()

	tok := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0"
	p1 := filepath.Join(dir, "a.txt")
	p2 := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(p1, []byte(`token = "`+tok+`"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2, []byte("header\nexport const leaked = \""+tok+"\";\nfooter"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "h2-multi-raw", InputPaths: []string{p1, p2}})
	if err != nil {
		t.Fatal(err)
	}
	tokFindings := 0
	var count, locs int
	for _, f := range res.Report.Findings {
		if f.Value == tok {
			if f.RuleID != "api_token" {
				t.Errorf("已知 Token 应归 api_token: rule=%s", f.RuleID)
			}
			tokFindings++
			count, locs = f.Count, len(f.Locations)
			if strings.Contains(f.Value, "*") {
				t.Errorf("Token Value 不应含掩码字符: %q", f.Value)
			}
			if len(f.Locations) > 0 && !strings.Contains(f.Locations[0].Context, tok) {
				t.Errorf("原始上下文应包含完整 Token: %q", f.Locations[0].Context)
			}
		}
		if f.RuleID == "hardcoded_cred" && f.Value == tok {
			t.Errorf("已知 Token 不应被 hardcoded_cred 重复识别")
		}
	}
	if tokFindings != 1 || count != 2 || locs != 2 {
		t.Fatalf("应聚合为 1 条 api_token Finding（Count=2 locs=2），实际 n=%d count=%d locs=%d", tokFindings, count, locs)
	}
	sessTok := 0
	for _, sf := range res.Session.Findings {
		if sf.Value == tok {
			sessTok++
		}
	}
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	dtoTok := 0
	for _, d := range dtos {
		if d.Value == tok {
			dtoTok++
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	histTok := 0
	for _, f := range hist.Findings {
		if f.Value == tok {
			histTok++
		}
	}
	if sessTok != 1 || dtoTok != 1 || histTok != 1 {
		t.Errorf("Session/DTO/历史 原始 Token 应各为 1 条: sess=%d dto=%d hist=%d", sessTok, dtoTok, histTok)
	}
}
