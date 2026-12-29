package app_test

import (
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coreH3FindingsByRule(fs []*engine.Finding, ruleID string) []*engine.Finding {
	var out []*engine.Finding
	for _, f := range fs {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestCoreH3RawFirstFullChainSecretMatrix(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h3-matrix.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ghTok := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	lines := []string{
		`api_key="` + ghTok + `"`,
		`refresh_token="RfTok99887766xyz"`,
		`access_token="` + jwt + `"`,
		`sessionid=r7ngyjimat1vtg1advrtjojp`,
		`mobile=13912345678`,
		`email=sec.audit+raw@corp-mail.cn`,
		`aws_key=AKIAIOSFODNN7EXAMPLE`,
		`password="P@ss!w0rd#special$99"`,
		`password="9012345678901234"`,
		`password="Sym$%&;,chars99"`,
	}
	p := filepath.Join(dir, "matrix.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "raw-matrix", InputPaths: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	wantExact := []string{
		ghTok, "RfTok99887766xyz", jwt, "r7ngyjimat1vtg1advrtjojp",
		"13912345678", "sec.audit+raw@corp-mail.cn", "AKIAIOSFODNN7EXAMPLE",
		"P@ss!w0rd#special$99", "9012345678901234", "Sym$%&;,chars99",
	}
	collect := func(fs []*engine.Finding) map[string]bool {
		m := map[string]bool{}
		for _, f := range fs {
			m[f.Value] = true
		}
		return m
	}
	sessSet := map[string]bool{}
	for _, sf := range res.Session.Findings {
		sessSet[sf.Value] = true
	}
	repSet := collect(res.Report.Findings)
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	dtoSet := map[string]bool{}
	for _, d := range dtos {
		dtoSet[d.Value] = true
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	histSet := collect(hist.Findings)

	for _, w := range wantExact {
		for name, set := range map[string]map[string]bool{
			"Session": sessSet, "Report": repSet, "FindingDTO(SQLite)": dtoSet, "TaskReport(History)": histSet,
		} {
			if !set[w] {
				t.Errorf("Raw-First 矩阵值 %q 未在 %s 中原样出现", w, name)
			}
		}
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("Evidence 应存在: n=%d err=%v", len(evs), err)
	}
	for _, e := range evs {
		if e.Line <= 0 || e.Column <= 0 {
			t.Errorf("Evidence 行列号异常: %+v", e)
		}
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	rt2, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	hist2, err := rt2.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	h2 := collect(hist2.Findings)
	for _, w := range wantExact {
		if !h2[w] {
			t.Errorf("重启后历史报告缺少原始值 %q", w)
		}
	}
}
