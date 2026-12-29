package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/report"
	"path/filepath"
	"strings"
	"testing"
)

func renderRawAllReports(t *testing.T, rep *report.Report) map[string]string {
	t.Helper()
	out := map[string]string{}
	var jsB, csvB, mdB, txtB, htmlB bytes.Buffer
	if err := report.RenderJSON(&jsB, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderCSV(&csvB, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderMarkdown(&mdB, rep); err != nil {
		t.Fatal(err)
	}
	report.RenderText(&txtB, rep)
	if err := report.RenderHTML(&htmlB, rep); err != nil {
		t.Fatal(err)
	}
	out["json"], out["csv"], out["md"], out["text"], out["html"] = jsB.String(), csvB.String(), mdB.String(), txtB.String(), htmlB.String()
	return out
}

func TestRawFirstURLAndDSNValuesAcrossBoundaries(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	rawDSN := "mysql://root:DSNPassSecret99@10.20.30.40:3306/prod?token=DSNQuerySecret"
	rawURL := "https://user:URLUserPass@api.example.com/v1/orders?token=URLTokSecret&password=URLPwdSecret#FRAGSECRET"
	text := "dsn=" + rawDSN + "\nurl=" + rawURL + "\npassword=\"BodySecret99\"\n"
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "raw-url-dsn", Texts: []app.TextInput{{Path: "<text>", Text: text}}})
	if err != nil {
		t.Fatal(err)
	}
	foundDSN := false
	repCtxJoined := ""
	valsJoined := ""
	for _, f := range res.Report.Findings {
		if f.Value == rawDSN {
			foundDSN = true
		}
		valsJoined += f.Value + "\n"
		for _, l := range f.Locations {
			repCtxJoined += l.Context + "\n"
		}
	}
	if !foundDSN {
		t.Errorf("Report Finding.Value 应保留完整原始 DSN: %q", rawDSN)
	}
	for _, v := range []string{"URLUserPass", "URLTokSecret", "BodySecret99"} {
		if !strings.Contains(valsJoined, v) {
			t.Errorf("URL 中凭据片段应以原始内容提取进 Finding.Value: want substr %q in %q", v, valsJoined)
		}
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("ListEvidence: n=%d err=%v", len(evs), err)
	}
	ctxJoined := ""
	for _, e := range evs {
		ctxJoined += e.Context + "\n"
	}
	allCtx := ctxJoined + "\n" + repCtxJoined
	for _, s := range []string{"DSNPassSecret99", "URLUserPass", "URLTokSecret", "FRAGSECRET", "BodySecret99"} {
		if !strings.Contains(allCtx, s) {
			t.Errorf("原始上下文应包含完整 URL/凭据敏感片段 %q", s)
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	outs := renderRawAllReports(t, hist)
	if !strings.Contains(outs["json"], "DSNPassSecret99") || strings.Contains(outs["text"], "DSNPass***") {
		t.Errorf("TaskReport 历史导出应保留原始 DSN 且不含脱敏掩码")
	}
}

func TestRawFirstLegacyFindingValueReturnedVerbatimOnRead(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "legacy-read.db")
	createLegacyV1DB(t, dbPath)
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	rep, err := rt.TaskReport(ctx, domain.TaskID("LEGACYTASK"))
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Value != "139****5678" {
		t.Fatalf("旧掩码 Finding 应原样返回 139****5678: %+v", rep.Findings)
	}
	locs := rep.Findings[0].Locations
	if len(locs) != 1 || !strings.Contains(locs[0].Context, "OLDLEGACYURLSECRET") || !strings.Contains(locs[0].ReqURL, "token=OLDLEGACYURLSECRET") {
		t.Fatalf("旧库历史 URL/Context 必须返回数据库存储的实际内容: %+v", locs)
	}
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: domain.TaskID("LEGACYTASK")})
	if err != nil || len(dtos) != 1 || dtos[0].Value != "139****5678" {
		t.Fatalf("ListFindings DTO 旧掩码行应原样返回: %+v err=%v", dtos, err)
	}
	outs := renderRawAllReports(t, rep)
	if !strings.Contains(outs["json"], "OLDLEGACYURLSECRET") || !strings.Contains(outs["html"], "OLDLEGACYURLSECRET") {
		t.Errorf("历史报告 JSON/HTML 应包含数据库存储的实际上下文")
	}
}
