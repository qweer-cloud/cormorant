package app_test

import (
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/service"
	"path/filepath"
	"testing"
)

func TestRound7AppRawFirstDefaultAndDBConsistency(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "r7-raw.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name:  "r7-raw",
		Texts: []app.TextInput{{Path: "<text>", Text: `token="R7RawSecretPass99" phone=13912345678`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range hist.Findings {
		match := false
		for _, d := range dtos {
			if d.FingerprintID == domain.FingerprintValue(f.Fingerprint) && d.Value == f.Value {
				match = true
			}
		}
		if !match {
			t.Errorf("TaskReport 值必须与数据库 DTO 原值一致: value=%q", f.Value)
		}
	}
	small, err := app.Open(app.Options{DBPath: filepath.Join(dir, "small.db"), SessionSnapshotLimitBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	sres, err := small.RunScan(ctx, app.ScanRequest{
		Name: "trunc-raw", Texts: []app.TextInput{{Path: "<text>", Text: `password="TruncRawSecret99"`}},
	})
	if err != nil || sres.Report == nil {
		t.Fatalf("截断会话仍应返回报告视图: err=%v", err)
	}
	if !sres.Report.Stats.Truncated {
		t.Errorf("容量 1 字节应触发快照截断统计")
	}
}

func TestRound7AppSessionReleaseAndOffsetMetaCopy(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name: "rel-copy", Texts: []app.TextInput{{Path: "<text>", Text: `password="RelCopySecret99" phone=13912345678`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Report.Findings {
		if f.Meta != nil {
			f.Meta["injected"] = "yes"
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range hist.Findings {
		if f.Meta["injected"] == "yes" {
			t.Fatal("修改会话报告 Meta 不应污染持久化数据")
		}
	}
	if err := rt.Service().ReleaseSession(ctx, res.TaskID, res.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Service().SessionFindings(ctx, res.TaskID, res.SessionID, service.SessionFindingsOption{}); err == nil {
		t.Fatal("会话释放后 SessionFindings 读取应返回错误")
	}
}
