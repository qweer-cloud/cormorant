package app_test

import (
	"context"
	"cormorant/internal/app"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestAppRound6HistoryViewRawFieldsAndIsolation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "hist-view.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name:  "hist-raw",
		Texts: []app.TextInput{{Path: "<text>", Text: `password="HistViewSecret99" phone=13912345678`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hv, err := rt.HistoryView(ctx, 20)
	if err != nil || len(hv) == 0 {
		t.Fatalf("HistoryView 异常: n=%d err=%v", len(hv), err)
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	foundRaw := false
	for _, f := range hist.Findings {
		if strings.Contains(f.Value, "HistViewSecret99") {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Errorf("TaskReport 应返回原始密码 HistViewSecret99: %+v", hist.Findings)
	}
	b, err := json.Marshal(hv)
	if err != nil || !strings.Contains(string(b), `"input_path"`) {
		t.Errorf("HistoryView JSON 字段结构异常: %s err=%v", b, err)
	}
	hvPkg, err := app.HistoryView(ctx, dbPath, 10)
	if err != nil || len(hvPkg) == 0 {
		t.Errorf("包级 HistoryView 失败: %v", err)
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
	found2 := false
	for _, f := range hist2.Findings {
		if strings.Contains(f.Value, "HistViewSecret99") {
			found2 = true
		}
	}
	if !found2 {
		t.Error("重开库后历史报告丢失原始密码")
	}
}
