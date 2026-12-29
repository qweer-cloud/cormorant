package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/report"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRawFirstCredentialAndEncodedURLPersistAndRender(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	valueSecrets := []string{
		"ZQ9PROP", "ZQ9APIKEY", "ZQ9DMYSQL", "ZQ9CFGTOKEN", "ZQ9HYPHENKEY",
		"ZQ9AUTHBEARER", "ZQ9LONGKEY", "ZQ9BOUNDARY",
	}
	body := `{"phone":"13912345678",` +
		`"cfg":"db.password=ZQ9PROP app.api_key=ZQ9APIKEY"` + "," +
		`"cfg2":"database.mysql.password=ZQ9DMYSQL config.auth.token=ZQ9CFGTOKEN"` + "," +
		`"cfg3":"api-key: ZQ9HYPHENKEY\nAuthorization: Bearer ZQ9AUTHBEARER"}` + ``
	longLine := strings.Repeat("x", 60) + " phone 13912345679 " + strings.Repeat("y", 55) + " db.password=ZQ9LONGKEY"
	boundaryLine := strings.Repeat("z", 40) + " phone 13912345680 app.api_key=ZQ9BOUNDARY"
	encReqURL := "https://api.example.com/redir?next=https%3A%2F%2Fapi.example.com%2FZQ9ENC%3Ftoken%3DZQ9ENC&token=ZQ9REQTOK123"
	har := map[string]any{"log": map[string]any{"version": "1.2", "entries": []any{
		map[string]any{
			"request": map[string]any{"method": "POST", "url": "https://api.example.com/submit"},
			"response": map[string]any{"status": 200, "content": map[string]any{
				"mimeType": "application/json", "text": body,
			}},
		},
		map[string]any{
			"request": map[string]any{"method": "GET", "url": encReqURL},
			"response": map[string]any{"status": 200, "content": map[string]any{
				"mimeType": "text/plain", "text": longLine + "\n" + boundaryLine,
			}},
		},
	}}}
	data, _ := json.Marshal(har)
	harPath := filepath.Join(t.TempDir(), "c1a-round4.har")
	if err := os.WriteFile(harPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	plainPath := filepath.Join(t.TempDir(), "app.properties")
	plain := "db.password=ZQ9PROP\napp.api_key=ZQ9APIKEY\ndatabase.mysql.password=ZQ9DMYSQL\n" +
		"config.auth.token=ZQ9CFGTOKEN\napi-key: ZQ9HYPHENKEY\nAuthorization: Bearer ZQ9AUTHBEARER\nphone=13912345681\n"
	if err := os.WriteFile(plainPath, []byte(plain), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "raw-c1a", InputPaths: []string{harPath, plainPath}})
	if err != nil {
		t.Fatal(err)
	}
	valsJoined, ctxJoined := "", ""
	for _, f := range res.Report.Findings {
		valsJoined += f.Value + "\n"
		for _, l := range f.Locations {
			ctxJoined += l.Context + "\n"
		}
	}
	for _, s := range valueSecrets {
		if !strings.Contains(valsJoined, s) && !strings.Contains(ctxJoined, s) {
			t.Errorf("Raw-First Value/Context 应包含原始凭据 %q", s)
		}
	}
	// 原始请求 URL 含百分号编码段：ReqURL 与 PartReqURL 上下文必须原样持久化。
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	foundEncURL := false
	for _, e := range evs {
		if e.ReqURL == encReqURL {
			foundEncURL = true
		}
		if strings.Contains(e.Context, "ZQ9ENC") {
			foundEncURL = true
		}
	}
	if !foundEncURL {
		t.Errorf("Evidence 应保留含编码 ZQ9ENC 的原始 URL: %+v", evs[:min(1, len(evs))])
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	var jb bytes.Buffer
	if err := report.RenderJSON(&jb, hist); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ZQ9PROP", "ZQ9APIKEY", "ZQ9AUTHBEARER"} {
		if !strings.Contains(jb.String(), s) {
			t.Errorf("历史报告 JSON 应包含原始凭据 %q", s)
		}
	}
}
