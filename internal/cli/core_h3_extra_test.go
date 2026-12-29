package cli_test

import (
	"cormorant/internal/report"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func h3xCLIEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "h3-cli.db"))
	return dir
}

func h3xCLIWriteHAR(t *testing.T, dir, name string, entries []any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRawFirstCLIViewsAndAllFormats(t *testing.T) {
	dir := h3xCLIEnv(t)
	const tok = "H3CliURLToken99"
	const pw = "H3CliBodyPass88"
	harPath := h3xCLIWriteHAR(t, dir, "h3-cli.har", []any{
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": "https://api.example.com/u?token=" + tok},
			"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"` + pw + `","phone":"13912345678"}`}},
		},
	})
	for _, format := range []string{"json", "csv", "md", "html", "text", "table"} {
		code, out, errOut := runCLI("scan", "--show-full-values", harPath, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: code=%d err=%s", format, code, errOut)
		}
		for _, raw := range []string{tok, pw, "13912345678"} {
			if !strings.Contains(strings.ReplaceAll(out, "\\", ""), raw) {
				t.Errorf("format=%s 默认输出缺少原始值 %q", format, raw)
			}
		}
	}
	// JSON 中 Location.ReqURL 保留完整原始 URL。
	_, jsOut, _ := runCLI("scan", "--show-full-values", harPath, "--format", "json")
	var rep report.Report
	if err := json.Unmarshal([]byte(jsOut), &rep); err != nil {
		t.Fatal(err)
	}
	wantURL := "https://api.example.com/u?token=" + tok
	reqSeen := false
	for _, f := range rep.Findings {
		for _, l := range f.Locations {
			if l.ReqURL == wantURL {
				reqSeen = true
			}
		}
	}
	if !reqSeen {
		t.Errorf("JSON Location.req_url 应为完整原始 URL %q", wantURL)
	}
}

func TestRawFirstCLIHTMLCredAndTokenValues(t *testing.T) {
	h3xCLIEnv(t)
	text := `&quot;password&quot;:&quot;HtmlCredPass778899&quot;` + "\n" + `api_token="ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5F6g7H8i9J0"`
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", text, "--format", "json")
	if code != 0 {
		t.Fatalf("scan 失败: %s", errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	vals := map[string]string{}
	for _, f := range rep.Findings {
		vals[f.RuleID] = f.Value
	}
	if vals["hardcoded_cred_html"] != "HtmlCredPass778899" {
		t.Errorf("HTML 实体凭据原始值应完整输出: %v", vals)
	}
}
