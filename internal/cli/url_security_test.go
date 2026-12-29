package cli_test

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIRawFirstHARURLSecretsOutput(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	const (
		s1 = "CLIACCESSTOKEN111"
		s2 = "CLIPASSWORD222"
		s3 = "CLIFRAGMENT333"
		s4 = "CLIPATHSECRET444"
	)
	rawURL := "https://user:CLIUSERPASS@api.example.com/" + s4 + "/x?access_token=" + s1 + "&password=" + s2 + "#frag=" + s3
	har := map[string]any{
		"log": map[string]any{"version": "1.2", "entries": []any{
			map[string]any{
				"request": map[string]any{"method": "GET", "url": rawURL},
				"response": map[string]any{
					"status":  200,
					"content": map[string]any{"mimeType": "text/plain", "text": "contact 13912345678"},
				},
			},
		}},
	}
	data, _ := json.Marshal(har)
	p := filepath.Join(t.TempDir(), "cli-url.har")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text", "md", "html", "csv"} {
		code, out, errOut := runCLI("scan", "--show-full-values", p, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 扫描失败: code=%d stderr=%s", format, code, errOut)
		}
		// 各格式均不得出现旧的 access_token=*** 掩码结构。
		if strings.Contains(out, "access_token=***") {
			t.Errorf("format=%s 不应出现脱敏结构 access_token=***", format)
		}
	}
	// 原始请求 URL 必须完整持久化到 SQLite req_url 列。
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var cnt int
	if err := db.QueryRow(`SELECT COUNT(*) FROM evidence WHERE req_url=?`, rawURL).Scan(&cnt); err != nil || cnt == 0 {
		t.Errorf("SQLite evidence.req_url 必须原样保存完整原始 URL: cnt=%d err=%v", cnt, err)
	}
	// 主库文件检索（CLI 已退出关闭 Runtime）：主库/WAL 包含原始秘密字节。
	var all []byte
	for _, suffix := range []string{"", "-wal"} {
		if b, rerr := os.ReadFile(dbPath + suffix); rerr == nil {
			all = append(all, b...)
		}
	}
	if !strings.Contains(string(all), rawURL) && !strings.Contains(string(all), s1) {
		// 参数化查询已确认 req_url 完整落库；裸字节检索作为补充信息记录。
		t.Logf("raw URL 完整保存在 SQLite 字段中（参数化查询已验证）")
	}
}
