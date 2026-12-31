package cli_test

import (
	"bytes"
	"cormorant/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cli.Run(args, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// requireSample 样本文件缺失时跳过测试（clone 未带 testdata 时不报错）；
// 样本存在但内容不对仍由各测试断言失败。
func requireSample(t testing.TB, path string) string {
	t.Helper()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skipf("缺少 testdata 样本 %s，跳过", path)
	} else if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScanFailOnFinding(t *testing.T) {
	code, out, _ := runCLI("scan", "--show-full-values", "--text", "联系 13912345678")
	if code != 0 || !strings.Contains(out, "手机号") {
		t.Fatalf("普通扫描应返回 0 并命中，实际 code=%d out=%s", code, out)
	}
	code, _, _ = runCLI("scan", "--show-full-values", "--text", "联系 13912345678", "--fail-on-finding")
	if code != 3 {
		t.Errorf("--fail-on-finding 遇到高置信命中应返回 3，实际 %d", code)
	}
	code, _, _ = runCLI("scan", "--show-full-values", "--text", "今天天气不错", "--fail-on-finding")
	if code != 0 {
		t.Errorf("无命中时应返回 0，实际 %d", code)
	}
}

func TestScanMarkdownOutputAutoByExtension(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "report.md")
	code, _, errOut := runCLI("scan", "--show-full-values", requireSample(t, filepath.Join("..", "..", "testdata", "pos")), "-o", outFile)
	if code != 0 {
		t.Fatalf("scan 失败: code=%d err=%s", code, errOut)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	md := string(data)
	if !strings.HasPrefix(md, "# Cormorant 敏感信息扫描报告") {
		t.Errorf("应自动输出 Markdown:\n%s", md[:min(len(md), 120)])
	}
	if !strings.Contains(md, "## 出处") {
		t.Errorf("Markdown 缺少出处章节")
	}
}

func TestScanFormatFlag(t *testing.T) {
	code, out, _ := runCLI("scan", "--show-full-values", "--text", "139****?? 13912345678", "--format", "json")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Errorf("--format json 应输出 JSON: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "md")
	if code != 0 || !strings.Contains(out, "# Cormorant 敏感信息扫描报告") {
		t.Errorf("--format md 应输出 Markdown: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "table")
	if code != 0 || !strings.Contains(out, "表格视图") || !strings.Contains(out, "13912345678") {
		t.Errorf("--format table 应默认输出含原始值的紧凑表格: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "html")
	if code != 0 || !strings.Contains(out, "<!DOCTYPE html>") {
		t.Errorf("--format html 应输出 HTML: code=%d out=%s", code, out[:min(len(out), 80)])
	}
	code, _, errOut := runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "pdf")
	if code != 2 || !strings.Contains(errOut, "--format") {
		t.Errorf("非法格式应返回参数错误 2: code=%d err=%s", code, errOut)
	}
}

func TestScanHTMLOutputAutoByExtension(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "report.html")
	code, _, errOut := runCLI("scan", "--show-full-values", requireSample(t, filepath.Join("..", "..", "testdata", "sample.har")), "-o", outFile)
	if code != 0 {
		t.Fatalf("scan 失败: code=%d err=%s", code, errOut)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	if !strings.HasPrefix(html, "<!DOCTYPE html>") || !strings.Contains(html, `id="report-data"`) {
		t.Errorf("应自动输出 HTML 报告，实际开头: %s", html[:min(len(html), 80)])
	}
	if !strings.Contains(html, "json_path") && !strings.Contains(html, "$.") {
		t.Errorf("HTML 应包含 JSON 路径等出处信息")
	}
}
