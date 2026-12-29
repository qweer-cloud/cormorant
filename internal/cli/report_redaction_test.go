package cli_test

import (
	"cormorant/internal/report"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

const cliReportText = "联系 13800138000 邮箱 zhangsan@demo-bank.cn 身份证 11010519491231002X " +
	"password=Adm1nPass2026 token=ZQ9CLITOKEN"

func TestCLIRawFirstCSVAndAllFormats(t *testing.T) {
	rawCLIEnv(t)
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", `password="CsvRawPass!88,comma" phone=13912345678`, "--format", "csv")
	if code != 0 {
		t.Fatalf("csv 导出失败: %s", errOut)
	}
	if !strings.HasPrefix(out, "\ufeff") {
		t.Error("CSV 应保留 UTF-8 BOM")
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(out, "\ufeff")))
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("CSV 解析失败: rows=%d err=%v", len(rows), err)
	}
	valCol := -1
	for i, h := range rows[0] {
		if h == "值" {
			valCol = i
		}
	}
	if valCol < 0 {
		t.Fatal("CSV 缺少“值”列")
	}
	found := false
	for _, row := range rows[1:] {
		if row[valCol] == "CsvRawPass!88,comma" {
			found = true
		}
	}
	if !found {
		t.Errorf("CSV 值列应原样保留含逗号的完整原始密码")
	}
}

func TestCLIRawFirstStderrWarningsAndRemovedFlagsMatrix(t *testing.T) {
	rawCLIEnv(t)
	for _, fl := range []string{"--show-secret", "--report-redaction", "--no-report-redaction", "--report-keep-phone", "--report-keep-unknown-secret", "--report-keep-url-parameter"} {
		code, out, errOut := runCLI("scan", "--show-full-values", fl, "--text", "password=RawPass98765", "--format", "json")
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("参数 %s 必须明确拒绝且不输出 JSON: code=%d out=%s", fl, code, out)
		}
	}
	code, jsOut, _ := runCLI("scan", "--show-full-values", "--text", "password=RawPass98765", "--format", "json")
	if code != 0 || !strings.Contains(jsOut, "RawPass98765") {
		t.Errorf("默认 JSON 应包含原始密码: code=%d out=%s", code, jsOut)
	}
}

func TestCLIRawFirstRC1SamplesContextPreserved(t *testing.T) {
	rawCLIEnv(t)
	samples := []string{"qz-hyphen-9912-xaq", "Qz-MixedCase-SecretToken", "xoxb-123456789012-abcdefghijklmnop"}
	text := "phone=13912345678 note=" + strings.Join(samples, " ") + " password=RawNearSample99"
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", text, "--format", "json")
	if code != 0 {
		t.Fatalf("scan 失败: %s", errOut)
	}
	// 上下文保留原始样本行内容（不自动识别 UnknownSecret 并掩码）。
	joinedCtx := ""
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		for _, l := range f.Locations {
			joinedCtx += l.Context + "\n"
		}
	}
	for _, s := range samples {
		if !strings.Contains(joinedCtx, s) && !strings.Contains(out, s) {
			t.Errorf("UnknownSecret 已移除：样本上下文/输出不应被自动掩码丢失 %q", s)
		}
	}
}
