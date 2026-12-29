package cli

import (
	"bytes"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func round7CLIEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "secret"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cli.db"))
	return dir
}

func round7RunCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestRound7CLIParseArgsRawFirstAndRenderNoMutation(t *testing.T) {
	// 旧参数在参数解析层明确返回 error（不是静默接受）。
	for _, args := range [][]string{
		{"--show-secret"}, {"--report-redaction"}, {"--report-redaction=off"},
		{"--report-types", "phone"}, {"--report-keep-types", "token"}, {"--report-keep-token"},
	} {
		if _, err := parseScanArgs(args); err == nil {
			t.Errorf("parseScanArgs(%v) 应返回错误", args)
		}
	}

	// renderAndOutput 不修改传入 rep，所有格式基于同一原始报告。
	rep := &report.Report{
		Version: "0.3.0", GeneratedAt: "2026-01-01T00:00:00Z",
		Stats: report.Stats{Findings: 1, TotalFindings: 1},
		Findings: []*engine.Finding{{
			RuleID: "cn_mobile", Type: "手机号", Value: "13912345678", Count: 1,
			Locations: []engine.Location{{Source: "a.txt", Context: "电话 13912345678"}},
		}},
	}
	before, _ := json.Marshal(rep)
	for _, format := range []string{"json", "text", "csv", "md", "html", "table"} {
		var out, errBuf bytes.Buffer
		a := &scanArgs{format: format, showFull: true}
		if code := renderAndOutput(rep, a, &out, &errBuf); code != 0 {
			t.Fatalf("renderAndOutput %s 失败: code=%d err=%s", format, code, errBuf.String())
		}
		if !strings.Contains(strings.ReplaceAll(out.String(), "\\", ""), "13912345678") {
			t.Errorf("renderAndOutput %s 应包含原始手机号: %s", format, out.String())
		}
	}
	// 默认（无 --show-full-values）打码，且同样不修改原报告。
	var maskedOut, maskedErr bytes.Buffer
	if code := renderAndOutput(rep, &scanArgs{format: "json"}, &maskedOut, &maskedErr); code != 0 {
		t.Fatalf("renderAndOutput 默认打码失败: code=%d", code)
	}
	if strings.Contains(maskedOut.String(), "13912345678") || !strings.Contains(maskedOut.String(), "139****5678") {
		t.Errorf("默认输出应打码手机号: %s", maskedOut.String())
	}
	after, _ := json.Marshal(rep)
	if !bytes.Equal(before, after) {
		t.Error("renderAndOutput 不得原地修改报告")
	}
}

func TestRound7CLIScanStderrHistoryAndParamErrorRaw(t *testing.T) {
	dir := round7CLIEnv(t)
	_ = dir
	code := 0
	// 直接用 Run 收集输出缓冲。
	var outB, errB bytes.Buffer
	code = Run([]string{"scan", "--show-full-values", "--text", "password=Round7RawPass99", "--format", "json"}, strings.NewReader(""), &outB, &errB)
	if code != 0 || !strings.Contains(outB.String(), "Round7RawPass99") {
		t.Errorf("默认 JSON 应包含原始值: code=%d out=%s err=%s", code, outB.String(), errB.String())
	}
	// 参数错误 stderr 原样输出错误原因（含传入字符串中的秘密片段不被掩码）。
	outB.Reset()
	errB.Reset()
	code = Run([]string{"scan", "--show-full-values", "--min-confidence", "notanum-token-RawArg99"}, strings.NewReader(""), &outB, &errB)
	if code != 2 || outB.Len() != 0 || !strings.Contains(errB.String(), "notanum-token-RawArg99") {
		t.Errorf("参数错误应明确报错并原样显示错误参数值: code=%d out=%s err=%s", code, outB.String(), errB.String())
	}
}
