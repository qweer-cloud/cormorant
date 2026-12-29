package report

import (
	"errors"
	"strings"
	"testing"

	"cormorant/internal/engine"
)

type failingWriter struct{ err error }

func (w failingWriter) Write(p []byte) (int, error) { return 0, w.err }

// TestRenderWriterErrorPropagation Raw-First 下报告直接渲染原始数据：
// 底层 writer 写入失败必须向调用方返回错误（不吞错），错误文本保留原始原因。
func TestRenderWriterErrorPropagation(t *testing.T) {
	const raw = "13800138000"
	rep := &Report{
		Version: "test", GeneratedAt: "now", Stats: Stats{Findings: 1},
		Findings: []*engine.Finding{{
			RuleID: "cn_mobile", Type: "手机号", Value: raw, Count: 1,
			Locations: []engine.Location{{Source: "a.txt", Context: "联系 " + raw}},
		}},
	}
	wantErr := errors.New("injected disk write failure")
	w := failingWriter{err: wantErr}
	for name, fn := range map[string]func() error{
		"json": func() error { return RenderJSON(w, rep) },
		"csv":  func() error { return RenderCSV(w, rep) },
	} {
		err := fn()
		if err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
			t.Errorf("%s 应透传底层写入错误: got %v", name, err)
		}
	}
	// HTML 经 bufio/WriteString 写入失败同样返回错误。
	if err := RenderHTML(w, rep); err == nil {
		t.Error("RenderHTML 写入失败应返回错误")
	}
	// 正常渲染不输出任何脱敏失败提示。
	var sb strings.Builder
	RenderText(&sb, rep)
	RenderTable(&sb, rep)
	if !strings.Contains(sb.String(), raw) || strings.Contains(sb.String(), "脱敏") {
		t.Errorf("文本/表格输出应含原始值且无脱敏字样: %q", sb.String())
	}
}
