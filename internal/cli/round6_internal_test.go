package cli

import (
	"testing"
)

func TestParseScanArgsRawFirstRejectsRemovedFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--show-secret"}, {"--report-redaction"}, {"--report-redaction=true"},
		{"--no-report-redaction"}, {"--report-types", "phone"}, {"--report-keep-phone"},
	} {
		a, err := parseScanArgs(args)
		if err == nil || a != nil {
			t.Errorf("parseScanArgs(%v) 必须返回错误，实际 a=%v err=%v", args, a, err)
		}
	}
	a, err := parseScanArgs([]string{"--text", "13912345678", "--format", "json", "--min-confidence", "70"})
	if err != nil || a == nil || a.minConf != 70 || a.format != "json" {
		t.Errorf("正常 scan 参数解析应保持不变: a=%+v err=%v", a, err)
	}
}
