package cli_test

import (
	"cormorant/internal/report"
	"encoding/json"
	"strings"
	"testing"
)

func TestCoreH2CLINoTruncationAndKnownTokenDedupe(t *testing.T) {
	rawCLIEnv(t)
	tok := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0"
	text := "password=RiverStone&2026xyz\npassword=$Tr0ng%Passw0rd\ntoken=" + tok + "\nother=" + tok
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", text, "--format", "json")
	if code != 0 {
		t.Fatalf("scan 失败: %s", errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	vals := map[string]int{}
	for _, f := range rep.Findings {
		vals[f.Value] = f.Count
	}
	if vals["RiverStone&2026xyz"] != 1 || vals["$Tr0ng%Passw0rd"] != 1 {
		t.Errorf("无引号特殊字符密码必须完整不截断提取: %v", vals)
	}
	tokCount, tokFound := 0, false
	for _, f := range rep.Findings {
		if f.Value == tok {
			tokFound = true
			tokCount++
			if f.RuleID != "api_token" {
				t.Errorf("已知格式 Token 应归 api_token: %s", f.RuleID)
			}
		}
	}
	if !tokFound || tokCount != 1 {
		t.Errorf("已知 Token 应聚合为单条原始值 Finding: found=%v count=%d", tokFound, tokCount)
	}
}

func TestCoreH2CLIFinalRefreshTokenQuotedAndCookiePriority(t *testing.T) {
	rawCLIEnv(t)
	text := `refresh_token="Maple%Rain;2026"` + "\n" + `password="A$B;C,D%2026"` + "\n" + `sessionid="Zx8Cv6Bn4Mq2W9Er"`
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", text, "--format", "json")
	if code != 0 {
		t.Fatalf("scan 失败: %s", errOut)
	}
	for _, want := range []string{"Maple%Rain;2026", "A$B;C,D%2026", "Zx8Cv6Bn4Mq2W9Er"} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON 输出应包含完整原始凭据值 %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Maple***") {
		t.Errorf("输出不应出现掩码值:\n%s", out)
	}
}
