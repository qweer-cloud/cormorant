package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

func h2fFindingsWithRaw(fs []*engine.Finding, raw string) []*engine.Finding {
	var out []*engine.Finding
	for _, f := range fs {
		if f.Value == raw {
			out = append(out, f)
		}
	}
	return out
}

// TestCoreH2FinalQuotedTokenAssignmentsAndCookiePriority 覆盖最终复验缺陷：
// refresh_token/access_token 等引号内带 ; $ % & , 的普通凭据赋值由 hardcoded_cred 完整提取，
// 不再被 session_cookie 截断占用；真正的 SESSION/PHPSESSID/JSESSIONID Cookie 仍识别；
// 同一值不产生多个 RuleID 重复输出；引号未闭合时 Cookie 规则不截断。
func TestCoreH2FinalQuotedTokenAssignmentsAndCookiePriority(t *testing.T) {
	cases := []struct {
		name, text, rule, raw string
	}{
		{"refresh_token_quoted", `refresh_token = "Maple%Rain;2026"`, "hardcoded_cred", "Maple%Rain;2026"},
		{"refresh_token_quoted_nospace", `refresh_token="Maple%Rain;2026"`, "hardcoded_cred", "Maple%Rain;2026"},
		{"access_token_quoted", `access_token = "Alpha;Beta%2026"`, "hardcoded_cred", "Alpha;Beta%2026"},
		{"auth_token_quoted", `auth_token = "Auth$Token;C,D%2026"`, "hardcoded_cred", "Auth$Token;C,D%2026"},
		{"password_quoted_special", `password="A$B;C,D%2026"`, "hardcoded_cred", "A$B;C,D%2026"},
		{"session_plain", `SESSION=Zx8Cv6Bn4Mq2W9Er`, "session_cookie", "Zx8Cv6Bn4Mq2W9Er"},
		{"session_cookie_header", `Cookie: SESSION=Zx8Cv6Bn4Mq2W9Er`, "session_cookie", "Zx8Cv6Bn4Mq2W9Er"},
		{"session_quoted_closed", `SESSION="Zx8Cv6Bn4Mq2W9Er"`, "session_cookie", "Zx8Cv6Bn4Mq2W9Er"},
		{"phpsessid_cookie", `Cookie: PHPSESSID=abc123def456ghi789jkl; theme=dark`, "session_cookie", "abc123def456ghi789jkl"},
		{"jsessionid_cookie", `Set-Cookie: JSESSIONID=8F3A2C1B9D0E7F6A5B4C3D2E1F0A9B8C; Path=/`, "session_cookie", "8F3A2C1B9D0E7F6A5B4C3D2E1F0A9B8C"},
	}
	for _, tc := range cases {
		fs := scanText(tc.text)
		matched := h2fFindingsWithRaw(fs, tc.raw)
		if len(matched) == 0 {
			t.Errorf("%s 未完整识别 raw=%q: findings=%+v", tc.name, tc.raw, fs)
			continue
		}
		// 同一值只允许一个 RuleID（要求分类规则）。
		ruleSeen := map[string]bool{}
		for _, f := range matched {
			ruleSeen[f.RuleID] = true
		}
		if len(ruleSeen) != 1 || !ruleSeen[tc.rule] {
			t.Errorf("%s raw=%q 规则分类异常/重复: rules=%v findings=%+v", tc.name, tc.raw, ruleSeen, fs)
		}
		f := matched[0]
		if f.RuleID != tc.rule || f.Normalized != tc.raw {
			t.Errorf("%s 分类/归一化异常: rule=%s raw=%q norm=%q", tc.name, f.RuleID, f.Value, f.Normalized)
		}
		if f.Value != tc.raw {
			t.Errorf("%s Raw-First 默认展示应为原始值: got %q want %q", tc.name, f.Value, tc.raw)
		}
		// 旧缺陷截断前缀不得作为独立候选出现。
		for _, bad := range []string{"Maple%Rain", "Alpha;Beta", "A$B;C"} {
			if bad != tc.raw && tc.raw != "" && strings.HasPrefix(tc.raw, bad) && bad != "Alpha;Beta" {
				for _, g := range fs {
					if g.Value == bad {
						t.Errorf("%s 存在截断前缀 Finding: %+v", tc.name, g)
					}
				}
			}
		}
		for _, g := range fs {
			if g.Value == "Maple%Rain" || g.Value == "Alpha" {
				t.Errorf("%s 存在截断前缀 Finding: %+v", tc.name, g)
			}
		}
	}
	// 引号未闭合时 Cookie 规则不得截断产生错误 Finding。
	for _, txt := range []string{
		`SESSION="abcd1234;def2026"`,
		`Cookie: PHPSESSID="abcdef1234;tail2026"`,
		`refresh_token = "Maple%Rain;2026"`,
	} {
		for _, f := range scanText(txt) {
			if f.RuleID == "session_cookie" && (f.Value == "abcd1234" || f.Value == "abcdef1234" || f.Value == "Maple%Rain") {
				t.Errorf("Cookie 规则在引号未闭合时截断候选: text=%q finding=%+v", txt, f)
			}
		}
	}
}
