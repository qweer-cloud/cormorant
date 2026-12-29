package rule

import (
	"regexp"
	"strings"
	"testing"
)

// TestPrefilterTermsSelective 内置规则的必要字面量不得退化为单字符
// 字母/数字（"m"、"g"、"1" 等在普通文本中几乎必然出现，预筛形同虚设，
// 整条正则仍要全量扫描；jwt 的 "."、email 的 "@"、cred 的 [:=] 是
// 本就稀有的标点且另有连续段等条件，不在此列）。无字面量项的规则
// 必须有其他必要条件（数字个数/连续段），否则等于无预筛。
func TestPrefilterTermsSelective(t *testing.T) {
	for _, r := range All() {
		if r.Pattern == nil {
			continue
		}
		pf := PrefilterFor(r)
		if pf == nil {
			t.Errorf("规则 %s 无任何预筛", r.ID)
			continue
		}
		for _, term := range pf.terms {
			if len(term.s) == 1 {
				c := term.s[0]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
					t.Errorf("规则 %s 预筛项退化为单字符 %q（terms=%v）", r.ID, term.s, pf.terms)
				}
			}
		}
		if len(pf.terms) == 0 && pf.minDigits == 0 && pf.runMin == 0 {
			t.Errorf("规则 %s 预筛无有效必要条件: %+v", r.ID, pf)
		}
	}
}

// TestPrefilterClassAndRunFallback 无字面量约束的规则回退到小字符类
// 必要条件（凭据赋值的 [:=]）与长字符类重复的连续段约束（USCC {18}、
// JWT 段 {8,}），且只依据 Pattern 推导、不依据规则 ID。
func TestPrefilterClassAndRunFallback(t *testing.T) {
	cred := PrefilterFor(&Rule{ID: "synthetic", Pattern: regexp.MustCompile(`(?i)[A-Za-z_][A-Za-z0-9_.-]{0,127}["']?\s*[:=]\s*\S{6,}`)})
	if cred == nil || cred.Match("普通文本没有任何赋值符号") || !cred.Match("x = 1") || !cred.Match("x: 1") {
		t.Fatalf("[ := ] 字符类回退预筛异常: %+v", cred)
	}
	uscc := PrefilterFor(&Rule{ID: "synthetic", Pattern: regexp.MustCompile(`(?i)[0-9A-HJ-NPQRTUWXY]{18}`)})
	if uscc == nil || uscc.runMin != 18 {
		t.Fatalf("USCC 连续段预筛未生成: %+v", uscc)
	}
	if uscc.Match("这是一段普通中文文本没有长连续段。联系 13912345678 处理") {
		t.Error("无 18 连续段的文本不应通过 USCC 预筛")
	}
	if !uscc.Match("code 91350100M000100Y43 end") {
		t.Error("含 18 连续段的文本应通过 USCC 预筛")
	}
	jwt := PrefilterFor(&Rule{ID: "synthetic", Pattern: regexp.MustCompile(`[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)})
	if jwt == nil || jwt.Match("the quick brown fox jumps over the lazy dog. and runs.") {
		t.Errorf("无 8 连续段的英文填充不应通过 JWT 预筛: %+v", jwt)
	}
	if !jwt.Match("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig") {
		t.Error("真实 JWT 形态应通过预筛")
	}
}

// TestPrefilterMinMatchLen 最小 match 长度下界供引擎跳过内层回溯，
// 必须是不超过真实最短 match 的保守值。
func TestPrefilterMinMatchLen(t *testing.T) {
	for expr, want := range map[string]int{
		`[0-9A-HJ-NPQRTUWXY]{18}`: 18,
		`abc`:                     3,
		`(?:ab|abcd)`:             2,
		`a?bc`:                    2,
		`\d{4}-\d{2}`:             7,
	} {
		pf := PrefilterFor(&Rule{ID: "synthetic", Pattern: regexp.MustCompile(expr)})
		if pf == nil || pf.MinMatchLen() != want {
			t.Errorf("模式 %q MinMatchLen=%v，期望 %d", expr, pf, want)
		}
	}
}

// TestPrefilterSetMatchAllEquivalence 共享求值结果必须与逐规则 Match 一致。
func TestPrefilterSetMatchAllEquivalence(t *testing.T) {
	rules := All()
	pfs := make([]*Prefilter, len(rules))
	for i, r := range rules {
		pfs[i] = PrefilterFor(r)
	}
	set := NewPrefilterSet(pfs)
	texts := []string{
		"", "普通中文填充文本。联系 13912345678 处理",
		"the quick brown fox jumps over the lazy dog and runs through the forest. ",
		`{"name":"ordinary","value":12345,"password":"S3cret!Pass"}`,
		"fetch(\"/api/x\"); Cookie: PHPSESSID=abc123def456; oa.corp 10.0.0.1",
		"ſvc axioſ( Key mysql://root:pass@10.0.0.1/db /home/user/app",
		strings.Repeat("a", 4096),
		strings.Repeat("1234567890 ", 512),
	}
	for _, text := range texts {
		got := set.MatchAll(text)
		if len(got) != len(pfs) {
			t.Fatalf("MatchAll 长度 %d != %d", len(got), len(pfs))
		}
		for i, pf := range pfs {
			if want := pf.Match(text); got[i] != want {
				t.Errorf("文本 %q 规则 %s MatchAll=%v Match=%v", text[:min(40, len(text))], rules[i].ID, got[i], want)
			}
		}
	}
}

// TestPrefilterPrefixSimplifyKeepsBranch 前缀项简化只能按前缀关系删除：
// github_pat_ 分支的前缀项不能因含子串 h 被误删（否则 github_pat_ 令牌漏筛）。
func TestPrefilterPrefixSimplifyKeepsBranch(t *testing.T) {
	var token *Rule
	for _, r := range All() {
		if r.ID == "api_token" {
			token = r
		}
	}
	pf := PrefilterFor(token)
	if pf == nil || !pf.Match("github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuV") {
		t.Fatalf("github_pat_ 令牌被预筛漏掉: %+v", pf)
	}
}
