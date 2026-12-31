package rule

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// TestPrefilterNeverDropsRuleMatch 预筛是必要条件的保守判定：
// 只要规则正则在任意文本上能匹配，Prefilter.Match 必须返回 true。
// 覆盖内置规则、正/负认证集与边界文本。
func TestPrefilterNeverDropsRuleMatch(t *testing.T) {
	corpus := make([]string, 0, 256)
	root := filepath.Join("..", "..", "testdata", "labeled")
	for _, kind := range []string{"pos", "neg"} {
		dir := filepath.Join(root, kind)
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			t.Skipf("缺少 testdata 样本 %s，跳过", dir)
		}
		if err != nil {
			t.Fatalf("读取认证集 %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatalf("读取 %s: %v", e.Name(), err)
			}
			corpus = append(corpus, string(data))
			for _, part := range strings.Split(string(data), "# SAMPLE") {
				if s := strings.TrimSpace(part); s != "" {
					corpus = append(corpus, s)
				}
			}
		}
	}
	corpus = append(corpus,
		"", " ", "1234567890", "abcdef", "ABCdef", "中文内容",
		"jdbc:mysql://10.0.0.1:3306/x", "eyJhbGciOiJIUzI1NiJ9.e30.sig",
		"https://oa.corp/a", `C:\Users\a\b.txt`, "/home/u/app/x.go",
		"AKIAIOSFODNN7EXAMPLE", "11010519491231002X", "13912345678",
	)

	checked := 0
	for _, r := range All() {
		pf := PrefilterFor(r)
		if pf == nil {
			continue
		}
		checked++
		for _, text := range corpus {
			if r.Pattern.FindStringIndex(text) == nil {
				continue
			}
			if !pf.Match(text) {
				t.Fatalf("规则 %s 的预筛漏掉了正则命中：text=%q terms=%v minDigits=%d",
					r.ID, text, pf.terms, pf.minDigits)
			}
			// 大文本里的子串同样必须保留。
			padded := strings.Repeat("普通内容普通内容", 50) + text + strings.Repeat("结尾填充", 50)
			if r.Pattern.FindStringIndex(padded) != nil && !pf.Match(padded) {
				t.Fatalf("规则 %s 的预筛漏掉了填充文本中的命中：text=%q", r.ID, text)
			}
		}
	}
	if checked < 8 {
		t.Fatalf("应至少为多数结构规则构建预筛，实际仅 %d 条", checked)
	}
}

// TestPrefilterFoldVariants 大小写折叠预筛必须与 Go regexp 的 Unicode SimpleFold
// 语义一致：正则 (?i) 能匹配的任意 ASCII 字母折叠变体（如 ſ / K），预筛不得漏掉。
func TestPrefilterFoldVariants(t *testing.T) {
	for _, c := range []rune("abcdefghijklmnopqrstuvwxyz") {
		re := regexp.MustCompile(`(?i)` + string(c))
		pf := PrefilterFor(&Rule{ID: "fold", Pattern: re})
		if pf == nil {
			continue // 无字面量预筛时不存在漏筛风险
		}
		variants := []rune{c}
		for r := unicode.SimpleFold(c); r != c; r = unicode.SimpleFold(r) {
			variants = append(variants, r)
		}
		for _, r := range variants {
			text := "x" + string(r) + "y"
			if re.MatchString(text) && !pf.Match(text) {
				t.Fatalf("字母 %q 的折叠变体 %U 被预筛漏掉: text=%q", c, r, text)
			}
			text2 := "前缀" + string(r) + "后缀"
			if re.MatchString(text2) && !pf.Match(text2) {
				t.Fatalf("字母 %q 的折叠变体 %U 在中文文本中被预筛漏掉", c, r)
			}
		}
	}
}

// TestPrefilterForConservative 无法推导必要条件的模式返回 nil（不预筛）；
// 可严格证明的条件（字面量/最少数字数/大小写折叠）正常生成且不漏报。
func TestPrefilterForConservative(t *testing.T) {
	for _, expr := range []string{`.`, `.*`, `a?`, `(?:)`, `(?:a|)`, `[a-z]+`} {
		if pf := PrefilterFor(&Rule{ID: "synthetic", Pattern: regexp.MustCompile(expr)}); pf != nil {
			t.Fatalf("模式 %q 无法证明必要条件，不应生成预筛: %+v", expr, pf)
		}
	}
	// 纯数字类可严格推导出“至少 1 个数字”，不得凭规则 ID，而是凭 Pattern。
	dpf := PrefilterFor(&Rule{ID: "synthetic_digits", Pattern: regexp.MustCompile(`\d+`)})
	if dpf == nil || dpf.minDigits != 1 || dpf.Match("abc") || !dpf.Match("a1") {
		t.Fatalf("数字类最小数量推导异常: %+v", dpf)
	}
	pf := PrefilterFor(&Rule{ID: "synthetic2", Pattern: regexp.MustCompile(`(?:abc|def)`)})
	if pf == nil {
		t.Fatal("固定字面量分支应生成预筛")
	}
	if !pf.Match("xx abc yy") || !pf.Match("xx def yy") || pf.Match("xx dEf yy") || pf.Match("xx xyz yy") {
		t.Fatalf("字面量分支预筛异常: %v", pf.terms)
	}
	ipf := PrefilterFor(&Rule{ID: "synthetic3", Pattern: regexp.MustCompile(`(?i)abc`)})
	if ipf == nil {
		t.Fatal("大小写不敏感字面量应生成预筛")
	}
	if !ipf.Match("xx ABC yy") || !ipf.Match("xx aBc yy") || ipf.Match("xx ab yy") {
		t.Fatalf("大小写折叠预筛异常: %v", ipf.terms)
	}
}

// TestPrefilterCustomRuleIDs 预筛必须只依据当前 Pattern 推导，不得因自定义规则
// 复用内置 ID 而强制附加 minDigits 条件造成漏报。
func TestPrefilterCustomRuleIDs(t *testing.T) {
	for _, id := range []string{"cn_mobile", "cn_idcard", "bankcard"} {
		r := &Rule{ID: id, Pattern: regexp.MustCompile(`abc123`)}
		pf := PrefilterFor(r)
		if pf == nil {
			t.Fatalf("ID=%s 固定字面量应生成预筛", id)
		}
		if pf.minDigits != 3 {
			t.Fatalf("ID=%s minDigits=%d，应为 pattern 推导的 3", id, pf.minDigits)
		}
		if !pf.Match("abc123") || !r.Pattern.MatchString("abc123") {
			t.Fatalf("ID=%s 自定义规则真实命中被预筛拒绝: %+v", id, pf)
		}
		// 同 ID 不同正则：\d{4} 推导 4，短输入不误放行。
		r2 := &Rule{ID: id, Pattern: regexp.MustCompile(`x\d{4}`)}
		pf2 := PrefilterFor(r2)
		if pf2 == nil || pf2.minDigits != 4 {
			t.Fatalf("ID=%s 自主推导 minDigits 异常: %+v", id, pf2)
		}
		if pf2.Match("x123") || !pf2.Match("x1234") {
			t.Fatalf("ID=%s 数字数量预筛异常: %+v", id, pf2)
		}
	}
	// 内置规则的性能优化仍保留：内置规则按 Pattern 推导出最小数字数。
	if pf := PrefilterFor(ruleMobile); pf == nil || pf.minDigits < 11 {
		t.Fatalf("cn_mobile 应保留 minDigits>=11 优化: %+v", pf)
	}
	if pf := PrefilterFor(ruleIDCard); pf == nil || pf.minDigits < 17 {
		t.Fatalf("cn_idcard 应保留 minDigits>=17 优化: %+v", pf)
	}
	if pf := PrefilterFor(ruleBankCard); pf == nil || pf.minDigits < 16 {
		t.Fatalf("bankcard 应保留 minDigits>=16 优化: %+v", pf)
	}
}

// FuzzPrefilterInvariant 属性/模糊测试核心不变量：
// 对任意输入 S，若规则正则 MatchString(S) 为 true，则预筛必须 Match(S) 为 true。
func FuzzPrefilterInvariant(f *testing.F) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)abc`),
		regexp.MustCompile(`(?i)sk`),
		regexp.MustCompile(`(?i)mysql://`),
		regexp.MustCompile(`(?:foo|bar)baz`),
		regexp.MustCompile(`a(b|c)?d`),
		regexp.MustCompile(`(?:ab){1,3}c`),
		regexp.MustCompile(`[a-z]x`),
		regexp.MustCompile(`\d+\.\d+`),
		regexp.MustCompile(`^start|end$`),
		regexp.MustCompile(`\bword\b`),
		regexp.MustCompile(`a*`),
		regexp.MustCompile(`(?:)`),
		regexp.MustCompile(`(?i)(?:[a-z0-9]\.)+(?:internal|corp|svc)`),
		regexp.MustCompile(`(?i)secret[_-]?token`),
		regexp.MustCompile(`\Qliteral.+*\E`),
		regexp.MustCompile(`(?i)(?-i:abc)def`),
	}
	rules := make([]*Rule, len(patterns))
	pfs := make([]*Prefilter, len(patterns))
	for i, re := range patterns {
		rules[i] = &Rule{ID: "fuzz", Pattern: re}
		pfs[i] = PrefilterFor(rules[i])
	}
	for _, seed := range []string{"", "abc", "ABC", "ſvc", "myſql://", "xKy", "sk", "foobarbaz", "word", "secret_token", "literal.+*", "中文abc", "a1.2", "end"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for i, re := range patterns {
			if !re.MatchString(s) {
				continue
			}
			if pfs[i] != nil && !pfs[i].Match(s) {
				t.Fatalf("预筛漏报: pattern=%q text=%q pf=%+v", re.String(), s, pfs[i])
			}
		}
	})
}
