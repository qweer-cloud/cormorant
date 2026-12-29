package rule

import (
	"regexp/syntax"
	"strings"
)

// Prefilter 是规则的廉价前置条件（P-1 字面量预筛）：
// 任一 Match 返回 false 时，该规则在本段文本上必然不可能产生命中，可跳过整条正则。
// 预筛只做必要条件的保守判定，不改变规则语义；无法保守推导时返回 nil（不预筛）。
type Prefilter struct {
	terms     []preTerm // 任一命中（match 必须包含其中至少一个字面量）
	minDigits int       // 文本至少包含的 ASCII 数字个数（0 表示不检查）
	// runClass/runMin：match 必须包含一段长度 >= runMin、字符全部落在
	// runClass 内的连续字节（runMin=0 表示不检查）。仅由 {n>=8} 的 ASCII
	// 字符类重复推导（如 USCC 的 {18}、JWT 段的 {8,}）。
	runClass    *[256]bool
	runMin      int
	runLongS    bool // 字符类含 s/S：文本含 ſ 时 run 检查保守放行
	runKelvin   bool // 字符类含 k/K：文本含 K 时 run 检查保守放行
	minMatchLen int  // 任意 match 的最小 rune 数（0 表示未知/不约束）
}

// preTerm 是一个必要字面量；fold 表示 ASCII 大小写不敏感。
type preTerm struct {
	s    string
	fold bool
}

// MinMatchLen 返回任意 match 的最小 rune 数下界（保守推导，0 表示无约束）。
// 引擎据此跳过长度不足以容纳内层 match 的回溯搜索。
func (p *Prefilter) MinMatchLen() int {
	if p == nil {
		return 0
	}
	return p.minMatchLen
}

// PrefilterFor 为规则构建字面量预筛：
//   - 从正则语法树推导每条分支必然包含的字面量（OpLiteral；?/* 等可空结构不产生约束）；
//   - Concat 选选择性最高的必要子条件；Alternate 取各分支必要字面量的并集（任一）；
//   - 对纯数字/字符集规则补充最小数字个数约束（仍需校验器与正则确认，仅作跳过条件）；
//   - 无字面量约束时回退到小字符类必要条件（如凭据规则的 [:=]）或
//     长字符类重复的连续段约束（如 USCC 的 {18}）。
//
// 推导只依据 Pattern 本身，不依据规则 ID。推导失败或无法得到任何必要约束时
// 返回 nil（不预筛，保守正确）。注意不做 syntax.Simplify：Simplify 会把
// (?:AKIA|ASIA|...) 公因子化为 A(?:KIA|SIA|...)，使必要字面量退化为单字符，
// 选择性尽失；未化简的语法树保留各分支完整字面量。
func PrefilterFor(r *Rule) *Prefilter {
	if r == nil || r.Pattern == nil {
		return nil
	}
	re, err := syntax.Parse(r.Pattern.String(), syntax.Perl)
	if err != nil {
		return nil
	}
	p := &Prefilter{
		terms:       simplifyTerms(deriveTerms(re)),
		minDigits:   deriveMinDigits(re),
		minMatchLen: deriveMinMatchLen(re),
	}
	if len(p.terms) == 0 && p.minDigits == 0 {
		p.terms = deriveClassTerms(re)
	}
	deriveRun(re, p)
	if len(p.terms) == 0 && p.minDigits == 0 && p.runMin == 0 && p.minMatchLen < 8 {
		return nil
	}
	return p
}

// deriveMinMatchLen 推导任意 match 的最小 rune 数（严格下界）：
// Literal 按 rune 数、CharClass/AnyChar 为 1、Concat 求和、Alternate 取最小、
// Repeat/Plus 按最小重复次数乘、Quest/Star/断言为 0、未知节点为 0。
func deriveMinMatchLen(re *syntax.Regexp) int {
	if re == nil {
		return 0
	}
	const capLen = 1 << 20
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return deriveMinMatchLen(re.Sub[0])
		}
		return 0
	case syntax.OpRepeat:
		if len(re.Sub) != 1 || re.Min <= 0 {
			return 0
		}
		sub := deriveMinMatchLen(re.Sub[0])
		if sub <= 0 || re.Min > capLen/sub {
			if sub > 0 {
				return capLen
			}
			return 0
		}
		return re.Min * sub
	case syntax.OpConcat:
		total := 0
		for _, sub := range re.Sub {
			total += deriveMinMatchLen(sub)
			if total >= capLen {
				return capLen
			}
		}
		return total
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return 0
		}
		min := -1
		for _, sub := range re.Sub {
			d := deriveMinMatchLen(sub)
			if min < 0 || d < min {
				min = d
			}
		}
		if min < 0 {
			return 0
		}
		return min
	default:
		return 0
	}
}

// deriveClassTerms 在无字面量约束时，从 Concat 链上找一个小的 ASCII 字符类
// 作为必要条件：match 必须包含该类中的至少一个字符（如凭据赋值的 [:=]）。
// 只沿 Capture/Plus/Repeat(min>=1)/Concat 下钻（这些位置的子条件对整体必要），
// 不进 Alternate 分支与可空结构。字符类超过 8 个不同 ASCII 字符时不采用
// （选择性太低）；含非 ASCII 字符（含 (?i) 展开的 ſ/K）时保守放弃。
func deriveClassTerms(re *syntax.Regexp) []preTerm {
	var best []preTerm
	var walk func(re *syntax.Regexp)
	walk = func(re *syntax.Regexp) {
		if re == nil {
			return
		}
		switch re.Op {
		case syntax.OpCharClass:
			if ts := classTerms(re); len(ts) > 0 && (best == nil || len(ts) < len(best)) {
				best = ts
			}
		case syntax.OpConcat:
			for _, sub := range re.Sub {
				walk(sub)
			}
		case syntax.OpCapture, syntax.OpPlus:
			if len(re.Sub) == 1 {
				walk(re.Sub[0])
			}
		case syntax.OpRepeat:
			if re.Min >= 1 && len(re.Sub) == 1 {
				walk(re.Sub[0])
			}
		}
	}
	walk(re)
	return best
}

// classTerms 把小 ASCII 字符类展开为单字符必要字面量集合。
func classTerms(re *syntax.Regexp) []preTerm {
	if len(re.Rune) == 0 || len(re.Rune)%2 != 0 {
		return nil
	}
	fold := re.Flags&syntax.FoldCase != 0
	seen := map[byte]bool{}
	var chars []byte
	for i := 0; i < len(re.Rune); i += 2 {
		lo, hi := re.Rune[i], re.Rune[i+1]
		if lo < 0 || hi > 0x7f || hi < lo || hi-lo > 8 {
			return nil
		}
		for c := lo; c <= hi; c++ {
			b := byte(c)
			if fold && b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if !seen[b] {
				seen[b] = true
				chars = append(chars, b)
			}
		}
	}
	if len(chars) == 0 || len(chars) > 8 {
		return nil
	}
	out := make([]preTerm, len(chars))
	for i, b := range chars {
		// 无字母的项不需要折叠扫描（如 [:=]）。
		out[i] = preTerm{s: string([]byte{b}), fold: fold && b >= 'a' && b <= 'z'}
	}
	return out
}

// deriveRun 找 Concat 链上 {n>=8} 的 ASCII 字符类重复：match 必须包含一段
// 长度 >= n、字符全在该类内的连续字节。取 n 最大者（选择性最高）。
// 字符类含 (?i) 展开的 ſ/K 时记录变体标志，Match 时保守放行。
func deriveRun(re *syntax.Regexp, p *Prefilter) {
	var walk func(re *syntax.Regexp)
	walk = func(re *syntax.Regexp) {
		if re == nil {
			return
		}
		switch re.Op {
		case syntax.OpConcat:
			for _, sub := range re.Sub {
				walk(sub)
			}
		case syntax.OpCapture, syntax.OpPlus:
			if len(re.Sub) == 1 {
				walk(re.Sub[0])
			}
		case syntax.OpRepeat:
			if re.Min < 8 || len(re.Sub) != 1 || re.Min <= p.runMin {
				if re.Min >= 1 && len(re.Sub) == 1 {
					walk(re.Sub[0])
				}
				return
			}
			sub := re.Sub[0]
			if sub.Op != syntax.OpCharClass || len(sub.Rune) == 0 || len(sub.Rune)%2 != 0 {
				walk(sub)
				return
			}
			var table [256]bool
			longS, kelvin := false, false
			for i := 0; i < len(sub.Rune); i += 2 {
				lo, hi := sub.Rune[i], sub.Rune[i+1]
				if lo == hi && lo == 'ſ' {
					longS = true
					continue
				}
				if lo == hi && lo == 'K' {
					kelvin = true
					continue
				}
				if lo < 0 || hi > 0x7f || hi < lo {
					return
				}
				for c := lo; c <= hi; c++ {
					table[byte(c)] = true
				}
			}
			p.runClass = &table
			p.runMin = re.Min
			p.runLongS = longS
			p.runKelvin = kelvin
		}
	}
	walk(re)
}

// deriveMinDigits 从正则语法树推导“任意匹配都必须包含的最少 ASCII 数字个数”。
// 只做可严格证明的下界推导，任何无法证明的分支/节点返回 0（禁用该条件）：
//   - Literal 统计其中数字字符个数（数字不受大小写折叠影响）；
//   - CharClass 仅当类内全部字符都是 ASCII 数字时贡献 1；
//   - Concat 求和、Alternate 取各分支最小值、Repeat/Plus 按最小重复次数乘；
//   - 其他节点（Any/Assert/Star/Quest/未知）贡献 0，保守禁用。
func deriveMinDigits(re *syntax.Regexp) int {
	if re == nil {
		return 0
	}
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			if r >= '0' && r <= '9' {
				n++
			}
		}
		return n
	case syntax.OpCharClass:
		if len(re.Rune) == 0 || len(re.Rune)%2 != 0 {
			return 0
		}
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo < '0' || hi > '9' || hi < lo {
				return 0
			}
		}
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return deriveMinDigits(re.Sub[0])
		}
		return 0
	case syntax.OpRepeat:
		if len(re.Sub) != 1 || re.Min <= 0 {
			return 0
		}
		sub := deriveMinDigits(re.Sub[0])
		if sub <= 0 {
			return 0
		}
		if re.Min > 1_000_000/sub {
			return 0
		}
		return re.Min * sub
	case syntax.OpConcat:
		total := 0
		for _, sub := range re.Sub {
			d := deriveMinDigits(sub)
			if d <= 0 {
				continue
			}
			if total > 1_000_000-d {
				return 0
			}
			total += d
		}
		return total
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return 0
		}
		min := -1
		for _, sub := range re.Sub {
			d := deriveMinDigits(sub)
			if min < 0 || d < min {
				min = d
			}
		}
		if min < 0 {
			return 0
		}
		return min
	default:
		return 0
	}
}

func deriveTerms(re *syntax.Regexp) []preTerm {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		s, fold, ok := literalTerm(re.Rune, re.Flags&syntax.FoldCase != 0)
		if !ok {
			return nil
		}
		return []preTerm{{s: s, fold: fold}}
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return deriveTerms(re.Sub[0])
		}
		return nil
	case syntax.OpPlus:
		if len(re.Sub) == 1 {
			return deriveTerms(re.Sub[0])
		}
		return nil
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return deriveTerms(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		var best []preTerm
		bestScore := 0
		consider := func(ts []preTerm) {
			ts = simplifyTerms(ts)
			if len(ts) == 0 {
				return
			}
			if sc := scoreTerms(ts); best == nil || sc > bestScore {
				best, bestScore = ts, sc
			}
		}
		for _, sub := range re.Sub {
			consider(deriveTerms(sub))
		}
		// 相邻子条件拼接：左子条件的后缀项与右子条件的前缀项在 match 中
		// 必然相邻出现，拼接后仍是必要字面量（如 l+(?:an|ocal) 还原为
		// lan|local、/+(?:home|root|...) 还原为 /home|/root|...），
		// 避免语法树公因子化把必要条件退化成单字符。
		for i := 0; i+1 < len(re.Sub); i++ {
			suf := deriveSuffixTerms(re.Sub[i])
			pre := derivePrefixTerms(re.Sub[i+1])
			if len(suf) == 0 || len(pre) == 0 || len(suf)*len(pre) > 32 {
				continue
			}
			var merged []preTerm
			for _, a := range suf {
				for _, b := range pre {
					t := preTerm{s: a.s + b.s, fold: a.fold || b.fold}
					if t.fold {
						t.s = lowerASCII(t.s)
					}
					if len(t.s) <= 64 {
						merged = append(merged, t)
					}
				}
			}
			consider(merged)
		}
		return best
	case syntax.OpAlternate:
		var out []preTerm
		for _, sub := range re.Sub {
			ts := deriveTerms(sub)
			if len(ts) == 0 {
				// 任一分支无必要字面量，则整体无必要条件。
				return nil
			}
			out = append(out, ts...)
		}
		return simplifyTerms(out)
	default:
		return nil
	}
}

// derivePrefixTerms 推导“match 必然以其中之一开头”的字面量集合；
// 任一分支无法保证时返回 nil。只做可严格证明的推导。
func derivePrefixTerms(re *syntax.Regexp) []preTerm {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		s, fold, ok := literalTerm(re.Rune, re.Flags&syntax.FoldCase != 0)
		if !ok {
			return nil
		}
		return []preTerm{{s: s, fold: fold}}
	case syntax.OpCharClass:
		return classTerms(re)
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return derivePrefixTerms(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return derivePrefixTerms(re.Sub[0])
		}
	case syntax.OpConcat:
		if len(re.Sub) > 0 {
			return derivePrefixTerms(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out []preTerm
		for _, sub := range re.Sub {
			ts := derivePrefixTerms(sub)
			if len(ts) == 0 {
				return nil
			}
			out = append(out, ts...)
		}
		return simplifyEdgeTerms(out, true)
	}
	return nil
}

// deriveSuffixTerms 推导“match 必然以其中之一结尾”的字面量集合。
func deriveSuffixTerms(re *syntax.Regexp) []preTerm {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		s, fold, ok := literalTerm(re.Rune, re.Flags&syntax.FoldCase != 0)
		if !ok {
			return nil
		}
		return []preTerm{{s: s, fold: fold}}
	case syntax.OpCharClass:
		return classTerms(re)
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return deriveSuffixTerms(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return deriveSuffixTerms(re.Sub[0])
		}
	case syntax.OpConcat:
		if len(re.Sub) > 0 {
			return deriveSuffixTerms(re.Sub[len(re.Sub)-1])
		}
	case syntax.OpAlternate:
		var out []preTerm
		for _, sub := range re.Sub {
			ts := deriveSuffixTerms(sub)
			if len(ts) == 0 {
				return nil
			}
			out = append(out, ts...)
		}
		return simplifyEdgeTerms(out, false)
	}
	return nil
}

// simplifyEdgeTerms 去重并移除冗余前缀/后缀项：前缀项 B 若以另一项 A 开头，
// 以 B 开头必然以 A 开头，B 可删除（后缀同理）。注意不能用子串关系，
// 如前缀集 {h, ithub_pat_} 中 h 只是后者的子串而非前缀，删除后者会漏筛。
func simplifyEdgeTerms(ts []preTerm, prefix bool) []preTerm {
	if len(ts) == 0 {
		return nil
	}
	var uniq []preTerm
	for _, t := range ts {
		if t.s == "" {
			continue
		}
		dup := false
		for _, u := range uniq {
			if u == t {
				dup = true
				break
			}
		}
		if !dup {
			uniq = append(uniq, t)
		}
	}
	out := uniq[:0]
	for i, t := range uniq {
		redundant := false
		for j, u := range uniq {
			if i == j || t.fold != u.fold || len(u.s) >= len(t.s) {
				continue
			}
			if prefix && strings.HasPrefix(t.s, u.s) {
				redundant = true
				break
			}
			if !prefix && strings.HasSuffix(t.s, u.s) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, t)
		}
	}
	return out
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// literalTerm 把 OpLiteral 转成字面量条件；FoldCase 仅支持全 ASCII 字面量。
// 无 ASCII 字母的字面量（如 "://"、"-----"）折叠与否等价，标记为精确匹配
// 以走 strings.Contains 快路径。
func literalTerm(runes []rune, fold bool) (string, bool, bool) {
	if len(runes) == 0 {
		return "", false, false
	}
	var b strings.Builder
	hasLetter := false
	for _, r := range runes {
		if fold {
			if r > 0x7f {
				return "", false, false
			}
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		}
		b.WriteRune(r)
	}
	s := b.String()
	if s == "" {
		return "", false, false
	}
	return s, fold && hasLetter, true
}

// scoreTerms 比较两个必要条件的取舍（Concat 取 score 更大者）。
// 选择性主要由最短字面量决定（单字符项如 "."、"="、"_" 在普通文本里几乎
// 必然出现，预筛形同虚设），项数越多逐项扫描越贵作次要惩罚。
// 最短长度封顶 4：再长对跳过率的边际收益小，不值得为它扫一堆分支项
// （如 oss_url 的域名分支 vs 单项 "http"）。
func scoreTerms(ts []preTerm) int {
	minLen, maxLen := len(ts[0].s), 0
	for _, t := range ts {
		if len(t.s) < minLen {
			minLen = len(t.s)
		}
		if len(t.s) > maxLen {
			maxLen = len(t.s)
		}
	}
	if minLen > 4 {
		minLen = 4
	}
	if maxLen > 16 {
		maxLen = 16
	}
	return minLen*100 - len(ts)*5 + maxLen
}

// simplifyTerms 去重并移除冗余项：同类别下若项 A 是项 B 的子串，包含 B 必然包含 A，
// 因此 B 可删除（保留更短、更易满足的 A，不丢失“至少包含其一”的必要性）。
func simplifyTerms(ts []preTerm) []preTerm {
	if len(ts) == 0 {
		return nil
	}
	uniq := make([]preTerm, 0, len(ts))
	for _, t := range ts {
		if t.s == "" {
			continue
		}
		dup := false
		for _, u := range uniq {
			if u == t {
				dup = true
				break
			}
		}
		if !dup {
			uniq = append(uniq, t)
		}
	}
	out := uniq[:0]
	for i, t := range uniq {
		redundant := false
		for j, u := range uniq {
			if i == j || t.fold != u.fold {
				continue
			}
			if len(u.s) < len(t.s) && strings.Contains(t.s, u.s) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, t)
		}
	}
	return out
}

// textFacts 是一段文本的共享预筛事实：首字节存在性、数字个数、折叠变体存在性。
// 多条规则的预筛共享同一份，避免每条规则各自全量扫描文本。
type textFacts struct {
	present       [256]bool
	scanned       [256]bool // present 中已实际扫描过的字节（区分未扫与扫过不存在）
	digits        int       // 已统计的数字个数（达到上限即停，可能小于真实值）
	hasLongS      bool      // 文本含 ſ（U+017F）
	longSScanned  bool
	hasKelvin     bool // 文本含 K（U+212A）
	kelvinScanned bool
}

// Match 返回该段文本是否满足前置条件（false 表示可安全跳过该规则）。
func (p *Prefilter) Match(text string) bool {
	if p == nil {
		return true
	}
	var f textFacts
	p.scanFacts(text, &f, true)
	return p.matchFacts(text, &f)
}

// scanFacts 为本预筛需要的首字节/数字/变体填充事实（IndexByte 走 memchr 快路径）。
func (p *Prefilter) scanFacts(text string, f *textFacts, countDigits bool) {
	for _, t := range p.terms {
		b := t.s[0]
		scanByte(text, f, b)
		if t.fold && b >= 'a' && b <= 'z' {
			scanByte(text, f, b-'a'+'A')
		}
		if t.fold && strings.IndexByte(t.s, 's') >= 0 {
			scanLongS(text, f)
		}
		if t.fold && strings.IndexByte(t.s, 'k') >= 0 {
			scanKelvin(text, f)
		}
	}
	if p.runLongS {
		scanLongS(text, f)
	}
	if p.runKelvin {
		scanKelvin(text, f)
	}
	if countDigits && p.minDigits > f.digits {
		f.digits = countDigitsUpTo(text, p.minDigits)
	}
}

func scanByte(text string, f *textFacts, b byte) {
	if f.scanned[b] {
		return
	}
	f.scanned[b] = true
	f.present[b] = strings.IndexByte(text, b) >= 0
}

func scanLongS(text string, f *textFacts) {
	if !f.longSScanned {
		f.longSScanned = true
		f.hasLongS = strings.Contains(text, "ſ")
	}
}

func scanKelvin(text string, f *textFacts) {
	if !f.kelvinScanned {
		f.kelvinScanned = true
		f.hasKelvin = strings.Contains(text, "K")
	}
}

func (p *Prefilter) matchFacts(text string, f *textFacts) bool {
	if len(p.terms) > 0 {
		matched := false
		for _, t := range p.terms {
			if !termFirstBytePresent(t, f) {
				continue
			}
			if len(t.s) == 1 {
				matched = true
				break
			}
			if t.fold {
				if containsFoldASCIIFacts(text, t.s, f.hasLongS, f.hasKelvin) {
					matched = true
					break
				}
			} else if strings.Contains(text, t.s) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if p.minDigits > 0 && f.digits < p.minDigits {
		return false
	}
	if p.runMin > 0 {
		if (p.runLongS && f.hasLongS) || (p.runKelvin && f.hasKelvin) {
			return true
		}
		run := 0
		for i := 0; i < len(text); i++ {
			if p.runClass[text[i]] {
				run++
				if run >= p.runMin {
					return true
				}
			} else {
				run = 0
			}
		}
		return false
	}
	return true
}

// termFirstBytePresent 判断项的首字节是否可能出现在文本中；
// fold 项首字母为 s/k 时 ſ/K 变体也算可能出现（保守不跳过）。
func termFirstBytePresent(t preTerm, f *textFacts) bool {
	b := t.s[0]
	if f.present[b] {
		return true
	}
	if t.fold && b >= 'a' && b <= 'z' && f.present[b-'a'+'A'] {
		return true
	}
	if t.fold {
		if t.s[0] == 's' && f.hasLongS {
			return true
		}
		if t.s[0] == 'k' && f.hasKelvin {
			return true
		}
	}
	return false
}

// PrefilterSet 是一组规则预筛的共享求值器：首字节存在性、数字个数与折叠
// 变体只扫描一次，逐规则复用。引擎每段文本调用一次 MatchAll。
type PrefilterSet struct {
	pfs       []*Prefilter
	maxDigits int
}

// NewPrefilterSet 构建共享求值器（pfs 可含 nil，表示该规则不预筛）。
func NewPrefilterSet(pfs []*Prefilter) *PrefilterSet {
	s := &PrefilterSet{pfs: pfs}
	for _, p := range pfs {
		if p != nil && p.minDigits > s.maxDigits {
			s.maxDigits = p.minDigits
		}
	}
	return s
}

// MatchAll 返回与 pfs 等长的逐规则预筛结果（nil 预筛恒为 true）。
func (s *PrefilterSet) MatchAll(text string) []bool {
	if s == nil {
		return nil
	}
	out := make([]bool, len(s.pfs))
	var f textFacts
	for _, p := range s.pfs {
		if p != nil {
			p.scanFacts(text, &f, false)
		}
	}
	if s.maxDigits > 0 {
		f.digits = countDigitsUpTo(text, s.maxDigits)
	}
	for i, p := range s.pfs {
		out[i] = p == nil || p.matchFacts(text, &f)
	}
	return out
}

// countDigitsUpTo 统计数字个数，达到 limit 即早停（大文本不必全量扫描）。
// 用 IndexAny 跳到下一个数字，避免逐字节 Go 循环扫完整段无数字文本。
func countDigitsUpTo(s string, limit int) int {
	n, pos := 0, 0
	for n < limit && pos < len(s) {
		i := strings.IndexAny(s[pos:], "0123456789")
		if i < 0 {
			break
		}
		n++
		pos += i + 1
	}
	return n
}

func containsFoldASCII(s, lower string) bool {
	return containsFoldASCIIFacts(s, lower,
		strings.Contains(s, "ſ"), strings.Contains(s, "K"))
}

func containsFoldASCIIFacts(s, lower string, hasLongS, hasKelvin bool) bool {
	if containsFoldASCIIBytes(s, lower) {
		return true
	}
	// Go regexp 的 (?i) 使用 Unicode SimpleFold：ASCII 字母 s/k 还能匹配
	// 长 s（U+017F）与 Kelvin 符号（U+212A）。仅在文本确含这些变体且条件需要时
	// 做一次替换重试，避免对普通中文/Unicode 文本增加扫描成本。
	needS := hasLongS && strings.IndexByte(lower, 's') >= 0
	needK := hasKelvin && strings.IndexByte(lower, 'k') >= 0
	if !needS && !needK {
		return false
	}
	t := s
	if needS {
		t = strings.ReplaceAll(t, "ſ", "s")
	}
	if needK {
		t = strings.ReplaceAll(t, "K", "k")
	}
	return containsFoldASCIIBytes(t, lower)
}

var foldByteTable = func() (t [256]byte) {
	for i := range t {
		t[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			t[i] = byte(i) + 'a' - 'A'
		}
	}
	return t
}()

// containsFoldASCIIBytes 只做 ASCII 大小写折叠的子串检索（Boyer-Moore-Horspool：
// 按模式尾字节跳跃，避免朴素 O(n·m) 逐位置比较；折叠后字节等价类一致）。
func containsFoldASCIIBytes(s, lower string) bool {
	n := len(lower)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	if n == 1 {
		c := lower[0]
		return strings.IndexByte(s, c) >= 0 ||
			(c >= 'a' && c <= 'z' && strings.IndexByte(s, c-'a'+'A') >= 0)
	}
	var skip [256]byte
	skipVal := byte(255)
	if n < 255 {
		skipVal = byte(n)
	}
	for i := range skip {
		skip[i] = skipVal
	}
	for i := 0; i < n-1; i++ {
		v := n - 1 - i
		if v > 255 {
			v = 255
		}
		skip[lower[i]] = byte(v)
	}
	for i := 0; i+n <= len(s); {
		ok := true
		for j := n - 1; j >= 0; j-- {
			if foldByteTable[s[i+j]] != lower[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
		i += int(skip[foldByteTable[s[i+n-1]]])
	}
	return false
}
