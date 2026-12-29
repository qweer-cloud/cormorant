package rule

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isAlnum(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func prevByte(s string, i int) byte {
	if i <= 0 || i > len(s) {
		return 0
	}
	return s[i-1]
}

func nextByte(s string, i int) byte {
	if i < 0 || i >= len(s) {
		return 0
	}
	return s[i]
}

// keywordBoundaryOK 判断窗口内 [pos,pos+kwLen) 的关键词出现是否满足词边界：
// ASCII 关键词要求前后不是字母数字下划线（驼峰过渡视为边界，如 secretKey 中的
// secret、myIPAddr 中的 ip）；含非 ASCII 的关键词（如中文）无空格分词，
// 允许汉字相邻，仅拒绝 ASCII 字母数字紧贴。
func keywordBoundaryOK(win string, pos, kwLen int, kw string) bool {
	ascii := true
	for i := 0; i < len(kw); i++ {
		if kw[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if pos > 0 {
		r, _ := utf8.DecodeLastRuneInString(win[:pos])
		if ascii {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				// 驼峰过渡：前为小写/数字且关键词首字母在原文为大写。
				first, _ := utf8.DecodeRuneInString(win[pos:])
				if !((unicode.IsLower(r) || unicode.IsDigit(r)) && unicode.IsUpper(first)) {
					return false
				}
			}
		} else if r < 0x80 && (isAlnum(byte(r)) || r == '_') {
			return false
		}
	}
	end := pos + kwLen
	if end < len(win) {
		r, _ := utf8.DecodeRuneInString(win[end:])
		if ascii {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				last, _ := utf8.DecodeLastRuneInString(win[:end])
				if !(unicode.IsLower(last) && unicode.IsUpper(r)) {
					return false
				}
			}
		} else if r < 0x80 && (isAlnum(byte(r)) || r == '_') {
			return false
		}
	}
	return true
}

// hasKeyword 在 [start-radius, end+radius] 窗口内做大小写不敏感关键词查找，
// 要求词边界（避免 script/description 中的 ip、loss 中的 oss、capital 中的 api
// 这类子串误提权），返回命中的关键词。中文关键词允许汉字相邻。
func hasKeyword(text string, start, end, radius int, kws ...string) string {
	lo := start - radius
	if lo < 0 {
		lo = 0
	}
	hi := end + radius
	if hi > len(text) {
		hi = len(text)
	}
	win := text[lo:hi]
	low := strings.ToLower(win)
	// ToLower 可能改变字节长度（个别 Unicode 字符），此时偏移不可靠，
	// 退化为子串查找（保守保留旧行为，避免错位边界判定）。
	sameLen := len(low) == len(win)
	for _, k := range kws {
		lk := strings.ToLower(k)
		if lk == "" {
			continue
		}
		if !sameLen {
			if strings.Contains(low, lk) {
				return k
			}
			continue
		}
		for from := 0; from+len(lk) <= len(low); {
			p := strings.Index(low[from:], lk)
			if p < 0 {
				break
			}
			abs := from + p
			if keywordBoundaryOK(win, abs, len(lk), lk) {
				return k
			}
			from = abs + 1
		}
	}
	return ""
}

// digitRunBounds 返回包含 [s,e) 的连续 ASCII 数字串边界（s/e 本身应为数字段）。
func digitRunBounds(text string, s, e int) (int, int) {
	lo := s
	for lo > 0 && isDigit(text[lo-1]) {
		lo--
	}
	hi := e
	for hi < len(text) && isDigit(text[hi]) {
		hi++
	}
	return lo, hi
}

// embeddedDigitInfo 判断候选是否嵌在更长连续数字串中：
// embedded=前后有紧贴数字；touches=候选贴住数字串一端（前缀或后缀），
// 中段子串不贴端——数字型内层命中只接受贴端候选，抑制订单号中段挖掘误报。
func embeddedDigitInfo(text string, s, e int) (embedded, touches bool, runLen int) {
	lo, hi := digitRunBounds(text, s, e)
	runLen = hi - lo
	embedded = lo < s || hi > e
	touches = lo == s || hi == e
	return embedded, touches, runLen
}

func allSameChar(s string) bool {
	if s == "" {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// luhnValid 校验数字串的 Luhn 校验和。
func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		n := int(c - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
