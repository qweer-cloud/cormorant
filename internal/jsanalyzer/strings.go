// 本文件中的 JS 字符串解码逻辑修改自 praetorian-inc/jsluice strings.go
// （commit 92b7579cd38ec2fffc0c1da7c4716bd7e5108d8f，MIT License，
// Copyright (c) 2023 Bishop Fox；上游 BishopFox/jsluice
// commit 0ddfab153e060a9eeaded4d8669233f7c071e7e4，MIT License，同版权）。
// 2026-12-27 硬化修改：重写 Unescape 为单遍扫描，正确处理代理对、\0、
// 行续接、八进制转义、非法 \x/\u 序列与超范围码点（A-M24）。
// 完整 MIT License 文本与版权声明见根目录 THIRD_PARTY_NOTICES.md。
package jsanalyzer

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// DecodeString 解码带引号/反引号的 JS 字符串字面量。
func DecodeString(in string) string {
	return Unescape(dequote(in))
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// Unescape 解码不带头尾引号的 JS 字符串转义序列。
func Unescape(in string) string {
	if !strings.Contains(in, "\\") {
		return in
	}
	var b strings.Builder
	b.Grow(len(in))
	for i := 0; i < len(in); i++ {
		if in[i] != '\\' || i+1 >= len(in) {
			b.WriteByte(in[i])
			continue
		}
		c := in[i+1]
		switch c {
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'v':
			b.WriteByte('\v')
			i++
		case '\n': // 行续接
			i++
		case '\r':
			i++
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			// \0 后不跟数字是 NUL；否则为旧式八进制转义（最多 3 位）。
			if c == '0' && (i+2 >= len(in) || in[i+2] < '0' || in[i+2] > '9') {
				b.WriteByte(0)
				i++
				continue
			}
			val := 0
			n := 0
			for n < 3 && i+1+n < len(in) && in[i+1+n] >= '0' && in[i+1+n] <= '7' {
				val = val*8 + int(in[i+1+n]-'0')
				n++
			}
			b.WriteRune(rune(val))
			i += n
		case 'x':
			if i+3 < len(in) &&
				isHexDigit(in[i+2]) && isHexDigit(in[i+3]) {
				val, _ := strconv.ParseInt(in[i+2:i+4], 16, 32)
				b.WriteRune(rune(val))
				i += 3
			} else {
				// 非法 \x 序列：保留 x 本身，不吞后续字符。
				b.WriteByte('x')
				i++
			}
		case 'u':
			if i+2 < len(in) && in[i+2] == '{' {
				if close := strings.IndexByte(in[i+3:], '}'); close > 0 && close <= 6 {
					if val, err := strconv.ParseInt(in[i+3:i+3+close], 16, 32); err == nil {
						if val < 0 || val > 0x10FFFF || (val >= 0xD800 && val <= 0xDFFF) {
							b.WriteRune(utf8.RuneError)
						} else {
							b.WriteRune(rune(val))
						}
						i += 3 + close
						continue
					}
				}
				b.WriteByte('u')
				i++
				continue
			}
			if i+6 <= len(in) {
				hex := in[i+2 : i+6]
				if len(hex) == 4 && isHexDigit(hex[0]) && isHexDigit(hex[1]) &&
					isHexDigit(hex[2]) && isHexDigit(hex[3]) {
					val, _ := strconv.ParseInt(hex, 16, 32)
					i += 5
					// 高代理后跟 \uDC00-\uDFFF 低代理时合并为单个码点。
					if val >= 0xD800 && val <= 0xDBFF && i+7 <= len(in) &&
						in[i+1] == '\\' && in[i+2] == 'u' {
						loHex := in[i+3 : i+7]
						if len(loHex) == 4 {
							if lo, err := strconv.ParseInt(loHex, 16, 32); err == nil &&
								lo >= 0xDC00 && lo <= 0xDFFF {
								b.WriteRune(rune(0x10000 + (val-0xD800)*0x400 + (lo - 0xDC00)))
								i += 6
								continue
							}
						}
					}
					if val >= 0xD800 && val <= 0xDFFF {
						b.WriteRune(utf8.RuneError)
					} else {
						b.WriteRune(rune(val))
					}
					continue
				}
			}
			b.WriteByte('u')
			i++
		default:
			// \' \" \\ \` \$ 等恒等转义：取字符本身（多字节字符完整保留）。
			_, size := utf8.DecodeRuneInString(in[i+1:])
			b.WriteString(in[i+1 : i+1+size])
			i += size
		}
	}
	return b.String()
}

func dequote(in string) string {
	if len(in) < 2 || in[0] != in[len(in)-1] || !strings.ContainsRune("'\"`", rune(in[0])) {
		return in
	}
	return in[1 : len(in)-1]
}
