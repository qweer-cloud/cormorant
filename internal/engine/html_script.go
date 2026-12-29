package engine

import (
	"strings"

	"cormorant/internal/domain"
)

type scriptTag struct {
	start, end int    // 内联内容区间 [start,end)
	src        string // 外链 src（无则空）
	srcPos     int    // src 值在原文中的偏移
}

// scriptTags 返回 HTML script 标签列表。只做标签级定位，不解析 JS；
// script 标签属性中的 > 由引号状态跳过。
func scriptTags(text string) []scriptTag {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "<script") {
		return nil
	}
	var tags []scriptTag
	for pos := 0; pos < len(lower); {
		i := strings.Index(lower[pos:], "<script")
		if i < 0 {
			break
		}
		open := pos + i
		after := open + len("<script")
		if after < len(lower) {
			c := lower[after]
			if c != '>' && c != '/' && c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				pos = after
				continue
			}
		}
		// 找开标签结束 >，跳过属性引号内的 >。
		contentStart := -1
		var quote byte
		for j := after; j < len(text); j++ {
			if quote != 0 {
				if text[j] == quote {
					quote = 0
				}
				continue
			}
			switch text[j] {
			case '"', '\'':
				quote = text[j]
			case '>':
				contentStart = j + 1
			}
			if contentStart >= 0 {
				break
			}
		}
		if contentStart < 0 {
			break
		}
		src, srcPos := scriptSrcAttr(text[after:contentStart-1], after)
		close := strings.Index(lower[contentStart:], "</script")
		if close < 0 {
			tags = append(tags, scriptTag{start: contentStart, end: len(text), src: src, srcPos: srcPos})
			break
		}
		contentEnd := contentStart + close
		tags = append(tags, scriptTag{start: contentStart, end: contentEnd, src: src, srcPos: srcPos})
		pos = contentEnd + len("</script")
	}
	return tags
}

// scriptSrcAttr 从开标签属性串里取 src 值及其在原文中的偏移。
func scriptSrcAttr(attrs string, base int) (string, int) {
	lower := strings.ToLower(attrs)
	for pos := 0; pos < len(lower); {
		i := strings.Index(lower[pos:], "src")
		if i < 0 {
			return "", 0
		}
		p := pos + i
		// 属性名边界：前一字符须为空白，后续须是空白或 =。
		if p > 0 && attrs[p-1] != ' ' && attrs[p-1] != '\t' && attrs[p-1] != '\r' && attrs[p-1] != '\n' {
			pos = p + 3
			continue
		}
		j := p + 3
		for j < len(attrs) && (attrs[j] == ' ' || attrs[j] == '\t') {
			j++
		}
		if j >= len(attrs) || attrs[j] != '=' {
			pos = p + 3
			continue
		}
		j++
		for j < len(attrs) && (attrs[j] == ' ' || attrs[j] == '\t') {
			j++
		}
		if j >= len(attrs) {
			return "", 0
		}
		if attrs[j] == '"' || attrs[j] == '\'' {
			q := attrs[j]
			end := strings.IndexByte(attrs[j+1:], q)
			if end < 0 {
				return "", 0
			}
			return attrs[j+1 : j+1+end], base + j + 1
		}
		end := j
		for end < len(attrs) && attrs[end] != ' ' && attrs[end] != '\t' && attrs[end] != '>' {
			end++
		}
		return attrs[j:end], base + j
	}
	return "", 0
}

// scriptRanges 返回 HTML 内联 script 内容区间 [start,end)。
func scriptRanges(text string) [][2]int {
	var ranges [][2]int
	for _, t := range scriptTags(text) {
		ranges = append(ranges, [2]int{t.start, t.end})
	}
	return ranges
}

func isHTMLChunk(meta ChunkMeta, source, path string) bool {
	if strings.Contains(strings.ToLower(meta.MimeType), "text/html") {
		return true
	}
	for _, s := range []string{meta.OriginPath, source, path} {
		lower := strings.ToLower(s)
		if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm") {
			return true
		}
	}
	return false
}

// partForMatch 给普通文件命中定部位：HTML script 块内为 script，其余沿用
// 解析层部位（HAR req/resp 不被覆盖）或 text。
func partForMatch(meta ChunkMeta, source, path string, ranges [][2]int, start int) string {
	if meta.Part != "" && meta.Part != string(domain.PartText) {
		return meta.Part
	}
	for _, r := range ranges {
		if start >= r[0] && start < r[1] {
			return string(domain.PartScript)
		}
	}
	if meta.Part != "" {
		return meta.Part
	}
	return string(domain.PartText)
}

func scriptRangesFor(meta ChunkMeta, source, path, text string) [][2]int {
	if !isHTMLChunk(meta, source, path) {
		return nil
	}
	return scriptRanges(text)
}
