package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// jsonSpan 记录 JSON 标量值在原文中的字节区间及其 JSON 路径。
type jsonSpan struct {
	start, end int
	path       string
}

const maxJSONDepth = 10000

// jsonValueSpans 解析整段 JSON 文本，返回所有标量值的路径（如 $.data.list[0].phone）。
// 不是合法 JSON、存在尾随内容或嵌套超过上限时返回 nil，由调用方回退到普通文本轨道
// （命中本身不丢，只是没有 JSONPath）。迭代遍历，不按嵌套深度递归。
func jsonValueSpans(text string) []jsonSpan {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var spans []jsonSpan
	type frame struct {
		kind         byte // '{' 或 '['
		path         string
		index        int
		pendingKey   string
		expectingKey bool
	}
	var stack []frame
	valuePath := func() string {
		if len(stack) == 0 {
			return "$"
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' {
			return top.path + formatJSONKey(top.pendingKey)
		}
		return fmt.Sprintf("%s[%d]", top.path, top.index)
	}
	afterValue := func() {
		if len(stack) == 0 {
			return
		}
		top := &stack[len(stack)-1]
		if top.kind == '[' {
			top.index++
		} else {
			top.expectingKey = true
			top.pendingKey = ""
		}
	}
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		after := int(dec.InputOffset())
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return nil
				}
				stack = append(stack, frame{
					kind: byte(v), path: valuePath(), expectingKey: v == '{',
				})
			case '}', ']':
				if len(stack) == 0 {
					return nil
				}
				stack = stack[:len(stack)-1]
				afterValue()
			default:
				return nil
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1].kind == '{' && stack[len(stack)-1].expectingKey {
				stack[len(stack)-1].pendingKey = v
				stack[len(stack)-1].expectingKey = false
				continue
			}
			raw := text[prev:after]
			if rel := strings.IndexByte(raw, '"'); rel >= 0 && after-1 > prev+rel+1 {
				spans = append(spans, jsonSpan{start: prev + rel + 1, end: after - 1, path: valuePath()})
			}
			afterValue()
		case json.Number:
			raw := text[prev:after]
			left := len(raw) - len(strings.TrimLeft(raw, " \t\r\n"))
			start := prev + left
			end := start + len(strings.TrimSpace(raw))
			if end > start {
				spans = append(spans, jsonSpan{start: start, end: end, path: valuePath()})
			}
			afterValue()
		default: // bool / nil
			afterValue()
		}
	}
	if len(stack) != 0 {
		return nil
	}
	return spans
}

// formatJSONKey 把对象键格式化为路径片段：合法标识符用 .key，其余（含空键）
// 用 ["key"] 且键按 JSON 字符串转义（不用 Go strconv.Quote 的 \x.. 形式）。
func formatJSONKey(key string) string {
	if key == "" {
		return `[""]`
	}
	ok := true
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		ok = false
		break
	}
	if ok {
		return "." + key
	}
	enc, err := json.Marshal(key)
	if err != nil {
		return `[""]`
	}
	return "[" + string(enc) + "]"
}

// jsonPathAt 找到包含字节偏移 pos 的 JSON 标量路径。
func jsonPathAt(spans []jsonSpan, pos int) string {
	if len(spans) == 0 {
		return ""
	}
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end > pos })
	if i < len(spans) && pos >= spans[i].start && pos < spans[i].end {
		return spans[i].path
	}
	return ""
}
