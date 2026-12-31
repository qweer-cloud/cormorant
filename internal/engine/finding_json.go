package engine

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// numericMetaKeys 是 meta 中语义为整数的键：内部统一存字符串，
// JSON 输出时转数字，免得脚本消费方逐个强转。
var numericMetaKeys = map[string]bool{
	"start_byte": true, "end_byte": true,
	"start_line": true, "end_line": true,
	"start_column": true, "end_column": true,
	"confidence": true, "dynamic_placeholders": true,
	"count": true, "hit_count": true, "line": true, "column": true,
}

// boolMetaKeys 是 meta 中语义为布尔的键（内部存 "true"/"false"）。
var boolMetaKeys = map[string]bool{
	"prefix_unresolved": true, "static_resource": true,
	"loose": true, "url_static": true,
}

// TypedMeta 把字符串 meta 转为 JSON 原生类型（数字/布尔键按语义转换，
// 其余保持字符串）。CLI JSON 与 MCP 共用同一口径。
func TypedMeta(meta map[string]string) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]any, len(meta))
	for k, v := range meta {
		switch {
		case numericMetaKeys[k]:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				out[k] = n
				continue
			}
			out[k] = v
		case boolMetaKeys[k] && (v == "true" || v == "false"):
			out[k] = v == "true"
		default:
			out[k] = v
		}
	}
	return out
}

func (f Finding) MarshalJSON() ([]byte, error) {
	type Alias Finding
	aux := struct {
		Alias
		Meta map[string]any `json:"meta,omitempty"`
	}{Alias: Alias(f)}
	aux.Meta = TypedMeta(f.Meta)
	return marshalNoEscapeHTML(aux)
}

func (f *Finding) UnmarshalJSON(data []byte) error {
	type Alias Finding
	aux := struct {
		*Alias
		Meta map[string]any `json:"meta,omitempty"`
	}{Alias: (*Alias)(f)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if len(aux.Meta) > 0 {
		f.Meta = make(map[string]string, len(aux.Meta))
		for k, v := range aux.Meta {
			switch t := v.(type) {
			case string:
				f.Meta[k] = t
			case float64:
				f.Meta[k] = strconv.FormatInt(int64(t), 10)
			case bool:
				f.Meta[k] = strconv.FormatBool(t)
			default:
				b, _ := json.Marshal(t)
				f.Meta[k] = string(b)
			}
		}
	}
	return nil
}

// MarshalJSON 输出 source 时统一正斜杠（Windows 路径反斜杠对脚本不友好），
// 并附 source_file 平字段与 source 同值，方便直接取文件路径。
func (l Location) MarshalJSON() ([]byte, error) {
	type Alias Location
	src := strings.ReplaceAll(l.Source, `\`, "/")
	aux := struct {
		Alias
		Source     string `json:"source"`
		SourceFile string `json:"source_file,omitempty"`
	}{Alias: Alias(l), Source: src, SourceFile: src}
	return marshalNoEscapeHTML(aux)
}

// marshalNoEscapeHTML 与报告层 Encoder.SetEscapeHTML(false) 口径一致，
// 避免自定义 MarshalJSON 把 URL 里的 & < > 转成 \uXXXX。
func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
