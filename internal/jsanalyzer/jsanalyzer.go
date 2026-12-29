// Package jsanalyzer 是 Cormorant 的原生 JavaScript 静态分析模块。
//
// 该模块基于 pure-Go 的 gotreesitter JavaScript 语法树分析 / 构建小块请求上下文，
// 不读取文件、不遍历目录、不解析 HAR、不访问网络，也不直接写数据库；输入、任务、
// 结果与持久化全部由 Cormorant 现有 Input/Engine/Service 基础设施负责。
//
// 设计参考并局部复用/改写 github.com/praetorian-inc/jsluice（commit
// 92b7579cd38ec2fffc0c1da7c4716bd7e5108d8f，MIT；上游 BishopFox/jsluice
// 0ddfab153e060a9eeaded4d8669233f7c071e7e4，MIT）。许可证与模块清单见
// THIRD_PARTY_NOTICES.md。
package jsanalyzer

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ExpressionPlaceholder 与 jsluice 保持一致：静态求值失败或模板变量的位置用 EXPR 标记。
// 这使结果明确区分静态确定片段与推断/动态片段（不猜测运行时变量值）。
const ExpressionPlaceholder = "EXPR"

// Endpoint 是 JS Analyzer 提取到的一条端点/路径引用结果。
type Endpoint struct {
	URL         string   `json:"url"`
	Method      string   `json:"method,omitempty"`
	QueryParams []string `json:"query_params,omitempty"`
	BodyParams  []string `json:"body_params,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`

	MatchType  string `json:"match_type"`
	SourceKind string `json:"source_kind"` // api_endpoint / location_reference / configured_url / bare_url_reference
	Source     string `json:"source"`      // 原始源码片段（不做字面量掩码）

	// 动态前缀（如 $("#PageContext").val() + "/comm/x"）：URL 仍保留
	// EXPR/... 占位，不臆造真实前缀；PathSuffix 是静态后缀，
	// PrefixSource 是隐藏字段/变量来源名（未知动态前缀为空）。
	PrefixSource     string `json:"prefix_source,omitempty"`
	PathSuffix       string `json:"path_suffix,omitempty"`
	PrefixUnresolved bool   `json:"prefix_unresolved,omitempty"`

	// Position 是承载该请求/引用的 AST 源节点位置（Start/End byte 为原文偏移，
	// Start/End line 为 1-based 行号，Start/End column 为 1-based Unicode rune 列号，
	// 与 Cormorant 现有 Location.Line/Column 约定一致）。
	Position Position `json:"position"`
	// URLPosition 是 URL 表达式节点的位置；用于验证 URL 参数与模板/拼接表达式的位置。
	URLPosition Position `json:"url_position"`

	Confidence int      `json:"confidence"`
	Reason     string   `json:"confidence_reason"`
	Tentative  bool     `json:"tentative,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Position 保存 AST 节点在原始 JS 文本中的字节与行列范围。
type Position struct {
	StartByte   int `json:"start_byte"`
	EndByte     int `json:"end_byte"`
	StartLine   int `json:"start_line"`
	StartColumn int `json:"start_column"`
	EndLine     int `json:"end_line"`
	EndColumn   int `json:"end_column"`
}

// RuleID 是 Cormorant 统一规则标识。
const RuleID = "js_api_endpoint"

// AnalyzeDetailed 解析 JavaScript 并返回全部有价值端点与解析告警。
// 语法不完整时采用容错解析（尽量保留仍可识别节点），不导致整个文件失败。
func AnalyzeDetailed(source []byte) (result []Endpoint, warnings []string) {
	defer func() {
		if r := recover(); r != nil {
			result = nil
			warnings = append(warnings, "JS 解析器内部异常，已跳过该片段")
		}
	}()
	return analyzeOnce(source, true)
}

func analyzeOnce(source []byte, allowFallback bool) (result []Endpoint, warnings []string) {
	if len(source) == 0 {
		return nil, nil
	}
	a, warn, err := newAnalyzer(source)
	if err != nil {
		if allowFallback {
			return fallbackErrorSegments(source, nil, nil), []string{err.Error()}
		}
		return nil, []string{err.Error()}
	}
	defer a.tree.Release()
	a.run()
	out := a.result()
	// 仅在语法树确实存在语法错误时做受限分片恢复；语法正确的文件即使主轮端点数为 0，
	// 也绝不按语句切片脱离原函数/参数作用域二次重解析（否则局部遮蔽的 request/fetch 会被误判为全局库）。
	allWarn := append(append(warnings, warn...), a.extraWarnings...)
	if allowFallback && a.hasError {
		// 保留原始 AST 词法作用域绑定表：分片独立重解析时剔除在原始位置受局部遮蔽的请求结果，
		// 而正常全局请求（不在局部遮蔽作用域内）仍照常恢复。
		return dedupeCoveredBareStrings(fallbackErrorSegments(source, out, a.shadowScopes)), allWarn
	}
	return dedupeCoveredBareStrings(out), allWarn
}

// dedupeCoveredBareStrings 去除已被同位置更高优先级调用/配置结果覆盖的 stringLiteral 低置信项，
// 防止容错恢复或混合片段下同一 URL 同时生成 Method=GET 与 Method=UNKNOWN 两条不同指纹。
func dedupeCoveredBareStrings(eps []Endpoint) []Endpoint {
	if len(eps) < 2 {
		return eps
	}
	// 按 URL 分组非裸字符串端点，只在同 URL 内判覆盖，避免 O(n²) 全对比较。
	byURL := map[string][]int{}
	for i, ep := range eps {
		if ep.MatchType != "stringLiteral" && ep.SourceKind != "bare_url_reference" {
			byURL[ep.URL] = append(byURL[ep.URL], i)
		}
	}
	var out []Endpoint
	removed := false
	for i, ep := range eps {
		if ep.MatchType != "stringLiteral" {
			out = append(out, ep)
			continue
		}
		covered := false
		for _, j := range byURL[ep.URL] {
			if i == j {
				continue
			}
			other := eps[j]
			if (ep.Position.StartByte >= other.Position.StartByte && ep.Position.EndByte <= other.Position.EndByte) ||
				(ep.URLPosition.StartByte == other.URLPosition.StartByte && ep.URLPosition.EndByte == other.URLPosition.EndByte) {
				covered = true
				break
			}
		}
		if covered {
			removed = true
			continue
		}
		out = append(out, ep)
	}
	if !removed {
		return eps
	}
	return out
}

// Analyze 返回解析出的全部端点（不返回告警）。
func Analyze(source []byte) []Endpoint {
	out, _ := AnalyzeDetailed(source)
	return out
}

var jsMIMETypes = map[string]bool{
	"application/javascript":   true,
	"text/javascript":          true,
	"application/ecmascript":   true,
	"text/ecmascript":          true,
	"application/x-javascript": true,
	"text/x-javascript":        true,
	"application/x-ecmascript": true,
	"text/x-ecmascript":        true,
	"application/node":         true,
	"application/js":           true,
	"text/js":                  true,
}

// IsJavaScriptMIME 判断 HTTP/响应声明的 MIME 是否为 JavaScript（忽略参数）。
func IsJavaScriptMIME(mime string) bool {
	if mime == "" {
		return false
	}
	m := strings.TrimSpace(strings.ToLower(mime))
	if i := strings.IndexByte(m, ';'); i >= 0 {
		m = strings.TrimSpace(m[:i])
	}
	return jsMIMETypes[m]
}

// IsJavaScriptPath 判断文件路径或 URL path 是否为明确支持的 JS 扩展名。
func IsJavaScriptPath(p string) bool {
	if p == "" {
		return false
	}
	clean := p
	if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = clean[:i]
	}
	switch strings.ToLower(filepath.Ext(clean)) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

// IsJavaScriptSource 综合 MIME 与路径判断是否进入 JS 分析。
func IsJavaScriptSource(mime string, paths ...string) bool {
	if IsJavaScriptMIME(mime) {
		return true
	}
	for _, p := range paths {
		if IsJavaScriptPath(p) {
			return true
		}
	}
	return false
}

var looksLikeJSRe = regexp.MustCompile(`(?i)(?:\bfetch\s*\(|\baxios\s*[.(]|\bxmlhttprequest\b|\$\s*\.\s*(?:ajax|get|post|getjson)\b|\bjquery\s*\.\s*(?:ajax|get|post|getjson)\b|(?:\$|\bjquery)\s*\([^)]*\)\s*\.\s*(?:load|attr)\b|\brequest\s*\(|\bwindow\.open\b|\blocation\.(?:assign|replace|href)\b|\bdocument\.location\b|\bwindow\.location\b)`)

// LooksLikeJavaScript 用于无扩展名/无 MIME 的文本做保守 JS 识别。
// 只匹配明确的 JS 请求/位置调用标记（普通日志中的 .open( 不触发），
// 正则单遍扫描不做整段 ToLower 拷贝。
func LooksLikeJavaScript(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	return looksLikeJSRe.MatchString(text)
}

var placeholderOnlyRe = regexp.MustCompile(`[A-Za-z0-9]`)

// hasMeaningfulURL 判断 URL 是否除 EXPR 占位符外仍有静态可识别内容。
// 纯占位 URL 被丢弃（见 classifyEndpoint 误杀说明）。
func hasMeaningfulURL(u string) bool {
	rest := strings.ReplaceAll(u, ExpressionPlaceholder, "")
	return placeholderOnlyRe.MatchString(rest)
}

// NormalizedValue 生成引擎去重/指纹使用的规范化值：Method + 规范化 URL，
// 保证 GET/POST 同一路径不会被错误合并；EXPR 保留以稳定模板拼接结果。
func NormalizedValue(method, rawURL string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "UNKNOWN"
	}
	return m + " " + normalizeEndpointURL(rawURL)
}

func normalizeEndpointURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return u.String()
	}
	return s
}

// JoinBaseURL 组合 axios baseURL 与请求 URL；绝对 URL 或协议相对 URL 不拼接。
func JoinBaseURL(base, target string) string {
	base = strings.TrimSpace(base)
	target = strings.TrimSpace(target)
	if base == "" {
		return target
	}
	if target == "" {
		return base
	}
	low := strings.ToLower(target)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(target, "//") {
		return target
	}
	// 已带 base 前缀（常见于常量 BASE 已被拼入 URL，同时 axios instance 又设置 baseURL）
	// 时不重复拼接。
	baseTrim := strings.TrimRight(base, "/")
	if target == baseTrim || strings.HasPrefix(target, baseTrim+"/") {
		return target
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(target, "/")
}

// fallbackErrorSegments 当语法树因严重语法错误丢失后续语句时，按换行/分号（不在引号内）
// 切分候选语句做受限的二次 AST 解析，并用原始源码位置重新计算位置。不伪造 AST，
// 仅对原位置重新运行同一解析器与 Matcher。
func fallbackErrorSegments(source []byte, base []Endpoint, shadowScopes []lexicalShadowScope) []Endpoint {
	var recovered []Endpoint
	type span struct{ start, end int }
	var segs []span
	start := 0
	var quote byte
	escaped := false
	lineComment := false
	blockComment := false
	for i := 0; i < len(source) && len(segs) < 1024; i++ {
		c := source[i]
		if lineComment {
			if c == '\n' {
				lineComment = false
				segs = append(segs, span{start: start, end: i})
				start = i + 1
			}
			continue
		}
		if blockComment {
			if c == '*' && i+1 < len(source) && source[i+1] == '/' {
				blockComment = false
				i++
			}
			continue
		}
		if quote == 0 && c == '/' && i+1 < len(source) && source[i+1] == '/' {
			lineComment = true
			i++
			continue
		}
		if quote == 0 && c == '/' && i+1 < len(source) && source[i+1] == '*' {
			blockComment = true
			i++
			continue
		}
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '\n', ';':
			segs = append(segs, span{start: start, end: i})
			start = i + 1
		}
	}
	if len(segs) < 1024 && start < len(source) {
		segs = append(segs, span{start: start, end: len(source)})
	}
	idx := newSourceIndex(source)
	analyzedBytes := 0
	for _, s := range segs {
		if s.end <= s.start || s.end-s.start > 64*1024 {
			continue
		}
		analyzedBytes += s.end - s.start
		if analyzedBytes > 4*1024*1024 {
			break
		}
		trimmed := strings.TrimSpace(string(source[s.start:s.end]))
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || !LooksLikeJavaScript(trimmed) {
			continue
		}
		segBytes := source[s.start:s.end]
		sub, _ := analyzeOnce(segBytes, false)
		for _, ep := range sub {
			// 将相对 segBytes 的精确 AST 偏移映射回原 source，并按原 source 重算行列。
			p := ep.Position
			p.StartByte += s.start
			p.EndByte += s.start
			p.StartLine, p.StartColumn = idx.lineCol(source, p.StartByte)
			p.EndLine, p.EndColumn = idx.lineCol(source, p.EndByte)
			ep.Position = p
			up := ep.URLPosition
			up.StartByte += s.start
			up.EndByte += s.start
			up.StartLine, up.StartColumn = idx.lineCol(source, up.StartByte)
			up.EndLine, up.EndColumn = idx.lineCol(source, up.EndByte)
			ep.URLPosition = up
			// 分片重解析是在隔离片段作用域中进行的：若该调用在原始 AST 的对应字节位置处于
			// 局部参数/函数/常量/import/解构/catch 绑定的遮蔽范围内，则不把分片结果当作全局 HTTP 库请求。
			if ep.SourceKind == "api_endpoint" && isCalleeShadowedInScopes(shadowScopes, endpointCalleeRoot(ep.Source), ep.Position.StartByte) {
				continue
			}
			recovered = append(recovered, ep)
		}
	}
	out := mergeFallbackCallSites(base, recovered)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Position.StartByte != out[j].Position.StartByte {
			return out[i].Position.StartByte < out[j].Position.StartByte
		}
		return out[i].URL < out[j].URL
	})
	return out
}

// mergeFallbackCallSites 合并主轮结果与 fallback 分片恢复结果：
// 只有当两者属于同一源码调用点（调用起点字节相同 + URL 参数起点字节相同 + Method 相同 + MatchType 相同）时
// 才视为同一调用——不同位置同 URL 不合并、不同 Method 不合并。
// 同一调用点优先保留主轮（含完整作用域常量环境）结果；多个分片重复结果之间保留占位 EXPR 更少、信息更完整者。
func mergeFallbackCallSites(base, recovered []Endpoint) []Endpoint {
	type item struct {
		ep     Endpoint
		isBase bool
	}
	idxByKey := map[string]int{}
	var list []item

	callKey := func(ep Endpoint) string {
		return fmt.Sprintf("%d|%d|%s|%s", ep.Position.StartByte, ep.URLPosition.StartByte, ep.Method, ep.MatchType)
	}
	betterSegment := func(cand, cur Endpoint) bool {
		ce := strings.Count(cand.URL, ExpressionPlaceholder)
		ue := strings.Count(cur.URL, ExpressionPlaceholder)
		if ce != ue {
			return ce < ue
		}
		return cand.Confidence > cur.Confidence
	}

	for _, ep := range base {
		k := callKey(ep)
		if _, exists := idxByKey[k]; exists {
			continue
		}
		idxByKey[k] = len(list)
		list = append(list, item{ep: ep, isBase: true})
	}
	for _, ep := range recovered {
		k := callKey(ep)
		if idx, exists := idxByKey[k]; exists {
			if list[idx].isBase {
				// 主轮已识别同一调用点（常量环境完整），分片降级重复不再加入或覆盖。
				continue
			}
			if betterSegment(ep, list[idx].ep) {
				list[idx].ep = ep
			}
			continue
		}
		idxByKey[k] = len(list)
		list = append(list, item{ep: ep, isBase: false})
	}
	out := make([]Endpoint, len(list))
	for i, it := range list {
		out[i] = it.ep
	}
	return out
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
