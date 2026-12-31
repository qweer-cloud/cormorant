package engine

import (
	"errors"
	"fmt"
	"net/url"
	pathpkg "path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"cormorant/internal/domain"
	"cormorant/internal/jsanalyzer"
	"cormorant/internal/rule"
)

const jsRuleID = jsanalyzer.RuleID

// jsChunkKind 判断当前片段是否进入 JS 分析，并返回应记录的 MIME。
//
// 端点过滤误杀审计（批次 5）：本函数是端点提取的第一道门。
//   - 明确非 JS MIME 的片段不做内容猜测：会误杀“以 text/html 等错误 MIME
//     下发的 JS”与“JSON 里内嵌的 JS 字符串”；可接受，因为 HAR 正常记录
//     MIME，且无 MIME 时有 URL .js 兜底与内容特征嗅探两条救援路径，
//     放宽会把普通 HTML/JSON 全量送进 JS 分析制造噪声与性能风险。
//   - 路径扩展名只认 .js/.mjs/.cjs：.jsx/.ts/.tsx 源文件靠内容嗅探进入
//     （无 MIME 时），带非 JS MIME 时会被挡；可接受，目标是运行时 JS，
//     TS 语法超出 JS grammar 保证范围。
//
// 明确 JS MIME/.js/.mjs/.cjs 优先；HAR 响应体在 MIME 缺失时可用请求 URL .js 兜底；
// 无扩展名文本（标注入库/--text）仅在内容具有明显 JS 代码特征时保守启用。
func (e *Engine) jsChunkKind(meta ChunkMeta, source, path, text string) (string, bool) {
	if e == nil || e.jsRule == nil {
		return "", false
	}
	explicit := jsanalyzer.IsJavaScriptSource(meta.MimeType, meta.OriginPath, path, source)
	if !explicit && meta.MimeType == "" && jsanalyzer.IsJavaScriptPath(meta.ReqURL) &&
		(meta.Part == string(domain.PartRespBody) || meta.Part == string(domain.PartReqBody)) {
		explicit = true
	}
	if explicit {
		if meta.MimeType != "" {
			return meta.MimeType, true
		}
		return "application/javascript", true
	}
	if meta.MimeType != "" {
		// 明确声明为非 JS MIME 的响应体不按内容猜测。
		return "", false
	}
	if mayLookLikeJS(text) && jsanalyzer.LooksLikeJavaScript(text) {
		return "application/javascript", true
	}
	return "", false
}

// jsSniffTerms 是 jsanalyzer.LooksLikeJavaScript 正则各分支必然包含的字面量
// （大小写不敏感）：fetch/axios/XMLHttpRequest/$/jQuery/request/window/
// location/document。任一分支命中都必然包含其中之一，因此全部缺失时可跳过
// 整段正则嗅探（该正则在普通填充文本上是扫描热点）。与 looksLikeJSRe 的
// 分支一一对应，新增嗅探标记时必须同步补入本表，否则会漏掉 JS 识别。
var jsSniffTerms = []string{
	"fetch", "axios", "xmlhttprequest", "jquery", "request",
	"window", "location", "document", "$",
}

// mayLookLikeJS 廉价判断文本是否可能命中 JS 嗅探正则：按首字母定位候选
// 位置逐项折叠比对，避免对整段文本跑大 alternation 正则。
// 文本含 ſ 时保守放行（(?i) 下 axioſ/request 的 s 可由 ſ 匹配）。
func mayLookLikeJS(text string) bool {
	if strings.Contains(text, "ſ") {
		return true
	}
	const firstBytes = "fFaAxXjJrRwWlLdD$"
	for pos := 0; pos < len(text); {
		i := strings.IndexAny(text[pos:], firstBytes)
		if i < 0 {
			return false
		}
		pos += i
		for _, term := range jsSniffTerms {
			if foldTermAt(text, pos, term) {
				return true
			}
		}
		pos++
	}
	return false
}

// foldTermAt 判断 text[pos:] 是否以 term 开头（ASCII 大小写不敏感，term 为小写）。
func foldTermAt(text string, pos int, term string) bool {
	if pos+len(term) > len(text) {
		return false
	}
	for i := 0; i < len(term); i++ {
		c := text[pos+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != term[i] {
			return false
		}
	}
	return true
}

type jsCandidate struct {
	ep        jsanalyzer.Endpoint
	fp        string
	norm      string
	extraMeta map[string]string
	forcePart string
}

// collectEndpoints 按片段来源收集端点：HAR request.url 直接合成、
// HTML 抽内嵌 script、非 JS 代码走严格字面量、其余走 JS Analyzer。
func (e *Engine) collectEndpoints(c *Collector, source, path, text string, meta ChunkMeta) ([]jsCandidate, string) {
	// HAR 请求行：工具定位就是提取抓包路径，request.url 本身即端点证据，
	// 不依赖 JS 分析。queryString 补发片段不重复合成（同一 entry 已由
	// request.url 代表）。
	if meta.Part == string(domain.PartReqURL) && meta.ReqURL != "" &&
		!strings.HasSuffix(path, ".request.queryString") {
		if ep, extra, ok := harRequestEndpoint(meta); ok {
			return []jsCandidate{{ep: ep, extraMeta: extra}}, meta.MimeType
		}
		return nil, meta.MimeType
	}
	if isHTMLChunk(meta, source, path) {
		return e.htmlEndpoints(c, text), "text/html"
	}
	if ext := nonJSCodeExt(meta, source, path); ext != "" {
		return strictLiteralEndpoints(text, ext), meta.MimeType
	}
	mime, ok := e.jsChunkKind(meta, source, path, text)
	if !ok {
		return nil, ""
	}
	endpoints, warns := jsanalyzer.AnalyzeDetailed([]byte(text))
	for _, w := range warns {
		c.addWarning(w)
	}
	var out []jsCandidate
	for _, ep := range endpoints {
		for _, w := range ep.Warnings {
			c.addWarning(w)
		}
		out = append(out, jsCandidate{ep: ep})
	}
	return out, mime
}

// htmlEndpoints 抽 HTML 内联 script 送 JS Analyzer（位置回映射到原文），
// 外链 script src 作为裸路径线索（HAR 中通常已有对应 entry 的
// request.url 端点，靠归一化合并去重，不重复输出）。
func (e *Engine) htmlEndpoints(c *Collector, text string) []jsCandidate {
	var out []jsCandidate
	ti := indexText(text)
	for _, tag := range scriptTags(text) {
		if tag.src != "" {
			if ep, ok := scriptSrcEndpoint(text, tag); ok {
				out = append(out, jsCandidate{ep: ep, forcePart: string(domain.PartScript)})
			}
			continue
		}
		body := text[tag.start:tag.end]
		if strings.TrimSpace(body) == "" {
			continue
		}
		endpoints, warns := jsanalyzer.AnalyzeDetailed([]byte(body))
		for _, w := range warns {
			c.addWarning(w)
		}
		for _, ep := range endpoints {
			for _, w := range ep.Warnings {
				c.addWarning(w)
			}
			ep.Position = shiftPosition(ep.Position, tag.start, text, ti)
			ep.URLPosition = shiftPosition(ep.URLPosition, tag.start, text, ti)
			out = append(out, jsCandidate{ep: ep, forcePart: string(domain.PartScript)})
		}
	}
	return out
}

func shiftPosition(pos jsanalyzer.Position, base int, text string, ti textIndex) jsanalyzer.Position {
	pos.StartByte += base
	pos.EndByte += base
	pos.StartLine, pos.StartColumn = ti.lineColIn(text, pos.StartByte)
	pos.EndLine, pos.EndColumn = ti.lineColIn(text, pos.EndByte)
	return pos
}

func scriptSrcEndpoint(text string, tag scriptTag) (jsanalyzer.Endpoint, bool) {
	src := strings.TrimSpace(tag.src)
	if src == "" || strings.HasPrefix(strings.ToLower(src), "data:") ||
		strings.ContainsAny(src, " \t\r\n<>\"'") {
		return jsanalyzer.Endpoint{}, false
	}
	if !strings.Contains(src, "/") && !jsanalyzer.IsJavaScriptPath(src) {
		return jsanalyzer.Endpoint{}, false
	}
	return jsanalyzer.Endpoint{
		URL: src, Method: "UNKNOWN", MatchType: "scriptSrc",
		SourceKind: "url_reference", Source: src,
		Position:   jsanalyzer.Position{StartByte: tag.srcPos, EndByte: tag.srcPos + len(tag.src)},
		Confidence: 52, Reason: "HTML 外链 script src 路径引用（低置信）", Tentative: true,
	}, true
}

// scanJSChunk 是端点提取与现有引擎的桥接：结果直接作为 js_api_endpoint
// Finding/Evidence 进入同一 Collector（不占用正则候选区间，不影响已有
// H2/H3/H4/M1 规则；敏感信息仍由现有规则独立产出）。
func (e *Engine) scanJSChunk(c *Collector, source, path, text string, meta ChunkMeta, opt Options) {
	if c == nil || c.err != nil || e.jsRule == nil {
		return
	}
	cands, mime := e.collectEndpoints(c, source, path, text, meta)
	var kept []jsCandidate
	for _, jc := range cands {
		if jc.ep.URL == "" {
			continue
		}
		jc.norm = jsanalyzer.NormalizedValue(jc.ep.Method, jc.ep.URL)
		fpv, err := opt.Fingerprint(e.jsRule.ID, jc.norm)
		if err != nil {
			c.err = fmt.Errorf("engine: 计算 JS 端点指纹失败: %w", err)
			return
		}
		if fpv == "" {
			c.err = errors.New("engine: 指纹结果为空")
			return
		}
		jc.fp = string(fpv)
		kept = append(kept, jc)
	}
	if len(kept) == 0 {
		return
	}
	c.RawHits += len(kept)
	effMeta := meta
	if effMeta.MimeType == "" {
		effMeta.MimeType = mime
	}
	ranges := scriptRangesFor(meta, source, path, text)
	for _, jc := range kept {
		c.rawByFP[jc.fp]++
		ep := jc.ep
		loose := e.jsRule.Loose
		if loose {
			ep.Tentative = true
			if ep.Confidence > rule.LooseConfidenceCap {
				ep.Confidence = rule.LooseConfidenceCap
			}
		}
		if ep.Confidence < opt.MinConfidence {
			continue
		}
		if opt.HideTentative && ep.Tentative {
			continue
		}
		c.EffectiveHits++
		m := buildJSMeta(ep, effMeta.MimeType)
		for k, v := range jc.extraMeta {
			m[k] = v
		}
		if loose {
			m["loose"] = "1"
		}
		f := c.emitEndpoint(e, source, jc, ep, m, loose)
		if len(f.Locations) < maxLocationsPerFinding {
			c.addJSLocation(f, source, path, ep, effMeta, opt, ranges, jc.forcePart)
		} else {
			f.LocationsTruncated = true
		}
	}
}

// emitEndpoint 聚合一条端点到 Finding，并处理裸引用与请求端点的合并：
// 同来源归一化 URL 相同（query 值 EXPR/空视为通配）时，bare 引用并入
// 已有请求端点；请求端点后到时吸收先到的 bare 条目。证据条数与位置
// 都保留，只是不再输出 POST+UNKNOWN 两条。
func (c *Collector) emitEndpoint(e *Engine, source string, jc jsCandidate, ep jsanalyzer.Endpoint, m map[string]string, loose bool) *Finding {
	if c.jsCanon == nil {
		c.jsCanon = map[string]string{}
		c.jsBareFP = map[string]bool{}
	}
	bare := ep.SourceKind == "bare_url_reference"
	canon := source + "\x00" + canonEndpointURL(ep.URL)
	if repFP, ok := c.jsCanon[canon]; ok && repFP != jc.fp {
		if rep := c.byFP[repFP]; rep != nil && bare && !c.jsBareFP[repFP] {
			rep.Meta = mergeJSListMeta(rep.Meta, m)
			rep.Count++
			return rep
		}
	}
	f, exists := c.byFP[jc.fp]
	if !exists {
		f = &Finding{
			Fingerprint: jc.fp,
			RuleID:      e.jsRule.ID,
			Type:        e.jsRule.Name,
			Tier:        string(e.jsRule.Tier),
			Description: e.jsRule.Description,
			Value:       ep.URL,
			Normalized:  jc.norm,
			Confidence:  ep.Confidence,
			Tentative:   ep.Tentative,
			Loose:       loose,
			Meta:        m,
		}
		c.byFP[jc.fp] = f
		c.order = append(c.order, jc.fp)
	} else if ep.Confidence > f.Confidence {
		old := f.Meta
		f.Value = ep.URL
		f.Normalized = jc.norm
		f.Confidence = ep.Confidence
		f.Tentative = ep.Tentative
		f.Loose = loose
		f.Meta = mergeJSMetaOnReplace(m, old)
	} else {
		f.Meta = mergeJSListMeta(f.Meta, m)
	}
	f.Count++
	if bare {
		if _, ok := c.jsCanon[canon]; !ok {
			c.jsCanon[canon] = jc.fp
			c.jsBareFP[jc.fp] = true
		}
		return f
	}
	// 请求端点吸收同归一化键的先行 bare 条目。
	if repFP, ok := c.jsCanon[canon]; ok && repFP != jc.fp && c.jsBareFP[repFP] {
		if old := c.byFP[repFP]; old != nil {
			f.Count += old.Count
			f.Meta = mergeJSListMeta(f.Meta, old.Meta)
			for _, loc := range old.Locations {
				if len(f.Locations) < maxLocationsPerFinding {
					f.Locations = append(f.Locations, loc)
				} else {
					f.LocationsTruncated = true
				}
			}
			if old.LocationsTruncated {
				f.LocationsTruncated = true
			}
			delete(c.byFP, repFP)
			delete(c.jsBareFP, repFP)
			for i, fp := range c.order {
				if fp == repFP {
					c.order = append(c.order[:i], c.order[i+1:]...)
					break
				}
			}
		}
	}
	c.jsCanon[canon] = jc.fp
	return f
}

// canonEndpointURL 生成合并键：路径 + query 键值（EXPR 与空值通配，
// 其余值保留，避免 method=logon 与 method=logonByDxfz 被误合并）。
func canonEndpointURL(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	path, query, _ := strings.Cut(s, "?")
	if u, err := url.Parse(path); err == nil && u.Host != "" {
		path = u.Path
	}
	if query == "" {
		return path
	}
	var parts []string
	for _, seg := range strings.Split(query, "&") {
		if seg == "" {
			continue
		}
		k, v, _ := strings.Cut(seg, "=")
		if v == jsanalyzer.ExpressionPlaceholder {
			v = ""
		}
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return path + "?" + strings.Join(parts, "&")
}

func (c *Collector) addJSLocation(f *Finding, source, path string, ep jsanalyzer.Endpoint, meta ChunkMeta, opt Options, ranges [][2]int, forcePart string) {
	// Raw-First：原始 Source 直接作为 Evidence Context，原始请求 URL 直接作为 ReqURL。
	ctx := ""
	if !opt.NoContext {
		ctx = ep.Source
	}
	part := partForMatch(meta, source, path, ranges, ep.Position.StartByte)
	if forcePart != "" {
		part = forcePart
	}
	loc := Location{
		Source:     source,
		Path:       path,
		Line:       ep.Position.StartLine,
		Column:     ep.Position.StartColumn,
		Context:    ctx,
		Part:       part,
		ReqMethod:  meta.ReqMethod,
		ReqURL:     meta.ReqURL,
		RespStatus: meta.RespStatus,
		MimeType:   meta.MimeType,
	}
	if meta.EntryIndex != nil {
		v := *meta.EntryIndex
		loc.EntryIndex = &v
	}
	if meta.ByteBase != nil {
		v := *meta.ByteBase + int64(ep.Position.StartByte)
		loc.ByteOffset = &v
	}
	f.Locations = append(f.Locations, loc)
}

// harStaticExts 是静态资源扩展名：HAR 里这类请求仍产出端点（路径本身
// 是资产信息），但低置信 tentative，HideTentative 可一键隐藏，不刷屏。
var harStaticExts = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true,
	".bmp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true,
	".otf": true, ".eot": true, ".map": true, ".mp4": true, ".mp3": true,
	".wav": true, ".pdf": true, ".zip": true, ".gz": true,
}

// harRequestEndpoint 把 HAR request 合成为端点：value 为路径+query
// （与 JS 端点形态一致、去重兼容），host/origin 进 meta。
func harRequestEndpoint(meta ChunkMeta) (jsanalyzer.Endpoint, map[string]string, bool) {
	raw := strings.TrimSpace(meta.ReqURL)
	if raw == "" {
		return jsanalyzer.Endpoint{}, nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return jsanalyzer.Endpoint{}, nil, false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss" {
		return jsanalyzer.Endpoint{}, nil, false
	}
	value := u.EscapedPath()
	if value == "" {
		value = "/"
	}
	if u.RawQuery != "" {
		value += "?" + u.RawQuery
	}
	method := strings.ToUpper(strings.TrimSpace(meta.ReqMethod))
	if method == "" {
		method = "UNKNOWN"
	}
	var queryParams []string
	seen := map[string]bool{}
	for _, seg := range strings.Split(u.RawQuery, "&") {
		if seg == "" {
			continue
		}
		k, _, _ := strings.Cut(seg, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if k != "" && !seen[k] {
			seen[k] = true
			queryParams = append(queryParams, k)
		}
	}
	static := harStaticExts[strings.ToLower(pathpkg.Ext(u.Path))]
	conf, tentative := 92, false
	reason := "HAR 实际请求记录（request.url），方法与参数来自抓包事务"
	if static {
		conf, tentative = 45, true
		reason = "HAR 静态资源请求（低置信线索）"
	}
	ep := jsanalyzer.Endpoint{
		URL: value, Method: method, QueryParams: queryParams,
		BodyParams: meta.ReqBodyParams, HeaderNames: meta.ReqHeaderNames,
		MatchType: "harRequest", SourceKind: "api_endpoint",
		Source:     strings.TrimSpace(method + " " + raw),
		Confidence: conf, Reason: reason, Tentative: tentative,
	}
	extra := map[string]string{}
	if u.Host != "" {
		extra["host"] = u.Host
		if u.Scheme != "" {
			extra["origin"] = u.Scheme + "://" + u.Host
		}
	}
	if static {
		extra["static_resource"] = "true"
	}
	return ep, extra, true
}

// nonJSCodeExts 是明确非 JS 的源码扩展名：这类文件不送 JS Analyzer
// （Python 正则片段会被误当端点），改走严格 URL 字面量模式。
var nonJSCodeExts = map[string]bool{
	".py": true, ".ets": true, ".java": true, ".kt": true, ".kts": true,
	".go": true, ".rb": true, ".php": true, ".cs": true, ".c": true,
	".h": true, ".cpp": true, ".cc": true, ".swift": true, ".scala": true,
	".pl": true, ".lua": true, ".sh": true, ".ps1": true, ".dart": true,
}

func nonJSCodeExt(meta ChunkMeta, source, path string) string {
	for _, s := range []string{meta.OriginPath, source, path} {
		clean := s
		if i := strings.IndexAny(clean, "?#"); i >= 0 {
			clean = clean[:i]
		}
		ext := strings.ToLower(pathpkg.Ext(clean))
		if nonJSCodeExts[ext] {
			return strings.TrimPrefix(ext, ".")
		}
	}
	return ""
}

// strictLiteralRe 只认干净 URL 字面量：完整 http(s) URL、以 / 开头的
// 路径，或含业务后缀的相对路径。字符集不含 < > * [ ] \ 与空格，
// 正则片段天然进不来。完整 URL 排在最前优先匹配，避免只截到路径段。
var strictLiteralRe = regexp.MustCompile(`(?:https?://[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::[0-9]+)?(?:/[A-Za-z0-9_\-./~%]+)?(?:\?[A-Za-z0-9_\-=&%+./~]*)?|/[A-Za-z0-9_\-./~%]+(?:\?[A-Za-z0-9_\-=&%+./~]*)?|[A-Za-z0-9_\-][A-Za-z0-9_\-./~%]*\.(?:do|jsp|action|servlet|php|asp|aspx)(?:\?[A-Za-z0-9_\-=&%+./~]*)?)`)

var strictBizSuffix = regexp.MustCompile(`\.(?:do|jsp|action|servlet|php|asp|aspx)(?:\?|$)`)

func strictLiteralEndpoints(text, ext string) []jsCandidate {
	var out []jsCandidate
	ti := indexText(text)
	mask := maskCode(text, ext)
	seenAt := map[string]int{} // value -> out 下标，同值后出现更高置信时升级替换
	var claimed [][2]int       // 完整 URL 已占区间，内部路径段不再重复产出
	for _, loc := range strictLiteralRe.FindAllStringIndex(text, -1) {
		v := text[loc[0]:loc[1]]
		insideClaimed := false
		for _, sp := range claimed {
			if loc[0] >= sp[0] && loc[1] <= sp[1] {
				insideClaimed = true
				break
			}
		}
		if insideClaimed {
			continue
		}
		fullURL := strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")
		if fullURL {
			claimed = append(claimed, [2]int{loc[0], loc[1]})
		}
		// f-string/模板插值碎片（f"/api/{id}/detail.do" 的后半截）不产出。
		if loc[0] > 0 && text[loc[0]-1] == '}' {
			continue
		}
		if loc[1] < len(text) && text[loc[1]] == '{' {
			continue
		}
		// import/include/using/package 行是包路径噪声，不进端点列表。
		lineStart := strings.LastIndex(text[:loc[0]], "\n") + 1
		lineEnd := strings.Index(text[loc[0]:], "\n")
		lineText := text[lineStart:]
		if lineEnd >= 0 {
			lineText = text[lineStart : loc[0]+lineEnd]
		}
		trimmedLine := strings.TrimSpace(lineText)
		skipLine := false
		for _, p := range []string{"import ", "import\t", "from ", "#include", "using ", "package ", "require("} {
			if strings.HasPrefix(trimmedLine, p) {
				skipLine = true
				break
			}
		}
		if skipLine {
			continue
		}
		// 调用上下文：字面量落在已知 HTTP 客户端调用实参位置（注释里不算）。
		call, inCall := strictCallContext(text, mask, loc[0])
		inComment := loc[0] < len(mask) && mask[loc[0]] == 1
		// 路径部分（完整 URL 去掉 scheme/host）参与段数与后缀判定。
		pth, _, _ := strings.Cut(v, "?")
		if fullURL {
			if u, err := url.Parse(pth); err == nil {
				pth = u.Path
			}
			if pth == "" || pth == "/" {
				continue // 只有 host 不是端点
			}
		}
		segs := strings.Count(strings.Trim(pth, "/"), "/")
		biz := strictBizSuffix.MatchString(pth)
		// 相对路径必须含 / 且带业务后缀；绝对路径至少两段或带业务后缀，
		// 避免把 /usr/bin、注释里的 /tmp 当端点刷屏。真调用不受此限
		// （requests.get("/login") 是明确请求）。
		if !inCall && !biz && segs < 1 {
			continue
		}
		if strings.HasPrefix(v, "//") {
			continue
		}
		// 包名形态（/common/Logger、/model/Models）与占位段过滤；
		// 带业务后缀的真路径与真调用不受影响。
		if !inCall && !biz {
			parts := strings.Split(strings.Trim(pth, "/"), "/")
			allCap, allPlaceholder := len(parts) > 0, len(parts) > 0
			for _, part := range parts {
				if part == "" || part[0] < 'A' || part[0] > 'Z' {
					allCap = false
				}
				switch strings.ToLower(part) {
				case "host", "port", "path", "example", "your", "xxx", "placeholder":
				default:
					allPlaceholder = false
				}
			}
			// /common/Logger 类：末段大写类名且无 api 词段，按包路径噪声过滤。
			lastCap := len(parts) > 0 && parts[len(parts)-1] != "" &&
				parts[len(parts)-1][0] >= 'A' && parts[len(parts)-1][0] <= 'Z'
			hasAPIWord := false
			for _, part := range parts {
				switch strings.ToLower(part) {
				case "api", "rest", "service", "services", "gateway":
					hasAPIWord = true
				}
			}
			if allCap || allPlaceholder || (lastCap && !hasAPIWord) {
				continue
			}
		}
		line, col := ti.lineColIn(text, loc[0])
		var qp []string
		if _, q, ok := strings.Cut(v, "?"); ok {
			for _, seg := range strings.Split(q, "&") {
				k, _, _ := strings.Cut(seg, "=")
				if k != "" {
					qp = append(qp, k)
				}
			}
		}
		// 置信分档：真调用按 JS 请求调用同档（基础 88，强特征 +4、
		// 非 GET +2、带参 +1，封顶 95；拼接后缀 -6；单段页面风格
		// GET 72，与 JS pageLike 口径一致）。裸字面量维持旧档：
		// 业务后缀多段 66 / 单段 62（接口类），普通多段 52（引用类
		// 默认折叠）。方法取不到时不套 JS 的 UNKNOWN 降到 64——JS 那
		// 是显式动态方法，这里调用形态本身确定，只是方法未知不加分。
		conf, kind := 52, "bare_url_reference"
		method, matchType := "UNKNOWN", "strictLiteral"
		tentative := true
		reason := "非 JS 源码中的严格 URL 字面量（方法未知，按后缀/段数分档）"
		if biz {
			kind = "api_endpoint"
			conf = 62
			if segs >= 1 {
				conf = 66
			}
		}
		if inComment {
			reason += "（位于注释中）"
		}
		if inCall {
			kind = "api_endpoint"
			method = call.method
			matchType = call.matchType
			tentative = false
			conf = 88
			var why []string
			why = append(why, call.matchType+" 请求调用")
			if biz || strictStrongPath(pth) {
				conf += 4
				why = append(why, "API 路径特征")
			}
			if method != "GET" && method != "UNKNOWN" {
				conf += 2
				why = append(why, "非 GET 方法")
			}
			if len(qp) > 0 || strictCallHasBodyArg(text, loc[0]) {
				conf++
				why = append(why, "含参数/请求体/Headers")
			}
			if call.partial {
				conf -= 6
				why = append(why, "拼接前缀未解析，只拿到路径后缀")
			}
			if segs < 1 && !biz && !strictStrongPath(pth) && method == "GET" && len(qp) == 0 {
				conf = 72
				why = append(why, "页面路由风格但存在请求调用上下文，中置信")
			}
			if conf > 95 {
				conf = 95
			}
			reason = strings.Join(why, "；")
		}
		cand := jsCandidate{
			ep: jsanalyzer.Endpoint{
				URL: v, Method: method, QueryParams: qp,
				MatchType: matchType, SourceKind: kind,
				Source: v,
				Position: jsanalyzer.Position{
					StartByte: loc[0], EndByte: loc[1],
					StartLine: line, StartColumn: col,
				},
				Confidence: conf, Tentative: tentative,
				Reason: reason,
			},
			extraMeta: map[string]string{"source_file_type": ext},
		}
		if idx, dup := seenAt[v]; dup {
			// 同值多处出现：保留置信最高的一处（裸字面量后跟真调用时升级）。
			if conf > out[idx].ep.Confidence {
				out[idx] = cand
			}
			continue
		}
		seenAt[v] = len(out)
		out = append(out, cand)
	}
	return out
}

var strictVersionSegRe = regexp.MustCompile(`^v[0-9]+$`)

// strictStrongPath 对应 JS isAPIishPath 的路径强特征（api 词段/版本段），
// 业务后缀在调用方单独判。
func strictStrongPath(pth string) bool {
	for _, part := range strings.Split(strings.Trim(pth, "/"), "/") {
		switch strings.ToLower(part) {
		case "api", "rest", "service", "services", "gateway":
			return true
		}
		if strictVersionSegRe.MatchString(strings.ToLower(part)) {
			return true
		}
	}
	return false
}

func buildJSMeta(ep jsanalyzer.Endpoint, mime string) map[string]string {
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = "UNKNOWN"
	}
	meta := map[string]string{
		"method":               method,
		"match_type":           ep.MatchType,
		"match_types":          ep.MatchType,
		"source_kind":          ep.SourceKind,
		"endpoint_kind":        ep.SourceKind,
		"query_params":         strings.Join(ep.QueryParams, ","),
		"body_params":          strings.Join(ep.BodyParams, ","),
		"header_names":         strings.Join(ep.HeaderNames, ","),
		"confidence_reason":    ep.Reason,
		"start_byte":           strconv.Itoa(ep.Position.StartByte),
		"end_byte":             strconv.Itoa(ep.Position.EndByte),
		"start_line":           strconv.Itoa(ep.Position.StartLine),
		"start_column":         strconv.Itoa(ep.Position.StartColumn),
		"end_line":             strconv.Itoa(ep.Position.EndLine),
		"end_column":           strconv.Itoa(ep.Position.EndColumn),
		"url_static":           strconv.FormatBool(!strings.Contains(ep.URL, jsanalyzer.ExpressionPlaceholder)),
		"dynamic_placeholders": strconv.Itoa(strings.Count(ep.URL, jsanalyzer.ExpressionPlaceholder)),
	}
	if mime != "" {
		meta["mime"] = mime
	}
	if ep.PrefixUnresolved {
		meta["prefix_source"] = ep.PrefixSource
		meta["prefix_sources"] = ep.PrefixSource
		suffix := ep.PathSuffix
		if suffix == "" && strings.HasPrefix(ep.URL, jsanalyzer.ExpressionPlaceholder) {
			rest := ep.URL[len(jsanalyzer.ExpressionPlaceholder):]
			if i := strings.IndexAny(rest, "?#"); i >= 0 {
				rest = rest[:i]
			}
			if strings.HasPrefix(rest, "/") {
				suffix = rest
			} else if i := strings.Index(rest, "/"); i >= 0 {
				suffix = rest[i:]
			} else if rest != "" {
				suffix = "/" + rest
			}
		}
		meta["path_suffix"] = suffix
		meta["prefix_unresolved"] = "true"
		src := ep.PrefixSource
		if src == "" {
			src = "expression"
		}
		// value 保留 EXPR 前缀保指纹稳定，干净后缀+来源放 resolved_hint。
		meta["resolved_hint"] = "<" + src + ">" + suffix
	}
	return meta
}

func cloneMetaStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// mergeJSListMeta 合并同一端点多处引用时的列表型证据字段（不覆盖高置信条目的代表位置）。
func mergeJSListMeta(dst, src map[string]string) map[string]string {
	if dst == nil {
		dst = map[string]string{}
	}
	for _, key := range []string{"match_types", "query_params", "body_params", "header_names", "prefix_sources"} {
		dst[key] = joinUniqueComma(dst[key], src[key])
	}
	// 动态前缀代表项：已知来源优先于 expression，未解析标记不被合并丢掉。
	if src["prefix_unresolved"] == "true" {
		dst["prefix_unresolved"] = "true"
		if dst["resolved_hint"] == "" {
			dst["resolved_hint"] = src["resolved_hint"]
		}
		if dst["path_suffix"] == "" {
			dst["path_suffix"] = src["path_suffix"]
		}
		if dst["prefix_source"] == "" || dst["prefix_source"] == "expression" {
			if src["prefix_source"] != "" {
				dst["prefix_source"] = src["prefix_source"]
			}
		}
	}
	return dst
}

// mergeJSMetaOnReplace 在更高置信条目替换代表 Meta 时保留原有列表字段的并集。
func mergeJSMetaOnReplace(newMeta, oldMeta map[string]string) map[string]string {
	out := cloneMetaStringMap(newMeta)
	for _, key := range []string{"match_types", "query_params", "body_params", "header_names", "prefix_sources"} {
		out[key] = joinUniqueComma(oldMeta[key], newMeta[key])
	}
	if out["resolved_hint"] == "" {
		out["resolved_hint"] = oldMeta["resolved_hint"]
	}
	if oldMeta["prefix_unresolved"] == "true" && out["prefix_unresolved"] != "true" {
		out["prefix_unresolved"] = "true"
		out["path_suffix"] = oldMeta["path_suffix"]
		out["prefix_source"] = oldMeta["prefix_source"]
	} else if out["prefix_source"] == "expression" && oldMeta["prefix_source"] != "" && oldMeta["prefix_source"] != "expression" {
		out["prefix_source"] = oldMeta["prefix_source"]
	}
	return out
}

func joinUniqueComma(a, b string) string {
	seen := map[string]bool{}
	var out []string
	for _, s := range []string{a, b} {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part == "" || seen[part] {
				continue
			}
			seen[part] = true
			out = append(out, part)
		}
	}
	// 保持稳定排序，保证相同输入生成一致的 Meta
	sortStrings(out)
	return strings.Join(out, ",")
}

func sortStrings(a []string) {
	sort.Strings(a)
}
