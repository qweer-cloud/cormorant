package engine

import (
	"regexp"
	"strings"
)

// 非 JS 源码调用上下文识别（0.3.3）：strictLiteral 只看字面量本身，
// requests.post("/api/...") 与注释里的死接口同分不合理。这里叠加一层
// 轻量上下文判定：字面量确实落在已知 HTTP 客户端调用的实参位置、且
// 调用头与字面量都不在注释里，才按 JS 真实请求调用同档给分。
// 不做数据流：url 先赋值再 requests.post(url) 识别不到，维持字面量档。

// maskCode 标记每个字节所处区域：0 代码 / 1 注释 / 2 字符串。
// 轻量扫描，只为防注释与字符串里的假调用提分，不追求完整词法正确
// （C# 逐字字符串、Python f-string 内嵌引号等可能误判，误判方向是
// 不提分而非乱提分）。
func maskCode(text, ext string) []byte {
	mask := make([]byte, len(text))
	hashComment := map[string]bool{"py": true, "rb": true, "pl": true, "sh": true, "ps1": true, "php": true}
	slashComment := map[string]bool{
		"java": true, "kt": true, "kts": true, "go": true, "cs": true,
		"c": true, "h": true, "cpp": true, "cc": true, "swift": true,
		"scala": true, "dart": true, "ets": true, "php": true,
	}
	tripleQuote := map[string]bool{"py": true, "java": true, "kt": true, "scala": true}
	i := 0
	for i < len(text) {
		c := text[i]
		rest := text[i:]
		switch {
		case ext == "lua" && strings.HasPrefix(rest, "--[["):
			end := strings.Index(rest[4:], "]]")
			n := len(rest)
			if end >= 0 {
				n = 4 + end + 2
			}
			for j := 0; j < n; j++ {
				mask[i+j] = 1
			}
			i += n
		case ext == "lua" && strings.HasPrefix(rest, "--"):
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			for j := 0; j < n; j++ {
				mask[i+j] = 1
			}
			i += n
		case slashComment[ext] && strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			n := len(rest)
			if end >= 0 {
				n = 2 + end + 2
			}
			for j := 0; j < n; j++ {
				mask[i+j] = 1
			}
			i += n
		case slashComment[ext] && strings.HasPrefix(rest, "//"):
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			for j := 0; j < n; j++ {
				mask[i+j] = 1
			}
			i += n
		case hashComment[ext] && c == '#':
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			for j := 0; j < n; j++ {
				mask[i+j] = 1
			}
			i += n
		case c == '"' || c == '\'' || c == '`':
			quote := c
			// Python/Java/Kotlin 三引号字符串。
			if tripleQuote[ext] && quote != '`' && strings.HasPrefix(rest, strings.Repeat(string(quote), 3)) {
				end := strings.Index(rest[3:], strings.Repeat(string(quote), 3))
				n := len(rest)
				if end >= 0 {
					n = 3 + end + 3
				}
				for j := 0; j < n; j++ {
					mask[i+j] = 2
				}
				i += n
				continue
			}
			j := i + 1
			for j < len(text) {
				if text[j] == '\\' && quote != '`' {
					j += 2
					continue
				}
				if text[j] == quote {
					j++
					break
				}
				if text[j] == '\n' && quote != '`' {
					break // 未闭合字符串到行尾为止，避免吞掉后续代码
				}
				j++
			}
			if j > len(text) {
				j = len(text)
			}
			for k := i; k < j; k++ {
				mask[k] = 2
			}
			i = j
		default:
			i++
		}
	}
	return mask
}

// strictCallHeadRe 匹配已知 HTTP 客户端的调用头：receiver.method( 或
// 链式 .method(（后者靠方法名强特征或链上关键词校验）。
var strictCallHeadRe = regexp.MustCompile(`(?i)(?:\b(requests|httpx|session|client|httpclient|resttemplate|webclient|http|httpparty|faraday|dio|urllib(?:\s*\.\s*request)?|net::http)\s*\.\s*|\.\s*)([A-Za-z][A-Za-z0-9]*)\s*\(`)

// strictCallTailRe 校验调用头左括号到字面量之间只有合法实参前缀：
// 可选方法字符串实参、若干 kwarg、可选拼接前缀 base +、可选 f 前缀与引号。
var strictCallTailRe = regexp.MustCompile(`(?is)^\s*(?:["'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["']\s*,\s*)?(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:["'][^"']*["']|[^,()]+?)\s*,\s*)*(?:[A-Za-z_][A-Za-z0-9_.]*\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*\s*\+\s*)?[fFrRbB]{0,2}["'` + "`" + `]?$`)

var strictCurlRe = regexp.MustCompile(`(?i)\b(curl_init)\s*\(|\b(curl_setopt)\s*\([^,()]+,\s*CURLOPT_URL\s*,`)

// strictCallVerb 把客户端方法名映射为 HTTP 方法；special 非空表示
// 方法要从别处取（request 的字符串实参、exchange 的 HttpMethod、
// webClient 的链上动词）。
func strictCallVerb(name string) (method, special string, ok bool) {
	switch strings.ToLower(name) {
	case "get", "post", "put", "delete", "patch", "head", "options":
		return strings.ToUpper(name), "", true
	case "getasync", "getstringasync", "getstreamasync", "getbytearrayasync",
		"getforobject", "getforentity":
		return "GET", "", true
	case "postasync", "postasjsonasync", "postforobject", "postforentity":
		return "POST", "", true
	case "putasync", "putasjsonasync":
		return "PUT", "", true
	case "deleteasync":
		return "DELETE", "", true
	case "patchasync", "patchasjsonasync":
		return "PATCH", "", true
	case "headasync":
		return "HEAD", "", true
	case "request", "newrequest", "newrequestwithcontext":
		return "", "request", true
	case "exchange":
		return "", "exchange", true
	case "uri":
		return "", "uri", true
	case "url":
		return "GET", "builder", true // OkHttp Request.Builder 默认 GET，后续 .post() 覆盖
	case "urlopen":
		return "GET", "urlopen", true // urllib 带 data= 时为 POST
	}
	return "", "", false
}

// strictChainKeywords 链式 .get(/.post( 只有链上出现这些词才认，
// 避免 dict.get("/api")、map.get(...) 被误判为请求调用。
var strictChainKeywords = []string{
	"requests", "httpx", "session", "client", "webclient",
	"aiohttp", "asyncclient", "httpclient", "resttemplate",
}

type strictCall struct {
	method    string // HTTP 方法，取不到为 UNKNOWN
	matchType string // 如 requests.post
	partial   bool   // base + "/path" 拼接，只拿到后缀
}

// strictCallContext 判断 litStart 处字面量是否落在真调用实参位置。
// 字面量或调用头在注释里一律不认；调用头在字符串里（代码示例文本）不认。
func strictCallContext(text string, mask []byte, litStart int) (strictCall, bool) {
	if litStart < len(mask) && mask[litStart] == 1 {
		return strictCall{}, false
	}
	winStart := litStart - 400
	if winStart < 0 {
		winStart = 0
	}
	win := text[winStart:litStart]
	var best *strictCall
	consider := func(headStart, headEnd int, method, matchType string) {
		if headStart < len(mask) && mask[headStart] != 0 {
			return
		}
		tail := text[headEnd:litStart]
		m := strictCallTailRe.FindStringSubmatch(tail)
		if m == nil {
			return
		}
		if method == "" && m[1] != "" {
			method = strings.ToUpper(m[1])
		}
		if method == "" {
			method = "UNKNOWN"
		}
		best = &strictCall{method: method, matchType: matchType, partial: m[2] != ""}
	}
	for _, loc := range strictCallHeadRe.FindAllStringSubmatchIndex(win, -1) {
		receiver := ""
		if loc[2] >= 0 {
			receiver = win[loc[2]:loc[3]]
		}
		verb := win[loc[4]:loc[5]]
		method, special, ok := strictCallVerb(verb)
		if !ok {
			continue
		}
		if receiver == "" {
			// 链式调用：强方法名直接认，普通 get/post 要链上有客户端关键词。
			strong := special != "" || strings.Contains(strings.ToLower(verb), "async") ||
				strings.Contains(strings.ToLower(verb), "for")
			if !strong {
				chain := strings.ToLower(strictChainRegion(win[:loc[0]]))
				if len(chain) > 160 {
					chain = chain[len(chain)-160:]
				}
				found := false
				for _, kw := range strictChainKeywords {
					if strings.Contains(chain, kw) {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
		}
		switch special {
		case "exchange":
			method = forwardHTTPMethod(text, litStart)
		case "uri":
			method = chainVerb(win[:loc[0]])
		case "builder":
			if m := forwardBuilderVerb(text, litStart); m != "" {
				method = m
			}
		case "urlopen":
			if forwardHasDataArg(text, litStart) {
				method = "POST"
			}
		}
		matchType := verb
		if receiver != "" {
			matchType = receiver + "." + verb
		}
		consider(winStart+loc[0], winStart+loc[1], method, matchType)
	}
	for _, loc := range strictCurlRe.FindAllStringSubmatchIndex(win, -1) {
		name := "curl_init"
		if loc[4] >= 0 {
			name = "curl_setopt"
		}
		consider(winStart+loc[0], winStart+loc[1], "GET", name)
	}
	if best == nil {
		return strictCall{}, false
	}
	return *best, true
}

// strictChainRegion 取调用头所在的逻辑语句片段：从当前行往前合并
// 续行（当前行以 . 开头或上一行以 ( , \ . 结尾），避免上一条语句
// 里的 requests 把本行的 cache.get 误判成请求调用。
func strictChainRegion(before string) string {
	if i := strings.LastIndex(before, ";"); i >= 0 {
		before = before[i+1:]
	}
	lines := strings.Split(before, "\n")
	start := len(lines) - 1
	for start > 0 {
		cur := strings.TrimSpace(strings.Join(lines[start:], "\n"))
		prev := strings.TrimSpace(lines[start-1])
		if cur == "" || strings.HasPrefix(cur, ".") ||
			strings.HasSuffix(prev, "(") || strings.HasSuffix(prev, ",") ||
			strings.HasSuffix(prev, "\\") || strings.HasSuffix(prev, ".") {
			start--
			continue
		}
		break
	}
	return strings.Join(lines[start:], "\n")
}

var strictHTTPMethodRe = regexp.MustCompile(`HttpMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)`)

func forwardHTTPMethod(text string, from int) string {
	end := from + 200
	if end > len(text) {
		end = len(text)
	}
	if m := strictHTTPMethodRe.FindStringSubmatch(text[from:end]); m != nil {
		return m[1]
	}
	return ""
}

var strictChainVerbRe = regexp.MustCompile(`(?i)\.(get|post|put|delete|patch|head|options)\s*\(\s*\)`)

func chainVerb(before string) string {
	ms := strictChainVerbRe.FindAllStringSubmatch(before, -1)
	if len(ms) == 0 {
		return ""
	}
	return strings.ToUpper(ms[len(ms)-1][1])
}

var strictBuilderVerbRe = regexp.MustCompile(`\.(post|put|delete|patch)\s*\(`)

func forwardBuilderVerb(text string, from int) string {
	end := from + 240
	if end > len(text) {
		end = len(text)
	}
	if m := strictBuilderVerbRe.FindStringSubmatch(text[from:end]); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

var strictDataArgRe = regexp.MustCompile(`(?i)\bdata\s*=`)

func forwardHasDataArg(text string, from int) bool {
	end := from + 200
	if end > len(text) {
		end = len(text)
	}
	seg := text[from:end]
	if i := strings.Index(seg, ")"); i >= 0 {
		// 只看同一调用内（粗略以首个右括号为界，嵌套调用可能截断，可接受）。
		seg = seg[:i]
	}
	return strictDataArgRe.MatchString(seg)
}

var strictBodyArgRe = regexp.MustCompile(`(?i)\b(data|json|params|headers|body|form)\s*=`)

// strictCallHasBodyArg 调用实参里带 data/json/params/headers 等，
// 对应 JS 侧 hasContext 的 +1。
func strictCallHasBodyArg(text string, litStart int) bool {
	end := litStart + 240
	if end > len(text) {
		end = len(text)
	}
	return strictBodyArgRe.MatchString(text[litStart:end])
}
