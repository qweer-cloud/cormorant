package rule

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	jwtRe     = regexp.MustCompile(`[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`)
	cloudAKRe = regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,20}|AKID[A-Za-z0-9]{32}|AIza[0-9A-Za-z_\-]{35}`)
	privKeyRe = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]{1,30} )?PRIVATE KEY-----`)
	dsnRe     = regexp.MustCompile(`(?i)\b(?:jdbc:[a-z0-9]{2,20}://|mysql://|mariadb://|postgres(?:ql)?://|mongodb(?:\+srv)?://|redis(?:s)?://|amqp(?:s)?://|mssql://|sqlserver://|clickhouse://|elasticsearch://)[^\s"'<>\\\x60]{4,1000}`)
	// 键 token 只做粗圈（标识符/点分层级/连字符），精确凭据语义由 isCredentialKeyName
	// 词分段判定（支持驼峰内嵌如 dbPassword/apiSecret，排除 monkey/apiKeyVersion）。
	credKeyToken = `[A-Za-z_][A-Za-z0-9_.\-]{0,127}`
	// 闭合引号不纳入全匹配尾部（由 validateCred 验证紧随内容组），使闭合引号留作
	// 相邻下一项赋值的左侧边界（如 password="abcdefgh"token="12345678" 两个均提取）。
	credRe       = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])(` + credKeyToken + `)["']?\s*[:=]\s*(?:"((?:[^"\\\r\n]|\\.){5,1000})|'((?:[^'\\\r\n]|\\.){5,1000})|` + "`" + `((?:[^` + "`" + `\\\r\n]|\\.){5,1000})` + `|([^\s"'` + "`" + `<>}{]{5,1000}))`)
	credHTMLRe   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])(` + credKeyToken + `)&quot;\s*:\s*&quot;([^&\r\n]{5,1000})`)
	credConcatRe = regexp.MustCompile(`^(?:\+\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*(?:\+.*)?|[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*\+(?:\s|$|["'` + "`" + `]).*)$`)
	authHeaderRe = regexp.MustCompile(`(?i)\bAuthorization["']?\s*[:=]\s*["']?(Bearer|Basic)\s+["']?([A-Za-z0-9._~+/=$%!#@:\-]{8,1000})["']?`)
	// 已知格式的独立令牌前缀（GitHub/GitLab/OpenAI/Stripe）；精确长度/字符集约束降低普通字符串误报。
	ghClassicTokenRe = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)
	ghPatRe          = regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`)
	gitlabPatRe      = regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{20,}`)
	openaiKeyRe      = regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9]{32,}`)
	stripeLiveRe     = regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`)
	// Cookie 值捕获到 Cookie 分隔符（;、空白、闭合引号）为止，保留 $ ! # @ 等密码特殊字符，
	// 避免正则截断后交给硬编码凭据规则而键名不被识别导致的互相推让漏报。
	cookieRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|ci_session|sessionid|session_id|SESSID|SESSION|csrftoken|XSRF-TOKEN)\s*=\s*["']?([^;\s"'&,<>}{` + "`" + `]{8,1000})`)
)

// ---------------------------------------------------------------------------
// JWT（结构型）
// ---------------------------------------------------------------------------

var ruleJWT = &Rule{
	ID:          "jwt",
	Name:        "JWT 令牌",
	Tier:        TierA,
	Description: "三段式 JWT，真实 base64url 解码 header/payload 并校验 JSON 结构",
	Sensitive:   true,
	Priority:    95,
	Pattern:     jwtRe,
	Validate:    validateJWT,
}

func isB64URL(b byte) bool {
	return isAlnum(b) || b == '_' || b == '-'
}

var jwtKnownAlgs = map[string]bool{
	"HS256": true, "HS384": true, "HS512": true,
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true, "ES256K": true,
	"PS256": true, "PS384": true, "PS512": true,
	"EdDSA": true, "none": true,
}

func validateJWT(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	// 四段式 token 的前三段不得截取命中：点号紧贴同样视为未结束的令牌串。
	if isB64URL(prevByte(text, s)) || prevByte(text, s) == '.' ||
		isB64URL(nextByte(text, e)) || nextByte(text, e) == '.' {
		return nil
	}
	v := text[s:e]
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil
	}
	alg, _ := hdr["alg"].(string)
	if alg == "" {
		return nil
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	// payload 不假设为 JSON 对象（数组/字符串/数字 claims 同样合法形态），
	// 但必须是合法 JSON；UseNumber 避免 exp 超大 float 转 int64 溢出。
	dec := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	dec.UseNumber()
	var payload any
	if err := dec.Decode(&payload); err != nil {
		return nil
	}
	conf := 96
	meta := map[string]string{"alg": alg, "signed": "1"}
	switch {
	case alg == "none" && parts[2] != "":
		// alg=none 却带签名段：形态矛盾，降为低置信线索。
		conf = 45
		meta["signed"] = "0"
		meta["alg_none_with_signature"] = "1"
	case parts[2] == "":
		conf = 72
		meta["signed"] = "0"
	case len(parts[2]) < 8:
		// 签名段过短不可能是真实签名（HS256 签名 base64url 约 43 字符）。
		conf = 55
		meta["short_signature"] = "1"
	}
	if !jwtKnownAlgs[alg] && conf > 60 {
		conf = 60
		meta["unknown_alg"] = "1"
	}
	if obj, ok := payload.(map[string]any); ok {
		if expNum, ok := obj["exp"].(json.Number); ok {
			if expF, err := expNum.Float64(); err == nil {
				if expF < 0 || expF > 253402300799 { // 9999-12-31
					meta["exp"] = "out_of_range"
				} else {
					meta["exp"] = time.Unix(int64(expF), 0).Format("2006-01-02 15:04")
				}
			}
		}
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 云访问密钥 AK（上下文型）
// ---------------------------------------------------------------------------

var ruleCloudAK = &Rule{
	ID:          "cloud_ak",
	Name:        "云访问密钥 AK",
	Tier:        TierB,
	Description: "AWS / 阿里云 / 腾讯云 / GCP 的 AccessKey ID 形态，上下文含密钥词时提权",
	Sensitive:   true,
	Priority:    92,
	Pattern:     cloudAKRe,
	Validate:    validateCloudAK,
}

func validateCloudAK(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := text[s:e]
	if isAlnum(prevByte(text, s)) || isAlnum(nextByte(text, e)) {
		return nil
	}
	provider := ""
	switch {
	case strings.HasPrefix(v, "AKIA"), strings.HasPrefix(v, "ASIA"), strings.HasPrefix(v, "ABIA"), strings.HasPrefix(v, "ACCA"):
		provider = "aws"
	case strings.HasPrefix(v, "LTAI"):
		provider = "aliyun"
	case strings.HasPrefix(v, "AKID"):
		provider = "tencent"
	case strings.HasPrefix(v, "AIza"):
		provider = "gcp"
	}
	conf := 84
	meta := map[string]string{"provider": provider}
	if kw := hasKeyword(text, s, e, 80, "accesskey", "access_key", "aws", "aliyun", "aliyuncs", "tencentcloud", "secret", "credential", "s3", "oss", "bucket"); kw != "" {
		conf = 95
		meta["hint"] = kw
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 私钥块（结构型）
// ---------------------------------------------------------------------------

var rulePrivateKey = &Rule{
	ID:          "private_key",
	Name:        "私钥",
	Tier:        TierA,
	Description: "PEM 私钥块，识别 BEGIN/END 配对并按内容哈希去重",
	Sensitive:   true,
	Priority:    100,
	Pattern:     privKeyRe,
	Validate:    validatePrivateKey,
}

// pemBodyLines 收集 BEGIN 头之后连续的 PEM 正文行（base64 行与 Proc-Type/DEK-Info
// 头行），遇到空行/非 base64 行停止。返回拼接正文（去空白）与正文结束偏移。
func pemBodyLines(text string, pos int) (string, int) {
	var b strings.Builder
	cur := pos
	for cur < len(text) {
		lineEnd := strings.IndexByte(text[cur:], '\n')
		var line string
		next := len(text)
		if lineEnd < 0 {
			line = text[cur:]
		} else {
			line = text[cur : cur+lineEnd]
			next = cur + lineEnd + 1
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if b.Len() == 0 {
				cur = next
				continue
			}
			break
		}
		if strings.HasPrefix(trimmed, "Proc-Type:") || strings.HasPrefix(trimmed, "DEK-Info:") ||
			strings.HasPrefix(trimmed, "Comment:") {
			cur = next
			continue
		}
		isB64 := len(trimmed) >= 4
		for i := 0; i < len(trimmed) && isB64; i++ {
			c := trimmed[i]
			if !isAlnum(c) && c != '+' && c != '/' && c != '=' {
				isB64 = false
			}
		}
		if !isB64 {
			break
		}
		b.WriteString(trimmed)
		cur = next
		if lineEnd < 0 {
			break
		}
	}
	return b.String(), cur
}

func validatePrivateKey(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	header := text[s:e]
	typ := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(header, "-----BEGIN "), "PRIVATE KEY-----"))
	displayTyp := typ
	if displayTyp == "" {
		displayTyp = "PKCS8"
	}
	meta := map[string]string{"type": displayTyp, "complete": "0"}
	limit := e + 65536
	if limit > len(text) {
		limit = len(text)
	}
	tail := text[e:limit]
	// END 必须与 BEGIN 类型配对（RSA↔RSA、泛型↔泛型），错配不算完整块。
	endMarker := "-----END " + typ + "PRIVATE KEY-----"
	if typ != "" {
		endMarker = "-----END " + typ + " PRIVATE KEY-----"
	}
	body, bodyEnd := pemBodyLines(text, e)
	end := bodyEnd
	complete := false
	if i := strings.Index(tail, endMarker); i >= 0 {
		// 正文只取 BEGIN 与配对 END 之间的 base64 行。
		body, _ = pemBodyLines(text[:e+i], e)
		end = e + i + len(endMarker)
		complete = true
		meta["complete"] = "1"
	} else if strings.Contains(tail, "PRIVATE KEY-----") && strings.Contains(tail, "-----END ") {
		meta["end_mismatch"] = "1"
	}
	// 正文校验：base64 可解码（补齐 padding）且长度达到最小密钥材料量级。
	bodyValid := false
	if len(body) >= 20 {
		padded := body
		for len(padded)%4 != 0 {
			padded += "="
		}
		if _, err := base64.StdEncoding.DecodeString(padded); err == nil {
			bodyValid = true
		}
	}
	conf := 40 // 仅 BEGIN 头、无有效正文：低置信线索
	switch {
	case complete && bodyValid:
		conf = 99
	case complete && !bodyValid:
		conf = 45
		meta["invalid_body"] = "1"
	case bodyValid:
		conf = 78
	}
	if end <= e {
		end = e
	}
	// 完整 SHA-256（不截断）；不完整时只哈希正文本身，不含其后无关上下文，
	// 同一私钥在不同上下文指纹一致。
	sum := sha256.Sum256([]byte(body))
	return &Match{
		Start: s, End: end,
		Normalized: "pk:" + hex.EncodeToString(sum[:]),
		Confidence: conf,
		Meta:       meta,
	}
}

// ---------------------------------------------------------------------------
// 数据库 / 中间件连接串（结构型）
// ---------------------------------------------------------------------------

var ruleDSN = &Rule{
	ID:          "db_dsn",
	Name:        "数据库连接串",
	Tier:        TierA,
	Description: "带协议头的 MySQL / PostgreSQL / MongoDB / Redis 等连接串，含密码时置信度更高",
	Sensitive:   true,
	Priority:    88,
	Pattern:     dsnRe,
	Validate:    validateDSN,
}

// validDSNHost 校验 DSN 主机段：IPv4、[IPv6]、localhost 或合法 DNS 标签序列。
func validDSNHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.HasPrefix(host, "[") {
		return strings.HasSuffix(host, "]") && len(host) > 2 &&
			strings.Contains(host, ":")
	}
	// IPv4
	if parts := strings.Split(host, "."); len(parts) == 4 {
		allNum := true
		for _, part := range parts {
			if part == "" || len(part) > 3 {
				allNum = false
				break
			}
			n := 0
			for i := 0; i < len(part); i++ {
				if !isDigit(part[i]) {
					allNum = false
					break
				}
				n = n*10 + int(part[i]-'0')
			}
			if !allNum || n > 255 {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !isAlnum(label[i]) && label[i] != '-' && label[i] != '_' {
				return false
			}
		}
	}
	return true
}

func validateDSN(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	raw := text[s:e]
	// 尾部标点裁剪：句末 .,; 直接削；)]} 仅在括号不配平时削（密码尾部合法字符保留）。
	v := strings.TrimRight(raw, ".,;")
	for len(v) > 0 {
		last := v[len(v)-1]
		var open byte
		switch last {
		case ')':
			open = '('
		case ']':
			open = '['
		case '}':
			open = '{'
		default:
			open = 0
		}
		if open == 0 || strings.Count(v, string(open)) >= strings.Count(v, string(last)) {
			break
		}
		v = v[:len(v)-1]
		v = strings.TrimRight(v, ".,;")
	}
	e = s + len(v)
	sep := strings.Index(v, "://")
	if sep <= 0 {
		return nil
	}
	scheme := strings.ToLower(v[:sep])
	rest := v[sep+3:]
	slash := strings.IndexAny(rest, "/?#")
	authority := rest
	if slash >= 0 {
		// 密码中可能含未编码的 '/' 或 '?'：若最后一个 '@' 落在首个分隔符之后且其后
		// 仍有真正的路径分隔符，则 userinfo 边界应延伸到该真实 '@' 之后的 authority 末尾。
		if lastAt := strings.LastIndexByte(rest, '@'); lastAt > slash {
			if sub := rest[lastAt+1:]; sub != "" {
				if nextSep := strings.IndexAny(sub, "/?#"); nextSep >= 0 {
					slash = lastAt + 1 + nextSep
				}
			}
		}
		authority = rest[:slash]
	}
	if len(authority) < 3 {
		return nil
	}
	at := strings.LastIndex(authority, "@")
	host := authority
	hasUser, hasPassword := false, false
	password := ""
	if at >= 0 {
		hasUser = true
		userinfo := authority[:at]
		host = authority[at+1:]
		if c := strings.Index(userinfo, ":"); c >= 0 && c+1 < len(userinfo) {
			hasPassword = true
			password = userinfo[c+1:]
		}
	}
	hostOnly := host
	port := ""
	if strings.HasPrefix(host, "[") {
		if close := strings.IndexByte(host, ']'); close >= 0 {
			hostOnly = host[:close+1]
			if close+1 < len(host) && host[close+1] == ':' {
				port = host[close+2:]
			} else if close+1 < len(host) {
				return nil
			}
		}
	} else if c := strings.LastIndex(host, ":"); c >= 0 {
		hostOnly = host[:c]
		port = host[c+1:]
	}
	if !validDSNHost(hostOnly) {
		return nil
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil
		}
	}
	meta := map[string]string{"scheme": scheme, "host": hostOnly}
	conf := 50 // 无 userinfo 的裸连接串只是线索
	switch {
	case hasPassword:
		conf = 95
		if isCredPlaceholderValue(password) || strings.Contains(password, "***") {
			conf = 40
			meta["placeholder"] = "1"
		}
	case hasUser:
		conf = 68
	default:
		if strings.Contains(hostOnly, ".") || hostOnly == "localhost" {
			conf = 62
		}
	}
	// 正则上限截断检测：匹配顶到上限且下一字节仍是 DSN 字符时标记 truncated 并降置信。
	if len(raw) >= 2048+sep+3 && e < len(text) {
		if nb := text[e]; nb != 0 && !strings.ContainsRune(" \t\r\n\"'<>`", rune(nb)) {
			meta["truncated"] = "1"
			if conf > 70 {
				conf = 70
			}
		}
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 硬编码凭据（上下文型）
// ---------------------------------------------------------------------------

var ruleCred = &Rule{
	ID:          "hardcoded_cred",
	Name:        "硬编码凭据",
	Tier:        TierB,
	Description: "password / secret / api_key / token 等键值对里的明文值（支持成对引号、模板字符串与 $%&;, 等特殊字符）",
	Sensitive:   true,
	Priority:    70,
	Pattern:     credRe,
	Validate:    validateCred,
	ValidateAll: validateCredAll,
}

// Authorization 头中的 Bearer/Basic 凭据（独立于 JWT 规则，使用独立 RuleID 以通过 CLI selectRules 去重）。
var ruleAuthHeader = &Rule{
	ID:          "authorization",
	Name:        "Authorization 凭据",
	Tier:        TierB,
	Description: "Authorization 头中的 Bearer/Basic 凭据（非 JWT 的不透明令牌与 Base64 凭据）",
	Sensitive:   true,
	Priority:    72,
	Pattern:     authHeaderRe,
	Validate:    validateAuthHeader,
}

// 独立出现的已知格式 API Token（GitHub/GitLab/OpenAI/Stripe）。
var ruleTokenPrefix = &Rule{
	ID:          "api_token",
	Name:        "API 访问令牌",
	Tier:        TierB,
	Description: "独立出现的 GitHub PAT / GitLab glpat- / OpenAI sk- / Stripe sk_live_ 格式令牌",
	Sensitive:   true,
	Priority:    68,
	Pattern:     tokenPrefixRe,
	Validate:    validateTokenPrefix,
}

// HTML 实体包裹的 JSON 凭据键值（&quot;password&quot;:&quot;value&quot;）。
var ruleCredHTML = &Rule{
	ID:          "hardcoded_cred_html",
	Name:        "硬编码凭据（HTML 实体）",
	Tier:        TierB,
	Description: "HTML 实体包裹的凭据键值（password / token 等）",
	Sensitive:   true,
	Priority:    70,
	Pattern:     credHTMLRe,
	Validate:    validateCredHTML,
	ValidateAll: validateCredHTMLAll,
}

var credSkipValues = map[string]bool{
	"bearer": true, "basic": true, "digest": true, "oauth": true,
	"null": true, "none": true, "nil": true, "undefined": true,
	"true": true, "false": true, "nan": true,
}

var credPlaceholderValues = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true,
	"changeme": true, "example": true, "sample": true, "test": true, "dummy": true,
	"placeholder": true, "your_password": true, "yourpassword": true,
	"your-api-key": true, "yourapikey": true, "apikey": true, "secret_key": true,
}

func hasMixed(v string) bool {
	var upper, lower, digit, symbol bool
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	return (upper && lower) || (digit && (upper || lower || symbol))
}

// unescapeCredQuoted 还原引号值中的转义序列（\\n/\\t/\\xHH/\\uXXXX 含代理对/
// \\u{...} 与引号/反斜杠转义），使归一化与真实值一致。未知转义保留反斜杠，
// 避免把 Windows 路径类值（C:\\Users）误解码。
func unescapeCredQuoted(v string) string {
	if !strings.Contains(v, "\\") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	hexVal := func(c byte) (int, bool) {
		switch {
		case c >= '0' && c <= '9':
			return int(c - '0'), true
		case c >= 'a' && c <= 'f':
			return int(c-'a') + 10, true
		case c >= 'A' && c <= 'F':
			return int(c-'A') + 10, true
		}
		return 0, false
	}
	parseHex := func(pos, n int) (int, bool) {
		if pos+n > len(v) {
			return 0, false
		}
		val := 0
		for i := 0; i < n; i++ {
			h, ok := hexVal(v[pos+i])
			if !ok {
				return 0, false
			}
			val = val*16 + h
		}
		return val, true
	}
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i+1 >= len(v) {
			b.WriteByte(v[i])
			continue
		}
		switch v[i+1] {
		case '"', '\'', '`', '\\', '/':
			b.WriteByte(v[i+1])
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
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'v':
			b.WriteByte('\v')
			i++
		case '0':
			b.WriteByte(0)
			i++
		case 'x':
			if val, ok := parseHex(i+2, 2); ok {
				b.WriteRune(rune(val))
				i += 3
			} else {
				b.WriteByte(v[i])
			}
		case 'u':
			if i+2 < len(v) && v[i+2] == '{' {
				if close := strings.IndexByte(v[i+3:], '}'); close > 0 && close <= 6 {
					if val, err := strconv.ParseInt(v[i+3:i+3+close], 16, 32); err == nil &&
						val >= 0 && val <= 0x10FFFF && !(val >= 0xD800 && val <= 0xDFFF) {
						b.WriteRune(rune(val))
						i += 3 + close
						continue
					}
				}
				b.WriteByte(v[i])
				continue
			}
			if val, ok := parseHex(i+2, 4); ok {
				i += 5
				// 代理对合并
				if val >= 0xD800 && val <= 0xDBFF && i+6 < len(v)+1 &&
					i+1 < len(v) && v[i+1] == '\\' && i+2 < len(v) && v[i+2] == 'u' {
					if lo, ok2 := parseHex(i+3, 4); ok2 && lo >= 0xDC00 && lo <= 0xDFFF {
						b.WriteRune(rune(0x10000 + (val-0xD800)*0x400 + (lo - 0xDC00)))
						i += 6
						continue
					}
				}
				if val >= 0xD800 && val <= 0xDFFF {
					b.WriteRune('\uFFFD')
				} else {
					b.WriteRune(rune(val))
				}
			} else {
				b.WriteByte(v[i])
			}
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

func isCredTemplatePlaceholder(v string) bool {
	t := strings.TrimSpace(v)
	if strings.HasPrefix(t, "${") && strings.HasSuffix(t, "}") {
		return true
	}
	if strings.HasPrefix(t, "{{") && strings.HasSuffix(t, "}}") {
		return true
	}
	if strings.HasPrefix(t, "<%") && strings.HasSuffix(t, "%>") {
		return true
	}
	if len(t) >= 3 && t[0] == '<' && t[len(t)-1] == '>' {
		return true
	}
	return strings.Contains(v, "***")
}

var credPlaceholderWords = []string{"example", "changeme", "placeholder", "dummy", "sample", "test", "your"}

// hasPlaceholderPrefix 判断值是否以占位词开头且其后是明确边界（数字/分隔符/驼峰大写），
// 如 test123456、examplePass1、your_password_here；testament123 这类普通词不算。
func hasPlaceholderPrefix(v string) bool {
	lv := strings.ToLower(v)
	for _, ph := range credPlaceholderWords {
		if lv == ph {
			return true
		}
		if !strings.HasPrefix(lv, ph) || len(v) <= len(ph) {
			continue
		}
		next := v[len(ph)]
		if (next >= '0' && next <= '9') || next == '_' || next == '-' || next == ' ' || next == '.' ||
			(next >= 'A' && next <= 'Z') {
			return true
		}
	}
	return false
}

// isCredPlaceholderValue 占位凭据判定：精确占位词、占位前缀（test123456），或
// 分隔/驼峰分段中含完整占位词（my_test_password）。仅子串包含不算，避免误杀真值。
func isCredPlaceholderValue(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if credPlaceholderValues[lv] || allSameChar(v) || hasPlaceholderPrefix(v) {
		return true
	}
	for _, seg := range splitCredKeyWords(v) {
		for _, ph := range credPlaceholderWords {
			if seg == ph {
				return true
			}
		}
	}
	return false
}

// credValueMatch 是凭据键值匹配的共同构造逻辑（用于普通/引号/模板/HTML 实体形式）。
func credValueMatch(key, v string, start, end int, unquoted bool) *Match {
	return credValueMatchExpr(key, v, start, end, unquoted, false)
}

func credValueMatchExpr(key, v string, start, end int, unquoted, possibleExpr bool) *Match {
	meta := map[string]string{"key": strings.ToLower(key)}
	conf := 70
	switch {
	case isCredPlaceholderValue(v):
		conf = 32
		meta["placeholder"] = "1"
	case possibleExpr:
		// 无引号驼峰标识符既可能是变量引用（token: someVariableName）也可能是
		// 字面密码（password=RiverStone）：不整条丢弃，但降为低置信线索，
		// 不再以高置信污染结果。
		conf = 40
		meta["possible_expression"] = "1"
	default:
		if len(v) >= 12 {
			conf += 8
		}
		if hasMixed(v) {
			conf += 8
		}
		if conf > 92 {
			conf = 92
		}
	}
	if unquoted {
		meta["quoted"] = "0"
	} else {
		meta["quoted"] = "1"
	}
	return &Match{Start: start, End: end, Normalized: v, Confidence: conf, Meta: meta}
}

// isCredentialKeyName 校验捕获到的键名是否为明确凭据键（而非仅包含敏感词的普通字段名）：
//   - 支持 password/passwd/pwd/passcode/passphrase/secret/token/api_key/apikey、
//     access_key(_id/_secret)、access/refresh/id/session/auth_token、client/app_secret、
//     private_key 等明确键名及大小写/下划线/连字符/点分层级（db.password、config.auth.token）；
//   - 拒绝 passwordLabel、tokenName、tokenType、apiKeyField 等后缀扩展的普通字段名。
func isCredentialKeyName(key string) bool {
	raw := strings.TrimSpace(key)
	raw = strings.Trim(raw, `"'`)
	if raw == "" {
		return false
	}
	// 拒绝以分隔符结尾的残缺键 token（正则粗圈字符类含 ._-）。
	if strings.HasSuffix(raw, ".") || strings.HasSuffix(raw, "-") || strings.HasSuffix(raw, "_") {
		return false
	}
	// 点分层级键仅校验最后一段（如 db.password、config.auth.token、app.api_key）。
	if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
		raw = raw[dot+1:]
	}
	lower := strings.ToLower(raw)
	norm := strings.NewReplacer("_", "", "-", "").Replace(lower)
	switch norm {
	case "password", "passwd", "pwd", "passcode", "passphrase",
		"secret", "token", "apikey",
		"accesskey", "accesskeyid", "accesskeysecret",
		"accesstoken", "refreshtoken", "idtoken", "sessiontoken", "authtoken", "csrftoken",
		"clientsecret", "appsecret", "privatekey", "secretkey", "secretkeyid",
		"apitoken":
		return true
	}
	words := splitCredKeyWords(raw)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	switch last {
	case "password", "passwd", "pwd", "passcode", "passphrase", "secret", "token":
		return true
	}
	if len(words) >= 2 {
		prev := words[len(words)-2]
		if last == "key" {
			switch prev {
			case "api", "access", "private", "secret", "client", "app", "auth", "signing", "encryption", "master":
				return true
			}
		}
		if last == "id" && prev == "key" && len(words) >= 3 {
			switch words[len(words)-3] {
			case "access", "api", "secret":
				return true
			}
		}
	}
	return false
}

// splitCredKeyWords 按 _/- 与驼峰边界切分原始大小写键名（保留 camelCase 词义）。
func splitCredKeyWords(key string) []string {
	var out []string
	for _, seg := range strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' }) {
		rs := []rune(seg)
		start := 0
		for i := 1; i < len(rs); i++ {
			prev, cur := rs[i-1], rs[i]
			curUpper := cur >= 'A' && cur <= 'Z'
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			prevUpper := prev >= 'A' && prev <= 'Z'
			nextLower := i+1 < len(rs) && rs[i+1] >= 'a' && rs[i+1] <= 'z'
			if curUpper && (prevLowerOrDigit || (prevUpper && nextLower)) {
				if i > start {
					out = append(out, strings.ToLower(string(rs[start:i])))
				}
				start = i
			}
		}
		if start < len(rs) {
			out = append(out, strings.ToLower(string(rs[start:])))
		}
	}
	return out
}

// isKnownAPITokenValue 判断值是否为已知前缀格式（ghp_/gho_/glpat-/sk-/sk_live_ 等）令牌；
// 此类令牌统一归 api_token 规则，普通凭据规则不再重复占用同一秘密区间。
func isKnownAPITokenValue(v string) bool {
	if v == "" {
		return false
	}
	loc := tokenPrefixRe.FindStringIndex(v)
	return loc != nil && loc[0] == 0 && loc[1] == len(v)
}

// credNextAssignmentLike 判断分隔符后的剩余串是否形如下一个合法键值赋值（如 next=1、user.token:）。
func credNextAssignmentLike(s string) bool {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return false
	}
	i := 0
	for i < len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			i++
			continue
		}
		if i > 0 && ((c >= '0' && c <= '9') || c == '.' || c == '-') {
			i++
			continue
		}
		break
	}
	if i < 2 || i >= len(s) {
		return false
	}
	rest := strings.TrimLeft(s[i:], " \t")
	if rest == "" {
		return false
	}
	if rest[0] != ':' && rest[0] != '=' {
		return false
	}
	val := strings.TrimLeft(rest[1:], " \t")
	return val != ""
}

// credKeyInURLQueryContext 判断匹配键是否位于 URL query 中（如 https://host/login?password=...）。
func credKeyInURLQueryContext(text string, keyStart int) bool {
	if keyStart <= 0 || keyStart > len(text) {
		return false
	}
	// 回看当前 token/行内最近的分隔符，限制窗口避免跨行误判。
	lo := keyStart - 1
	for lo >= 0 && keyStart-lo < 240 {
		c := text[lo]
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '<' || c == '>' || c == '`' || c == '(' || c == ')' || c == '[' || c == ']' || c == '{' || c == '}' || c == ',' {
			break
		}
		lo--
	}
	lo++
	prefix := text[lo:keyStart]
	q := strings.IndexByte(prefix, '?')
	if q < 0 {
		return false
	}
	beforeQ := prefix[:q]
	return strings.Contains(beforeQ, "://") || strings.HasPrefix(beforeQ, "/") || beforeQ == ""
}

// credKeyInShellContext 判断匹配键是否位于显式 shell/环境变量赋值行（export/set/declare/env/$env:）。
func credKeyInShellContext(text string, keyStart int) bool {
	if keyStart <= 0 || keyStart > len(text) {
		return false
	}
	lo := keyStart
	for lo > 0 && keyStart-lo < 120 {
		if text[lo-1] == '\n' || text[lo-1] == '\r' {
			break
		}
		lo--
	}
	lb := strings.ToLower(strings.TrimSpace(text[lo:keyStart]))
	if lb == "" {
		return false
	}
	for _, p := range []string{"export", "set", "declare", "env", "setx"} {
		if lb == p {
			return true
		}
		if strings.HasPrefix(lb, p+" ") || strings.Contains(lb, "; "+p+" ") || strings.Contains(lb, "&& "+p+" ") {
			return true
		}
	}
	return strings.Contains(lb, "$env:") || strings.Contains(lb, "$env ")
}

// credUnquotedValue 按语法上下文裁剪无引号值：
//   - URL query 上下文：& 为参数分隔符，值止于 &；
//   - 显式 shell/env 上下文：;、& 为命令/后台分隔符，值止于分隔符（逗号保留）；
//   - 普通配置/JS/JSON 赋值：& ; , 作为密码组成部分保留，仅当其后紧跟下一个合法键值
//     赋值（如 &next=1 / ,other:）时才截断，避免不同密码因截断合并为同一 Finding。
func credUnquotedValue(text string, keyStart, valueStart int, rawVal string) (string, int) {
	cut := len(rawVal)
	if credKeyInURLQueryContext(text, keyStart) {
		if i := strings.IndexByte(rawVal, '&'); i >= 0 {
			cut = i
		}
	} else if credKeyInShellContext(text, keyStart) {
		for i := 0; i < len(rawVal); i++ {
			switch rawVal[i] {
			case ';', '&':
				cut = i
			}
			if cut < len(rawVal) {
				break
			}
		}
	} else {
		for i := 0; i < len(rawVal); i++ {
			c := rawVal[i]
			if (c == '&' || c == ';' || c == ',') && credNextAssignmentLike(rawVal[i+1:]) {
				cut = i
				break
			}
		}
	}
	v := rawVal[:cut]
	v = strings.TrimRight(v, ".,;)]}")
	return v, valueStart + len(v)
}

// isIdentifierToken 判断 s 是否为单个标识符（字母/_/$ 开头，后接字母数字/_/$）。
func isIdentifierToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// isExpressionCredValue 判断无引号值是否为明确代码表达式而非字面秘密：
//   - 函数调用/下标访问：getPassword()、os.Getenv("X")、config["secret"]；
//   - 成员表达式：process.env.DB_PASS、window.__CONFIG__.key（全大写环境变量键
//     如 DB_PASSWORD=abc.def123 视为字面值保留，避免误杀 .env 形态）。
func isExpressionCredValue(key, v string) bool {
	if strings.ContainsAny(v, "([") {
		return true
	}
	if strings.Contains(v, ".") {
		parts := strings.Split(v, ".")
		allIdent := len(parts) > 1
		for _, part := range parts {
			if !isIdentifierToken(part) {
				allIdent = false
				break
			}
		}
		if allIdent && key != strings.ToUpper(key) {
			return true
		}
	}
	return false
}

// isPossibleVariableRef 判断无引号值是否为疑似变量引用（无数字驼峰标识符如
// someVariableName、userPassword，或 $/_ 开头标识符）。与字面密码形态重叠，
// 只降级不丢弃；纯小写单词（correcthorse）与含数字值不算。
func isPossibleVariableRef(v string) bool {
	if isIdentifierToken(v) {
		hasDigit, hasLower, hasUpper := false, false, false
		for i := 0; i < len(v); i++ {
			switch {
			case v[i] >= '0' && v[i] <= '9':
				hasDigit = true
			case v[i] >= 'a' && v[i] <= 'z':
				hasLower = true
			case v[i] >= 'A' && v[i] <= 'Z':
				hasUpper = true
			}
		}
		if !hasDigit && hasLower && hasUpper {
			return true
		}
		if (v[0] == '$' || v[0] == '_') && !hasDigit {
			return true
		}
	}
	return false
}

// credSeparatorPos 返回键与值之间 ':'/'=' 的位置，找不到返回 -1。
func credSeparatorPos(text string, keyEnd, valueStart int) int {
	for i := keyEnd; i < valueStart && i < len(text); i++ {
		if text[i] == ':' || text[i] == '=' {
			return i
		}
	}
	return -1
}

// 行界查找有界：无换行的大文件/压缩 JS 中逐候选扫到文件首尾会退化为 O(n²)。
// 上下文判定只需键前数 KB 与值后少量字符。
func credLineStart(text string, pos int) int {
	if pos > len(text) {
		pos = len(text)
	}
	lo := pos - 4096
	if lo < 0 {
		lo = 0
	}
	if i := strings.LastIndexByte(text[lo:pos], '\n'); i >= 0 {
		return lo + i + 1
	}
	return lo
}

func credLineEnd(text string, pos int) int {
	hi := pos + 4096
	if hi > len(text) {
		hi = len(text)
	}
	if i := strings.IndexByte(text[pos:hi], '\n'); i >= 0 {
		return pos + i
	}
	return hi
}

// isJSConcatExpressionValue 判断被引号捕获的内容是否其实是字符串拼接表达式的
// 中段，如 ` + a.rand_token + `。真字面量 x+y+z、Ab+cd 123! 不符合此形态：
// 这里要求空白包围的 + 与标识符/成员表达式相邻。
func isJSConcatExpressionValue(v string) bool {
	t := strings.TrimSpace(v)
	if !strings.Contains(t, "+") {
		return false
	}
	return credConcatRe.MatchString(t)
}

// isQueryTemplateConcat 判断键是否只是 URL query 字符串模板的尾巴：
// "&rand_token=" + a.rand_token + "&embed=1"。此时 key= 在前一个字符串字面量
// 内部，紧跟的引号是闭引号而非值开引号，正则会把拼接中段误当引号值。
func isQueryTemplateConcat(text string, keyStart, keyEnd, valueStart int, v string) bool {
	if !isJSConcatExpressionValue(v) {
		return false
	}
	sep := credSeparatorPos(text, keyEnd, valueStart)
	if sep < 0 || text[sep] != '=' || valueStart <= 0 {
		return false
	}
	// 闭引号紧贴等号（模板片段 "...key="），正常赋值 key = "value" 引号前是分隔符+空白，
	// 或 key="value" 时键前不是 ?/&/引号。
	if sep+1 != valueStart-1 {
		return false
	}
	if keyStart <= 0 {
		return false
	}
	switch text[keyStart-1] {
	case '?', '&', '"', '\'', '`':
		return true
	}
	return false
}

func credWordBoundaryAt(text string, start, end int) bool {
	isWord := func(c byte) bool {
		return c == '_' || c == '$' || c >= '0' && c <= '9' ||
			c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	if start > 0 && isWord(text[start-1]) {
		return false
	}
	if end < len(text) && isWord(text[end]) {
		return false
	}
	return true
}

// isDeclaredJSIdentifier 在同文本内查找标识符的形参/变量声明（有界扫描）。
// 只作 JS 语境加强，不单独作为拒绝理由，避免配置文件同名普通词被误杀。
func isDeclaredJSIdentifier(text, name string, around int) bool {
	if name == "" {
		return false
	}
	lo := around - 16384
	if lo < 0 {
		lo = 0
	}
	hi := around + 16384
	if hi > len(text) {
		hi = len(text)
	}
	for from, seen := lo, 0; seen < 64; {
		i := strings.Index(text[from:hi], name)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(name)
		from = end
		if !credWordBoundaryAt(text, start, end) {
			continue
		}
		seen++
		lo := start - 160
		if lo < 0 {
			lo = 0
		}
		before := strings.ToLower(text[lo:start])
		// var/let/const name、function f(name、function f(a, name
		for _, kw := range []string{"var ", "let ", "const ", "var\t", "let\t", "const\t"} {
			if j := strings.LastIndex(before, kw); j >= 0 {
				rest := strings.TrimSpace(before[j+len(kw):])
				if rest == "" || strings.HasSuffix(rest, ",") {
					return true
				}
			}
		}
		if j := strings.LastIndex(before, "function"); j >= 0 {
			rest := before[j:]
			if open := strings.IndexByte(rest, '('); open >= 0 && !strings.Contains(rest[open:], ")") {
				return true
			}
		}
		// 箭头函数形参：(name) => / (a, name) =>
		trimmed := strings.TrimSpace(before)
		if strings.HasSuffix(trimmed, "(") || strings.HasSuffix(trimmed, ",") {
			after := text[end:]
			if len(after) > 80 {
				after = after[:80]
			}
			if strings.Contains(after, ")") && strings.Contains(after, "=>") {
				return true
			}
		}
	}
	return false
}

// isJSIdentifierAssignment 判断无引号纯标识符 RHS 是否处于 JS 代码赋值语境。
// 配置文件 password: admin / password=admin123 不满足这些条件，保留真阳性。
func isJSIdentifierAssignment(text string, keyStart, keyEnd, valueStart, valueEnd int, v string) bool {
	if !isIdentifierToken(v) {
		return false
	}
	sep := credSeparatorPos(text, keyEnd, valueStart)
	if sep < 0 {
		return false
	}
	lineStart := credLineStart(text, keyStart)
	lineEnd := credLineEnd(text, valueEnd)
	prefix := text[lineStart:keyStart]
	suffix := strings.TrimSpace(text[valueEnd:lineEnd])
	lowerPrefix := strings.ToLower(prefix)

	// var/let/const pwd = dogpwd
	for _, kw := range []string{"var", "let", "const"} {
		p := strings.TrimSpace(lowerPrefix)
		if p == kw || strings.HasSuffix(p, " "+kw) || strings.HasSuffix(p, "\t"+kw) ||
			strings.HasSuffix(p, ";"+kw) || strings.HasSuffix(p, "{"+kw) {
			return true
		}
	}
	// 对象字面量 {password: dogpwd} / {password: dogpwd, ...}：无引号标识符
	// 在 JSON 中不合法；YAML flow mapping 是少见例外，要求对象闭合/逗号收尾。
	if text[sep] == ':' && strings.Contains(prefix, "{") &&
		(strings.HasPrefix(suffix, "}") || strings.HasPrefix(suffix, ",") || strings.HasPrefix(suffix, ";")) {
		return true
	}
	// 独立赋值 pwd = dogpwd; 需要附近 JS 证据或同文件声明，避免误杀
	// properties/ini 的 password=admin;comment。
	if text[sep] == '=' && strings.HasPrefix(suffix, ";") {
		if isDeclaredJSIdentifier(text, v, valueStart) {
			return true
		}
		lo := keyStart - 2048
		if lo < 0 {
			lo = 0
		}
		near := strings.ToLower(text[lo:keyStart])
		for _, marker := range []string{"<script", "function ", "function(", "var ", "let ", "const ", "=>", "document.", "window."} {
			if strings.Contains(near, marker) {
				return true
			}
		}
	}
	// 冒号赋值且值已声明为形参/变量，且同行是代码语句收尾。
	if isDeclaredJSIdentifier(text, v, valueStart) && (strings.HasPrefix(suffix, ";") || strings.HasPrefix(suffix, "}") || strings.HasPrefix(suffix, ",")) {
		return true
	}
	return false
}

// isShortCredException 5 字符短值例外：一般短串（password="abc12"）仍拒绝，
// 只放行形态明确的弱口令配置（password: admin）与带符号的引号 token（token='x+y+z'）。
func isShortCredException(text string, keyStart, keyEnd, valueStart int, key, v string, quoted bool) bool {
	if len(v) != 5 {
		return false
	}
	if quoted {
		hasLetter, hasSymbol := false, false
		for i := 0; i < len(v); i++ {
			if v[i] >= 'a' && v[i] <= 'z' || v[i] >= 'A' && v[i] <= 'Z' {
				hasLetter = true
			} else if !(v[i] >= '0' && v[i] <= '9') {
				hasSymbol = true
			}
		}
		return hasLetter && hasSymbol
	}
	sep := credSeparatorPos(text, keyEnd, valueStart)
	if sep < 0 || text[sep] != ':' {
		return false
	}
	switch strings.ToLower(key) {
	case "password", "passwd", "pwd":
	default:
		return false
	}
	prefix := strings.TrimSpace(text[credLineStart(text, keyStart):keyStart])
	if prefix != "" && prefix != "-" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !(v[i] >= 'a' && v[i] <= 'z' || v[i] >= 'A' && v[i] <= 'Z') {
			return false
		}
	}
	return true
}

// validateCred 处理硬编码凭据键值：成对引号（"..." / '...' / 模板反引号）优先完整提取，
// 值内部允许 $ % & ; , 等密码特殊字符；无引号值按实际语法上下文裁剪；模板/占位变量拒绝；
// 已知前缀 API Token 统一交由 api_token 规则，避免同一秘密重复 Finding。
func validateCred(text string, idx []int) *Match {
	if len(idx) < 12 || idx[2] < 0 {
		return nil
	}
	keyStart := idx[2]
	key := text[keyStart:idx[3]]
	if !isCredentialKeyName(key) {
		return nil
	}
	start, end := -1, -1
	rawVal := ""
	quoted := false
	for gi, off := range []int{4, 6, 8, 10} {
		if off+1 >= len(idx) || idx[off] < 0 || idx[off+1] < 0 {
			continue
		}
		start, end = idx[off], idx[off+1]
		rawVal = text[start:end]
		quoted = gi < 3
		break
	}
	if start < 0 || end <= start {
		return nil
	}
	v := rawVal
	if quoted {
		// 正则全匹配止于内容组末尾，此处要求紧随匹配的闭合引号（未闭合字符串拒绝）。
		if start <= 0 || end >= len(text) || text[end] != text[start-1] {
			return nil
		}
		v = unescapeCredQuoted(rawVal)
	} else {
		v, end = credUnquotedValue(text, keyStart, start, rawVal)
	}
	if len(v) < 6 && !isShortCredException(text, keyStart, idx[3], start, key, v, quoted) {
		return nil
	}
	if isKnownAPITokenValue(v) {
		return nil
	}
	if isCredTemplatePlaceholder(v) {
		return nil
	}
	lv := strings.ToLower(v)
	if credSkipValues[lv] {
		return nil
	}
	if unquoted := !quoted; unquoted && (strings.HasPrefix(v, "[") || strings.HasPrefix(v, "{")) {
		return nil
	}
	if quoted && isQueryTemplateConcat(text, keyStart, idx[3], start, v) {
		return nil
	}
	if !quoted && isExpressionCredValue(key, v) {
		return nil
	}
	if !quoted && isJSIdentifierAssignment(text, keyStart, idx[3], start, end, v) {
		return nil
	}
	m := credValueMatchExpr(key, v, start, end, !quoted, !quoted && isPossibleVariableRef(v))
	// 值顶到正则上限且后续仍是值字符：标记 truncated 并封顶置信，不静默截断。
	if len(rawVal) >= 1024 && end < len(text) {
		if nb := text[end]; nb != 0 && !strings.ContainsRune(" \t\r\n\"'`,;<>}{", rune(nb)) {
			m.Meta["truncated"] = "1"
			if m.Confidence > 60 {
				m.Confidence = 60
			}
		}
	}
	return m
}

// credCollectMatches 收集通过校验的凭据命中；键名粗圈匹配的候选被校验拒绝时
// （例如 `let s = "password: ..."` 中的外层变量 `s` 或 `https://...?password=...` 中的
// 协议头 `https`），在被拒候选 span 内继续查找内部真实凭据赋值，避免左most长匹配
// 吞掉紧跟其后的合法凭据键。
//
// 病理输入（大量被拒的 password/token 候选）下，旧实现会对同一候选/窗口从不同
// 分支反复递归，产生指数级重复。现在候选、已访问窗口、已产出命中三层去重，
// 并给递归展开总次数设预算；顶层候选永远全量处理，预算只限制内层挖掘。
type credCollector struct {
	text       string
	re         *regexp.Regexp
	validate   func(string, []int) *Match
	seenCand   map[[4]int]bool
	seenWindow map[[2]int]bool
	seenMatch  map[[2]int]bool
	expansions int
	budget     int
}

func (c *credCollector) collect(allIdx [][]int, depth int) []*Match {
	var out []*Match
	for _, idx := range allIdx {
		if len(idx) < 4 || idx[0] < 0 || idx[2] < 0 {
			continue
		}
		candKey := [4]int{idx[0], idx[1], idx[2], idx[3]}
		if c.seenCand[candKey] {
			continue
		}
		c.seenCand[candKey] = true
		if m := c.validate(c.text, idx); m != nil {
			matchKey := [2]int{m.Start, m.End}
			if !c.seenMatch[matchKey] {
				c.seenMatch[matchKey] = true
				out = append(out, m)
			}
			continue
		}
		if depth >= 4 || idx[1] <= idx[3] || c.expansions >= c.budget {
			continue
		}
		base := idx[3]
		searchEnd := idx[1] + 200
		if searchEnd > len(c.text) {
			searchEnd = len(c.text)
		}
		if nl := strings.IndexByte(c.text[base:searchEnd], '\n'); nl >= 0 {
			searchEnd = base + nl
		}
		if searchEnd <= base {
			continue
		}
		windowKey := [2]int{base, searchEnd}
		if c.seenWindow[windowKey] {
			continue
		}
		c.seenWindow[windowKey] = true
		c.expansions++
		subAll := c.re.FindAllStringSubmatchIndex(c.text[base:searchEnd], -1)
		if len(subAll) == 0 {
			continue
		}
		adjAll := make([][]int, 0, len(subAll))
		for _, si := range subAll {
			adj := make([]int, len(si))
			for j, v := range si {
				if v >= 0 {
					adj[j] = v + base
				} else {
					adj[j] = -1
				}
			}
			adjAll = append(adjAll, adj)
		}
		out = append(out, c.collect(adjAll, depth+1)...)
	}
	return out
}

func credCollectMatches(text string, re *regexp.Regexp, validate func(string, []int) *Match, allIdx [][]int, depth int) []*Match {
	// 预算随文本线性增长并设上下限：正常文件内层挖掘不受影响，
	// 病理文件最多展开固定量级窗口，不再分支爆炸。
	budget := len(text) / 128
	if budget < 4096 {
		budget = 4096
	}
	if budget > 8192 {
		budget = 8192
	}
	c := &credCollector{
		text: text, re: re, validate: validate,
		seenCand: map[[4]int]bool{}, seenWindow: map[[2]int]bool{},
		seenMatch: map[[2]int]bool{}, budget: budget,
	}
	return c.collect(allIdx, depth)
}

func validateCredAll(text string, allIdx [][]int) []*Match {
	return credCollectMatches(text, credRe, validateCred, allIdx, 0)
}

func validateCredHTMLAll(text string, allIdx [][]int) []*Match {
	return credCollectMatches(text, credHTMLRe, validateCredHTML, allIdx, 0)
}

// validateCredHTML 处理 HTML 实体包裹的 JSON 凭据（&quot;password&quot;:&quot;value&quot;）。
func validateCredHTML(text string, idx []int) *Match {
	if len(idx) < 6 || idx[2] < 0 || idx[4] < 0 {
		return nil
	}
	key := text[idx[2]:idx[3]]
	if !isCredentialKeyName(key) {
		return nil
	}
	start, end := idx[4], idx[5]
	// 闭合 &quot; 不纳入全匹配尾部，此处验证紧随内容组的闭合实体（防未闭合与相邻吞边界）。
	if end+len("&quot;") > len(text) || text[end:end+len("&quot;")] != "&quot;" {
		return nil
	}
	v := text[start:end]
	if len(v) < 5 || isKnownAPITokenValue(v) || isCredTemplatePlaceholder(v) {
		return nil
	}
	lv := strings.ToLower(v)
	if credSkipValues[lv] || strings.HasPrefix(v, "[") || strings.HasPrefix(v, "{") {
		return nil
	}
	return credValueMatch(key, v, start, end, false)
}

// hasLetterAndDigitString 判断 token 是否同时包含字母与数字（降低纯数字/纯单词误报）。
func hasLetterAndDigitString(s string) bool {
	hasL, hasD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isDigit(c) {
			hasD = true
		} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasL = true
		}
	}
	return hasL && hasD
}

func isTokenPlaceholderValue(s string) bool {
	lv := strings.ToLower(strings.TrimSpace(s))
	if lv == "" || credSkipValues[lv] || credPlaceholderValues[lv] || allSameChar(s) {
		return true
	}
	// 只认结构化占位：占位前缀（test1234.../example-token...）或分隔分段中的
	// 完整占位词（test_token_...）。子串包含（如真实 token 中的 abcTest123...）
	// 不再整条误杀。
	if hasPlaceholderPrefix(s) {
		return true
	}
	for _, seg := range strings.FieldsFunc(lv, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/'
	}) {
		for _, ph := range credPlaceholderWords {
			if seg == ph {
				return true
			}
		}
	}
	return false
}

// validateAuthHeader 处理 Authorization: Bearer/Basic 凭据（不依赖 JWT 规则）。
func validateAuthHeader(text string, idx []int) *Match {
	if len(idx) < 6 || idx[2] < 0 || idx[4] < 0 {
		return nil
	}
	scheme := strings.ToLower(text[idx[2]:idx[3]])
	start, end := idx[4], idx[5]
	// 值字符集外紧贴的令牌字符意味着候选被截断，不输出半截高置信凭据。
	if nb := nextByte(text, end); isAlnum(nb) || nb == '$' || nb == '%' || nb == '^' || nb == '*' {
		return nil
	}
	token := text[start:end]
	if len(token) < 8 || isTokenPlaceholderValue(token) {
		return nil
	}
	switch scheme {
	case "basic":
		var decoded []byte
		var derr error
		decoded, derr = base64.StdEncoding.DecodeString(token)
		if derr != nil {
			decoded, derr = base64.RawStdEncoding.DecodeString(token)
		}
		if derr != nil || len(decoded) < 4 || !strings.Contains(string(decoded), ":") {
			return nil
		}
		parts := strings.SplitN(string(decoded), ":", 2)
		if parts[0] == "" || parts[1] == "" {
			return nil
		}
		conf := 95
		meta := map[string]string{"key": "authorization", "scheme": "basic"}
		if isCredPlaceholderValue(parts[1]) || isCredPlaceholderValue(parts[0]) {
			conf = 35
			meta["placeholder"] = "1"
		}
		return &Match{
			Start: start, End: end, Normalized: "basic:" + token, Confidence: conf,
			Meta: meta,
		}
	case "bearer":
		// 长度/字符结构约束：含旧测试中的短弱示例不匹配，真实 opaque token（>=16）命中。
		if len(token) < 16 || !hasLetterAndDigitString(token) {
			return nil
		}
		if isKnownAPITokenValue(token) {
			// 已知格式 API Token 统一归 api_token，不重复产生 authorization Finding。
			return nil
		}
		conf := 88
		if len(token) >= 24 {
			conf = 92
		}
		return &Match{
			Start: start, End: end, Normalized: token, Confidence: conf,
			Meta: map[string]string{"key": "authorization", "scheme": "bearer"},
		}
	}
	return nil
}

var tokenPrefixRe = regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_\-]{20,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9]{32,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})`)

// validateTokenPrefix 识别独立出现的 GitHub/GitLab/OpenAI/Stripe 格式 token。
// 结合固定前缀、最小长度、字母+数字结构与词边界；赋值/键值场景仍由 hardcoded_cred 优先命中。
func validateTokenPrefix(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	raw := text[s:e]
	prev, next := prevByte(text, s), nextByte(text, e)
	if isAlnum(prev) || prev == '_' || prev == '-' || isAlnum(next) || next == '_' || next == '-' {
		// 后跟 -suffix/_suffix 说明是更长未知令牌的一部分，不截断命中半截。
		return nil
	}
	prefix := ""
	switch {
	case strings.HasPrefix(raw, "github_pat_"):
		prefix = "github_pat_"
	case strings.HasPrefix(raw, "ghp_"), strings.HasPrefix(raw, "gho_"), strings.HasPrefix(raw, "ghs_"),
		strings.HasPrefix(raw, "ghu_"), strings.HasPrefix(raw, "ghr_"):
		prefix = raw[:4]
	case strings.HasPrefix(raw, "glpat-"):
		prefix = "glpat-"
	case strings.HasPrefix(raw, "sk_live_"), strings.HasPrefix(raw, "sk_test_"),
		strings.HasPrefix(raw, "rk_live_"), strings.HasPrefix(raw, "rk_test_"):
		prefix = raw[:8]
	case strings.HasPrefix(raw, "sk-proj-"):
		prefix = "sk-proj-"
	case strings.HasPrefix(raw, "sk-svcacct-"):
		prefix = "sk-svcacct-"
	case strings.HasPrefix(raw, "sk-admin-"):
		prefix = "sk-admin-"
	case strings.HasPrefix(raw, "sk-"):
		prefix = "sk-"
	default:
		return nil
	}
	body := raw[len(prefix):]
	if isTokenPlaceholderValue(body) || !hasLetterAndDigitString(body) {
		return nil
	}
	conf := 92
	meta := map[string]string{"key": "token", "prefix": prefix}
	switch prefix {
	case "glpat-":
		if len(body) < 20 {
			return nil
		}
	case "sk_live_", "sk_test_", "rk_live_", "rk_test_":
		if len(body) < 16 {
			return nil
		}
		if strings.Contains(prefix, "_test_") {
			conf = 55
			meta["test_key"] = "1"
		}
	case "sk-", "sk-proj-", "sk-svcacct-", "sk-admin-":
		if len(body) < 32 {
			return nil
		}
		conf = 90
	case "github_pat_":
		if len(body) < 22 {
			return nil
		}
	default:
		if len(body) < 36 {
			return nil
		}
	}
	return &Match{Start: s, End: e, Normalized: raw, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 会话 Cookie（上下文型）
// ---------------------------------------------------------------------------

var ruleCookie = &Rule{
	ID:          "session_cookie",
	Name:        "会话 Cookie",
	Tier:        TierB,
	Description: "PHPSESSID / JSESSIONID / sessionid / SESSION 等会话 Cookie 令牌",
	Sensitive:   true,
	Priority:    74,
	Pattern:     cookieRe,
	Validate:    validateCookie,
}

var cookiePlaceholderValues = map[string]bool{
	"xxxxxxxx": true, "********": true, "changeme": true, "12345678": true,
}

func validateCookie(text string, idx []int) *Match {
	if idx[2] < 0 || idx[4] < 0 {
		return nil
	}
	key := text[idx[2]:idx[3]]
	v := text[idx[4]:idx[5]]
	if isKnownAPITokenValue(v) {
		// 已知格式 API Token 统一归 api_token，避免被会话 Cookie 规则重复占用。
		return nil
	}
	// 值字符类已覆盖 $ ! # @ 等特殊字符并在 Cookie 分隔符处停止；若停在值字符上
	// （例如超过 1000 字符上限被截断）则不输出残缺值。
	if nb := nextByte(text, idx[5]); nb != 0 && !strings.ContainsRune(";\"'&, \t\r\n<>}{`", rune(nb)) {
		return nil
	}
	// 开启引号时必须匹配到闭合引号；引号尚未闭合说明候选值被 ; 等字符截断，
	// 交由普通凭据规则处理，避免 Cookie 规则输出截断值。
	if idx[4] > idx[3] {
		if q := text[idx[4]-1]; q == '"' || q == '\'' {
			if nextByte(text, idx[5]) != q {
				return nil
			}
		}
	}
	lv := strings.ToLower(v)
	if cookiePlaceholderValues[lv] || allSameChar(v) {
		return nil
	}
	hasDigit, hasLetter := false, false
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	conf := 68
	switch {
	case !hasDigit:
		conf = 46
	case len(v) >= 20 && hasLetter:
		conf = 84
	case len(v) >= 16:
		conf = 80
	}
	// SESSION/SESSID 等泛名 + 短值与普通配置字段形态重叠，封顶低置信。
	if (strings.EqualFold(key, "SESSION") || strings.EqualFold(key, "SESSID")) && len(v) < 20 && conf > 58 {
		conf = 58
	}
	meta := map[string]string{"key": key}
	return &Match{Start: idx[4], End: idx[5], Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 对象存储 URL（结构型）
// ---------------------------------------------------------------------------

var ossURLRe = regexp.MustCompile(`(?i)https?://[a-z0-9.\-]+\.(?:amazonaws\.com(?:\.cn)?|aliyuncs\.com|myqcloud\.com|myhuaweicloud\.com|baidubce\.com|jdcloud\.com|qiniucdn\.com|qiniup\.com)[^\s"'<>\\\x60]*`)

var ruleOSSURL = &Rule{
	ID:          "oss_url",
	Name:        "对象存储 URL",
	Tier:        TierA,
	Description: "S3 / OSS / COS / OBS 等桶地址，带签名参数时高置信，完整保留原始 URL（含查询参数）",
	Sensitive:   false,
	Priority:    96,
	Pattern:     ossURLRe,
	Validate:    validateOSSURL,
}

func validateOSSURL(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := strings.TrimRight(text[s:e], ".,;)]}")
	e = s + len(v)
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	// host 必须以云厂商后缀精确结尾（bucket.aliyuncs.com.evil.com 是后缀欺骗，
	// 子串包含判定会误报为高置信 OSS）。
	provider := ""
	for _, ps := range []struct{ suffix, provider string }{
		{"aliyuncs.com", "aliyun-oss"},
		{"myqcloud.com", "tencent-cos"},
		{"myhuaweicloud.com", "huawei-obs"},
		{"amazonaws.com.cn", "aws-s3"},
		{"amazonaws.com", "aws-s3"},
		{"baidubce.com", "baidu-bos"},
		{"qiniucdn.com", "qiniu-kodo"},
		{"qiniup.com", "qiniu-kodo"},
		{"jdcloud.com", "jd-oss"},
	} {
		if host == ps.suffix || strings.HasSuffix(host, "."+ps.suffix) {
			provider = ps.provider
			break
		}
	}
	if provider == "" {
		return nil
	}
	q := strings.ToLower(u.RawQuery)
	signed := false
	for _, k := range []string{"x-amz-signature", "x-amz-credential", "ossaccesskeyid", "x-oss-signature", "q-sign-algorithm", "x-cos-signature", "signature", "sign="} {
		if strings.Contains(q, k) {
			signed = true
			break
		}
	}
	conf := 78
	if signed {
		conf = 92
	}
	labels := strings.Split(host, ".")
	bucket := ""
	switch labels[0] {
	case "s3", "oss", "cos", "obs":
		trimmed := strings.TrimPrefix(u.Path, "/")
		if i := strings.IndexByte(trimmed, '/'); i >= 0 {
			bucket = trimmed[:i]
		} else {
			bucket = trimmed
		}
	default:
		bucket = labels[0]
	}
	meta := map[string]string{"provider": provider}
	if bucket != "" {
		meta["bucket"] = bucket
	}
	if signed {
		meta["signed"] = "1"
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 内网 IP（结构型）
// ---------------------------------------------------------------------------

const octet = `(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`

var privateIPRe = regexp.MustCompile(`(?:10\.` + octet + `(?:\.` + octet + `){2}|192\.168(?:\.` + octet + `){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.` + octet + `){2})`)

var rulePrivateIP = &Rule{
	ID:          "private_ip",
	Name:        "内网 IP",
	Tier:        TierA,
	Description: "RFC1918 内网地址（10/8、172.16/12、192.168/16），排除版本号式误匹配",
	Sensitive:   false,
	Priority:    40,
	Pattern:     privateIPRe,
	Validate:    validatePrivateIP,
}

func validatePrivateIP(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	if p := prevByte(text, s); isAlnum(p) {
		return nil
	}
	if isASCIILetter(nextByte(text, e)) {
		return nil
	}
	if prevByte(text, s) == '.' && s >= 2 && isDigit(text[s-2]) {
		return nil
	}
	if isDigit(nextByte(text, e)) {
		return nil
	}
	if nextByte(text, e) == '.' && e+1 < len(text) && isDigit(text[e+1]) {
		return nil
	}
	v := text[s:e]
	conf := 66
	meta := map[string]string{}
	if kw := hasKeyword(text, s, e, 60, "ip", "host", "server", "addr", "内网", "hostname", "ssh", "mysql", "redis", "gateway"); kw != "" {
		conf = 80
		meta["hint"] = kw
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 内网域名（模糊型）
// ---------------------------------------------------------------------------

var internalDomainRe = regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:internal|corp|intranet|intra|lan|local|localdomain|svc|home\.arpa)`)

var ruleInternalDomain = &Rule{
	ID:          "internal_domain",
	Name:        "内网域名",
	Tier:        TierC,
	Loose:       true, // 宽松规则：只作线索，引擎统一封顶+分区（批次5）
	Description: "使用内网/保留后缀（.internal .corp .lan .local 等）的域名，属低置信线索",
	Sensitive:   false,
	Priority:    32,
	Pattern:     internalDomainRe,
	Validate:    validateInternalDomain,
}

func isDomainChar(b byte) bool {
	return isAlnum(b) || b == '.' || b == '-' || b == '_'
}

func validateInternalDomain(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	if isDomainChar(prevByte(text, s)) || isDomainChar(nextByte(text, e)) {
		return nil
	}
	v := strings.ToLower(text[s:e])
	if strings.HasPrefix(v, "example.") || strings.HasPrefix(v, "test.") || strings.Contains(v, "yourdomain") || strings.Contains(v, "xxx.") {
		return nil
	}
	conf := 44
	meta := map[string]string{}
	if kw := hasKeyword(text, s, e, 60, "host", "server", "domain", "vhost", "url", "内网", "oa", "vpn", "api", "admin", "http"); kw != "" {
		conf = 58
		meta["hint"] = kw
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 服务器路径（模糊型）
// ---------------------------------------------------------------------------

// Unix 与 Windows 路径合并为一条 server_path 规则的交替正则：同一 ID
// 只注册一次，config_snapshot 的 rule_ids/rule_count 与 list_rules 一致。
var serverPathRe = regexp.MustCompile(`(?:/(?:home|root|Users|var/www|var/log|var/lib|etc/nginx|etc/apache2|etc/httpd|etc/tomcat|usr/local|usr/share/nginx)(?:/[\p{L}\p{N}._\-+@~%]+)+|/(?:opt|srv|data|app|code|project|workspace|www|deploy)(?:/[\p{L}\p{N}._\-+@~%]+){2,}|/etc/(?:passwd|shadow))|(?:[A-Za-z]:\\+(?:Users|user|inetpub|wwwroot|Program Files|ProgramData|xampp|phpstudy|Apache|tomcat|app|data|web|www)(?:\\+[^\\\s"'<>:*?|]+)+)`)

var ruleServerPath = &Rule{
	ID:          "server_path",
	Name:        "服务器路径",
	Tier:        TierC,
	Loose:       true, // 宽松规则：只作线索，引擎统一封顶+分区（批次5）
	Description: "Unix/Windows 服务器上的绝对路径（排除 URL 内的接口路径），属低置信线索",
	Sensitive:   false,
	Priority:    28,
	Pattern:     serverPathRe,
	Validate:    validateServerPath,
}

func validateServerPath(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := text[s:e]
	if !strings.HasPrefix(v, "/") {
		// Windows 路径尾部句读/括号不并入归一化值。
		trimmed := strings.TrimRight(v, ".,;)]}")
		e = s + len(trimmed)
		v = trimmed
	} else if v == "/etc/passwd" || v == "/etc/shadow" {
		// /etc/passwdx 不是 /etc/passwd。
		if nb := nextByte(text, e); isAlnum(nb) || nb == '_' || nb == '-' || nb == '.' {
			return nil
		}
	}
	if isDomainChar(prevByte(text, s)) || prevByte(text, s) == '/' || prevByte(text, s) == '\\' {
		return nil
	}
	if strings.HasPrefix(v, "/") && looksLikeFrontendRoutePath(v) {
		return nil
	}
	// URL 内的路径是接口路由，不是文件系统路径
	lo := s - 100
	if lo < 0 {
		lo = 0
	}
	prefix := text[lo:s]
	if i := strings.LastIndex(prefix, "://"); i >= 0 && !strings.ContainsAny(prefix[i+3:], " \t\n\r\"'") {
		return nil
	}
	osKind := "unix"
	if !strings.HasPrefix(v, "/") {
		osKind = "windows"
	}
	conf := 46
	if osKind == "windows" {
		conf = 58
	}
	meta := map[string]string{"os": osKind}
	if kw := hasKeyword(text, s, e, 60, "path", "root", "dir", "file", "config", "base", "cwd", "log", "include", "require", "路径", "目录"); kw != "" {
		conf += 12
		meta["hint"] = kw
	}
	if conf > 68 {
		conf = 68
	}
	return &Match{Start: s, End: e, Normalized: v, Confidence: conf, Meta: meta}
}

// looksLikeFrontendRoutePath 识别 JS/前端常见页面路由前缀（/app/admin/login、
// /data/dashboard/overview、/opt/settings/profile、/workspace/project/settings 等），
// 避免把前端 SPA 路由误报为服务器文件系统路径；含扩展名或非路由词的真实路径不受影响。
func looksLikeFrontendRoutePath(v string) bool {
	if !strings.HasPrefix(v, "/") {
		return false
	}
	segs := strings.Split(strings.Trim(v, "/"), "/")
	if len(segs) < 2 {
		return false
	}
	switch segs[0] {
	case "app", "data", "opt", "workspace", "project", "srv", "code", "www", "deploy":
	default:
		return false
	}
	routeHits := 0
	for _, seg := range segs {
		if seg == "" || strings.Contains(seg, ".") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
		switch seg {
		case "admin", "login", "logout", "dashboard", "overview", "settings", "profile",
			"project", "workspace", "home", "about", "contact", "register", "reset", "signin", "signup":
			routeHits++
		}
	}
	return routeHits >= 2
}

// ---------------------------------------------------------------------------
// 报错堆栈（模糊型）
// ---------------------------------------------------------------------------

var stackRe = regexp.MustCompile(`(?m)(?:Traceback \(most recent call last\):|goroutine \d+ \[[^\]]+\]:|panic: [^\n]{1,160}|File "[^"\n]{1,200}", line \d+, in [^\n]{1,80}|\bat [\w.$]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\)|\bat (?:async )?(?:new )?[^\s()]*\(?[\w./\\$@<>-]+\.[A-Za-z]{1,5}:\d+:\d+\)?|(?:java|javax|jakarta|org|com|sun|net\.sf|io\.netty|org\.springframework|System|Microsoft)\.[\w.$]+(?:Exception|Error)\b(?::[^\n]{0,160})?)`)

var ruleStack = &Rule{
	ID:          "stack_trace",
	Name:        "报错堆栈",
	Tier:        TierC,
	Loose:       true, // 宽松规则：只作线索，引擎统一封顶+分区（批次5）
	Description: "Java / Python / Go / Node / .NET 的异常与堆栈帧，常带出源码路径与内网信息",
	Sensitive:   false,
	Priority:    24,
	Pattern:     stackRe,
	Validate:    validateStack,
	ValidateAll: validateStackAll,
}

// stackKeywords 与 buildStackMatch 中 hasKeyword 的关键词列表保持一致。
var stackKeywords = []string{"stack", "trace", "exception", "error", "traceback", "报错", "异常"}

func classifyStack(s string) string {
	switch {
	case strings.HasPrefix(s, "Traceback"):
		return "python-traceback"
	case strings.HasPrefix(s, "goroutine"):
		return "go-goroutine"
	case strings.HasPrefix(s, "panic:"):
		return "go-panic"
	case strings.HasPrefix(s, "File \""):
		return "python-frame"
	case strings.HasPrefix(s, "at "):
		if strings.Contains(s, ".java:") || strings.Contains(s, ".kt:") || strings.Contains(s, ".scala:") {
			return "java-frame"
		}
		return "node-frame"
	case strings.Contains(s, "Exception") || strings.Contains(s, "Error"):
		return "exception"
	default:
		return "trace"
	}
}

func isStackContinuationLine(line string) bool {
	line = strings.TrimRight(line, "\r")
	t := strings.TrimLeft(line, " \t")
	return strings.HasPrefix(t, "at ") || strings.HasPrefix(t, "File \"") ||
		strings.HasPrefix(t, "Caused by:") || strings.HasPrefix(t, "Suppressed:") ||
		strings.HasPrefix(t, "... ") || strings.HasPrefix(t, "created by ") ||
		strings.HasPrefix(t, "goroutine ") || strings.HasPrefix(t, "panic(") ||
		strings.HasPrefix(t, "java.") || strings.HasPrefix(t, "javax.") ||
		strings.HasPrefix(t, "org.") || strings.HasPrefix(t, "com.") ||
		strings.HasPrefix(t, "jakarta.") || strings.HasPrefix(t, "System.")
}

// extendStackLines 单次扩展（保留给直接调用 Validate 的兼容路径）。
// 引擎批量路径使用 stackLineIndex，避免对每个命中重复扫描后续行（O(n²)）。
func extendStackLines(text string, e int) int {
	for e < len(text) {
		nl := strings.IndexByte(text[e:], '\n')
		if nl < 0 {
			break
		}
		lineStart := e + nl + 1
		lineEnd := len(text)
		if x := strings.IndexByte(text[lineStart:], '\n'); x >= 0 {
			lineEnd = lineStart + x
		}
		if !isStackContinuationLine(text[lineStart:lineEnd]) {
			break
		}
		e = lineEnd
	}
	return e
}

// stackLineIndex 一次线性预处理全文行结构：
//   - cont[i] 标记第 i 行是否为堆栈延续行；
//   - blockEnd[i] 预计算从第 i 行开始连续延续行的最后一行下标（自底向上 O(行数)）；
//   - nls 为全部换行位置，用于 O(log 行数) 统计行数与定位首个换行。
type stackLineIndex struct {
	starts   []int
	ends     []int
	cont     []bool
	blockEnd []int
	nls      []int
	// kwPos 各堆栈关键词在全文中的出现起点（升序），用于窗口内关键词存在性
	// 查询 O(log m)；旧实现对每个命中都对整段合并文本做 ToLower+Contains，随
	// 连续帧数量呈 O(n²) 分配与扫描（P1.4.1 复杂度修复）。
	kwPos [][]int
}

// findStackKeywordPositions 返回 kw 在 text 中按大小写折叠匹配的出现起点（升序，可重叠）。
// 单次线性字节扫描：首字节按 ASCII 大小写折叠预筛（CJK 关键词按原字节），命中候选
// 再用 foldMatchAt 精确校验，保持与 strings.ToLower+Contains 一致；总代价 O(len(text)+出现数)。
func findStackKeywordPositions(text, kw string) []int {
	if kw == "" || len(text) < len(kw) {
		return nil
	}
	first := kw[0]
	var out []int
	limit := len(text) - len(kw)
	for i := 0; i <= limit; i++ {
		c := text[i]
		if c != first {
			if !(c >= 'A' && c <= 'Z' && c+32 == first) {
				continue
			}
		}
		if foldMatchAt(text, i, kw) {
			out = append(out, i)
		}
	}
	return out
}

// foldMatchAt 判断 text[pos:] 是否以大小写折叠形式等于 kw。
func foldMatchAt(text string, pos int, kw string) bool {
	ti := pos
	for _, kr := range kw {
		if ti >= len(text) {
			return false
		}
		tr, sz := utf8.DecodeRuneInString(text[ti:])
		if unicode.ToLower(tr) != unicode.ToLower(kr) {
			return false
		}
		ti += sz
	}
	return true
}

// hasKeywordWindow 判断 [s-radius, e+radius) 窗口内是否包含任一堆栈关键词，
// 与旧 hasKeyword(text,s,e,radius,kws...) 的布尔结果语义一致（仅用于置信度判定）。
func (li *stackLineIndex) hasKeywordWindow(textLen, s, e, radius int) bool {
	lo := s - radius
	if lo < 0 {
		lo = 0
	}
	hi := e + radius
	if hi > textLen {
		hi = textLen
	}
	for k, kw := range stackKeywords {
		pos := li.kwPos[k]
		i := sort.SearchInts(pos, lo)
		if i < len(pos) && pos[i]+len(kw) <= hi {
			return true
		}
	}
	return false
}

func buildStackLineIndex(text string) *stackLineIndex {
	n := strings.Count(text, "\n") + 1
	li := &stackLineIndex{
		starts:   make([]int, 0, n),
		ends:     make([]int, 0, n),
		cont:     make([]bool, 0, n),
		blockEnd: make([]int, 0, n),
		nls:      make([]int, 0, n),
	}
	st := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			li.starts = append(li.starts, st)
			li.ends = append(li.ends, i)
			li.cont = append(li.cont, isStackContinuationLine(text[st:i]))
			if i < len(text) {
				li.nls = append(li.nls, i)
			}
			st = i + 1
		}
	}
	li.kwPos = make([][]int, len(stackKeywords))
	for k, kw := range stackKeywords {
		li.kwPos[k] = findStackKeywordPositions(text, kw)
	}
	m := len(li.starts)
	li.blockEnd = make([]int, m)
	for i := m - 1; i >= 0; i-- {
		if li.cont[i] && i+1 < m && li.cont[i+1] {
			li.blockEnd[i] = li.blockEnd[i+1]
		} else {
			li.blockEnd[i] = i
		}
	}
	return li
}

// extendEnd 返回从匹配结束位置 e 开始、跨越连续堆栈延续行后的新结束位置。
// 与 extendStackLines 语义完全一致：找到 start > e 的第一行，若为延续行则
// 延伸到该连续延续块最后一行的行尾。
func (li *stackLineIndex) extendEnd(e int) int {
	k := sort.Search(len(li.starts), func(i int) bool { return li.starts[i] > e })
	if k >= len(li.starts) || !li.cont[k] {
		return e
	}
	return li.ends[li.blockEnd[k]]
}

// validateStackAll 批量校验 stack_trace 规则：行结构 O(n) 预计算后每个匹配
// O(log n)，消除逐匹配向后扫描造成的 O(n²)。
func validateStackAll(text string, idxs [][]int) []*Match {
	if len(idxs) == 0 {
		return nil
	}
	li := buildStackLineIndex(text)
	out := make([]*Match, 0, len(idxs))
	for _, idx := range idxs {
		if len(idx) < 2 {
			continue
		}
		if m := validateStackIndexed(text, li, idx[0], idx[1]); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func validateStack(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	if isAlnum(prevByte(text, s)) {
		return nil
	}
	e2 := extendStackLines(text, e)
	raw := text[s:e2]
	first := raw
	lines := 1
	if i := strings.IndexByte(raw, '\n'); i >= 0 {
		first = raw[:i]
		lines = strings.Count(raw, "\n") + 1
	}
	kw := hasKeyword(text, s, e2, 120, "stack", "trace", "exception", "error", "traceback", "报错", "异常")
	return buildStackMatch(text, s, e, e2, first, lines, kw != "")
}

func validateStackIndexed(text string, li *stackLineIndex, s, e int) *Match {
	if isAlnum(prevByte(text, s)) {
		return nil
	}
	e2 := li.extendEnd(e)
	idxS := sort.SearchInts(li.nls, s)
	firstEnd := e2
	if idxS < len(li.nls) && li.nls[idxS] < e2 {
		firstEnd = li.nls[idxS]
	}
	first := text[s:firstEnd]
	lines := 1 + sort.SearchInts(li.nls, e2) - idxS
	return buildStackMatch(text, s, e, e2, first, lines, li.hasKeywordWindow(len(text), s, e2, 120))
}

func buildStackMatch(text string, s, e, e2 int, first string, lines int, kwFound bool) *Match {
	kind := classifyStack(text[s:e])
	first = strings.TrimSpace(first)
	if first == "" {
		return nil
	}
	conf := 50
	if kwFound {
		conf = 64
	}
	preview := truncateRunes(first, 120)
	if lines > 1 {
		preview += fmt.Sprintf(" …(+%d 行)", lines-1)
	}
	// 归一化含堆栈内容哈希：同首行不同堆栈不合并去重。只哈希有界采样
	// （首 4KB + 尾 1KB + 总长），避免每个帧匹配都哈希整块造成 O(n²)。
	block := text[s:e2]
	sample := block
	if len(block) > 5120 {
		sample = block[:4096] + block[len(block)-1024:]
	}
	fullSum := sha256.Sum256([]byte(collapseSpaces(sample) + "|" + strconv.Itoa(len(block))))
	return &Match{
		Start: s, End: e2,
		Normalized: kind + "|" + collapseSpaces(first) + "|" + hex.EncodeToString(fullSum[:8]),
		Confidence: conf,
		Preview:    preview,
		Meta:       map[string]string{"kind": kind, "lines": strconv.Itoa(lines)},
	}
}
