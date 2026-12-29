package rule

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	idCardRe   = regexp.MustCompile(`[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`)
	mobileRe   = regexp.MustCompile(`(?:\+?86[- ]?)?1[3-9]\d{9}`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}`)
	bankCardRe = regexp.MustCompile(`[2-6]\d(?:[ -]?\d){14,17}`)
)

// ---------------------------------------------------------------------------
// 身份证号（结构型）
// ---------------------------------------------------------------------------

var idCardWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

var ruleIDCard = &Rule{
	ID:                 "cn_idcard",
	Name:               "身份证号",
	Tier:               TierA,
	Description:        "18 位居民身份证号，校验位（ISO 7064 MOD 11-2）与出生日期双重校验",
	Sensitive:          true,
	Priority:           62,
	Pattern:            idCardRe,
	Validate:           validateIDCard,
	InnerConfidenceCap: 60,
}

// cnProvinceCodes 身份证/USCC 地区段省级代码（GB/T 2260 前两位）。
var cnProvinceCodes = map[string]bool{
	"11": true, "12": true, "13": true, "14": true, "15": true,
	"21": true, "22": true, "23": true,
	"31": true, "32": true, "33": true, "34": true, "35": true, "36": true, "37": true,
	"41": true, "42": true, "43": true, "44": true, "45": true, "46": true,
	"50": true, "51": true, "52": true, "53": true, "54": true,
	"61": true, "62": true, "63": true, "64": true, "65": true,
	"71": true, "81": true, "82": true,
}

func validateIDCard(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := text[s:e]
	// 字母紧贴（a1101...X / ...Xa）不是独立身份证号；数字紧贴走内层挖掘路径。
	if isASCIILetter(prevByte(text, s)) || isASCIILetter(nextByte(text, e)) {
		return nil
	}
	embedded, touches, runLen := embeddedDigitInfo(text, s, e)
	if embedded && (!touches || runLen > 24) {
		return nil
	}
	if !cnProvinceCodes[v[:2]] {
		return nil
	}
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(v[i]-'0') * idCardWeights[i]
	}
	expect := "10X98765432"[sum%11]
	last := v[17]
	if last == 'x' {
		last = 'X'
	}
	if last != expect {
		return nil
	}
	birth := v[6:14]
	t, err := time.Parse("20060102", birth)
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if err != nil || t.Year() < 1900 || t.After(today) {
		return nil
	}
	gender := "女"
	if (v[16]-'0')%2 == 1 {
		gender = "男"
	}
	conf := 98
	meta := map[string]string{
		"birth":  birth[:4] + "-" + birth[4:6] + "-" + birth[6:],
		"region": v[:6],
		"gender": gender,
	}
	if embedded {
		// 长数字串内层身份证：校验位+日期+地区三重校验仍强，但分段不确定，降置信。
		conf = 58
		meta["embedded"] = "1"
	}
	return &Match{
		Start: s, End: e,
		Normalized: strings.ToUpper(v),
		Confidence: conf,
		Meta:       meta,
	}
}

// ---------------------------------------------------------------------------
// 手机号（结构型）
// ---------------------------------------------------------------------------

var ruleMobile = &Rule{
	ID:                 "cn_mobile",
	Name:               "手机号",
	Tier:               TierA,
	Description:        "中国大陆 11 位手机号，支持 +86 前缀，要求数字边界完整",
	Sensitive:          true,
	Priority:           46,
	Pattern:            mobileRe,
	Validate:           validateMobile,
	InnerConfidenceCap: 60,
}

func validateMobile(text string, idx []int) *Match {
	rawStart, rawEnd := idx[0], idx[1]
	if isASCIILetter(prevByte(text, rawStart)) || isASCIILetter(nextByte(text, rawEnd)) {
		return nil
	}
	embedded, touches, runLen := embeddedDigitInfo(text, rawStart, rawEnd)
	if embedded && (!touches || runLen > 15) {
		// 长订单号中段的 11 位子串不挖掘；仅贴端（86 前缀/尾随序号等）低置信保留。
		return nil
	}
	v := text[rawStart:rawEnd]
	body := v
	start := rawStart
	if len(v) > 11 {
		if v[len(v)-11] != '1' {
			return nil
		}
		body = v[len(v)-11:]
		start = rawEnd - 11
	}
	if len(body) != 11 || body[0] != '1' || body[1] < '3' || body[1] > '9' {
		return nil
	}
	// 无 +/分隔符的裸 86 前缀（8613800138000）是长串内层形态，降置信；
	// +86 / 86- / 86空格 明确前缀保持独立真值置信。
	if len(v) > 11 && v[0] != '+' && v[2] != '-' && v[2] != ' ' {
		embedded = true
	}
	// 明确订单/编号上下文：独立出现降级，内层挖掘直接抑制。
	orderCtx := hasKeyword(text, rawStart, rawEnd, 32,
		"订单号", "订单编号", "流水号", "编号", "order_no", "order_id", "orderno", "serial_no") != ""
	if embedded {
		if orderCtx {
			return nil
		}
		return &Match{Start: start, End: rawEnd, Normalized: body, Confidence: 55,
			Meta: map[string]string{"embedded": "1"}}
	}
	if orderCtx {
		return &Match{Start: start, End: rawEnd, Normalized: body, Confidence: 55,
			Meta: map[string]string{"context": "order"}}
	}
	return &Match{Start: start, End: rawEnd, Normalized: body, Confidence: 90}
}

// ---------------------------------------------------------------------------
// 邮箱（结构型）
// ---------------------------------------------------------------------------

var ruleEmail = &Rule{
	ID:          "email",
	Name:        "邮箱",
	Tier:        TierA,
	Description: "电子邮箱地址；示例/占位域名会降级标记",
	Sensitive:   true,
	Priority:    50,
	Pattern:     emailRe,
	Validate:    validateEmail,
}

var emailPlaceholderHosts = map[string]bool{
	"example.com": true, "example.org": true, "example.net": true,
	"test.com": true, "test.org": true, "domain.com": true,
	"yourdomain.com": true, "yourcompany.com": true, "email.com": true,
	"xxx.com": true, "localhost.com": true,
}

// 常见被正则误当成 TLD 的资源文件后缀
var emailFileExts = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true,
	"bmp": true, "ico": true, "js": true, "css": true, "woff": true, "woff2": true,
	"ttf": true, "eot": true, "mp4": true, "webm": true, "html": true, "htm": true,
	"php": true, "jsp": true, "json": true, "xml": true,
}

func validateEmail(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := text[s:e]
	if p := prevByte(text, s); isAlnum(p) || p == '.' || p == '_' || p == '-' || p == '+' || p == '@' {
		return nil
	}
	if nextByte(text, e) == '@' {
		return nil
	}
	at := strings.LastIndexByte(v, '@')
	if at <= 0 || at == len(v)-1 {
		return nil
	}
	local := v[:at]
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return nil
	}
	host := strings.ToLower(v[at+1:])
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		if emailFileExts[host[i+1:]] {
			return nil
		}
	}
	conf := 91
	meta := map[string]string{}
	placeholder := emailPlaceholderHosts[host] || strings.HasPrefix(host, "example.") ||
		strings.HasPrefix(host, "test.") || strings.Contains(host, "yourdomain") ||
		strings.Contains(host, "yourcompany")
	if placeholder {
		conf = 30
		meta["placeholder"] = "1"
	}
	return &Match{Start: s, End: e, Normalized: strings.ToLower(v), Confidence: conf, Meta: meta}
}

// ---------------------------------------------------------------------------
// 银行卡号（结构型）
// ---------------------------------------------------------------------------

var ruleBankCard = &Rule{
	ID:                 "bankcard",
	Name:               "银行卡号",
	Tier:               TierA,
	Description:        "16-19 位银行卡号：Luhn 校验且以 2-6 开头；结合紧邻字段上下文/分组格式判定置信度，明确订单/流水/票据上下文排除，日期/格式模糊场景保留低置信线索",
	Sensitive:          true,
	Priority:           56,
	Pattern:            bankCardRe,
	Validate:           validateBankCard,
	InnerConfidenceCap: 60,
}

var bankCardOrderCNWords = []string{
	"订单号", "订单编号", "订单", "流水号", "流水", "流水编号", "交易号", "交易流水", "交易单号",
	"批次号", "批次", "商户单号", "支付单号", "退款单号", "对账单", "发票号", "快递单号", "物流单号",
	"序号", "编号", "电子回单号", "回单号", "票据号", "交易码", "凭证号", "业务单号", "业务编号",
	"结算单号", "付款单号", "收款单号",
}
var bankCardOrderENWords = []string{
	"order_no", "order_id", "orderno", "orderid", "order", "order_number", "order_code",
	"trade_no", "tradeno", "trade_id", "trade", "transaction_id", "transaction", "txn",
	"ref_no", "refno", "reference", "serial_no", "serialno", "serial",
	"invoice", "batch", "shipment", "tracking", "waybill",
	"bill_no", "billno", "bill", "pay_no", "payno", "payment_no", "payment_id",
	"seq_no", "seqno", "sequence_no", "voucher_no", "voucherno", "voucher",
	"checkout_ref", "checkoutref", "receipt_no", "receiptno", "receipt",
}
var bankCardCtxCNWords = []string{"卡号", "银行卡号", "银行卡", "信用卡", "储蓄卡", "借记卡", "银联"}
var bankCardCtxENWords = []string{"card number", "card_number", "cardno", "cardnumber", "cardnum", "card_no", "card", "credit card", "debit card", "creditcard", "debitcard", "visa", "mastercard", "amex", "unionpay"}
var bankCardAcctCNWords = []string{"账号", "账户", "账户号", "银行账号", "银行账户", "收款账号", "付款账号"}
var bankCardAcctENWords = []string{"account", "account_no", "accountno", "account_number", "accountnumber", "acct", "acct_no", "acctno", "acct_number", "bank_account", "bankaccount"}

type bankCardCtxKind int

const (
	bankCtxNone bankCardCtxKind = iota
	bankCtxCard
	bankCtxAccount
	bankCtxOrder
)

// bankCardCtxBoundaryOK 判断标签起始处是否为独立词/字段边界。
// 中文标签无空格分词（“我的银行卡号：”“我的订单号是…”），允许汉字相邻；
// 英文标签要求非字母数字边界（驼峰过渡视为边界，如 myCardNumber）。
// orig 与 low 同字节偏移（中文/ASCII 小写化不改变长度；长度变化时调用方已按
// low 搜索，边界判定退化为保守拒绝字母相邻的英文标签）。
func bankCardCtxBoundaryOK(orig, low string, abs int, kw string) bool {
	if abs <= 0 {
		return true
	}
	if !isASCIIWord(kw) {
		// 重复词（订单订单…）不是字段标签。
		if abs >= len(kw) && low[abs-len(kw):abs] == kw {
			return false
		}
		r, _ := utf8.DecodeLastRuneInString(low[:abs])
		return !(r < 0x80 && (isAlnum(byte(r)) || r == '_'))
	}
	r, _ := utf8.DecodeLastRuneInString(low[:abs])
	if !(unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return true
	}
	if len(orig) == len(low) && abs < len(orig) {
		first, _ := utf8.DecodeRuneInString(orig[abs:])
		return (unicode.IsLower(r) || unicode.IsDigit(r)) && unicode.IsUpper(first)
	}
	return false
}

func bankCardCtxEndOK(orig, low string, end int, kw string) bool {
	if end >= len(low) {
		return true
	}
	if !isASCIIWord(kw) {
		if end+len(kw) <= len(low) && low[end:end+len(kw)] == kw {
			return false
		}
		r, _ := utf8.DecodeRuneInString(low[end:])
		return !(r < 0x80 && (isAlnum(byte(r)) || r == '_'))
	}
	r, _ := utf8.DecodeRuneInString(low[end:])
	if !(unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return true
	}
	if len(orig) == len(low) && end > 0 {
		last, _ := utf8.DecodeLastRuneInString(orig[:end])
		return unicode.IsLower(last) && unicode.IsUpper(r)
	}
	return false
}

func isASCIIWord(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// bankCardNearestBeforeKind 在紧邻号码的前置窗口内寻找最近的字段标签类别：
// 仅接受距离号码较近（字段标签与号码之间仅允许分隔符/引号等少量字节）且满足
// 独立边界的最靠近标签，避免同行较早的 order_id 等标签污染旁边真实银行卡。
func bankCardNearestBeforeKind(before string) bankCardCtxKind {
	low := strings.ToLower(before)
	bestKind := bankCtxNone
	bestEnd := -1
	const maxGap = 32
	consider := func(words []string, kind bankCardCtxKind) {
		for _, kw := range words {
			if kw == "" {
				continue
			}
			start := 0
			for {
				p := strings.Index(low[start:], kw)
				if p < 0 {
					break
				}
				abs := start + p
				end := abs + len(kw)
				start = abs + 1
				if len(low)-end > maxGap || end <= bestEnd {
					continue
				}
				if !bankCardCtxBoundaryOK(before, low, abs, kw) || !bankCardCtxEndOK(before, low, end, kw) {
					continue
				}
				bestKind = kind
				bestEnd = end
			}
		}
	}
	consider(bankCardCtxCNWords, bankCtxCard)
	consider(bankCardCtxENWords, bankCtxCard)
	consider(bankCardAcctCNWords, bankCtxAccount)
	consider(bankCardAcctENWords, bankCtxAccount)
	consider(bankCardOrderCNWords, bankCtxOrder)
	consider(bankCardOrderENWords, bankCtxOrder)
	return bestKind
}

// bankCardAfterKind 仅在号码紧后方短窗口（遇到结构化分隔符即截断）识别标签，
// 避免 JSON 中后续字段（如 ","order_id":"..."）反过来污染当前号码。
func bankCardAfterKind(after string) bankCardCtxKind {
	low := strings.ToLower(after)
	if low == "" {
		return bankCtxNone
	}
	bestKind := bankCtxNone
	bestStart := len(low) + 1
	consider := func(words []string, kind bankCardCtxKind) {
		for _, kw := range words {
			if kw == "" {
				continue
			}
			start := 0
			for {
				p := strings.Index(low[start:], kw)
				if p < 0 {
					break
				}
				abs := start + p
				start = abs + 1
				if abs >= bestStart {
					continue
				}
				if !bankCardCtxBoundaryOK(after, low, abs, kw) {
					continue
				}
				end := abs + len(kw)
				if !bankCardCtxEndOK(after, low, end, kw) {
					continue
				}
				bestKind = kind
				bestStart = abs
			}
		}
	}
	consider(bankCardCtxCNWords, bankCtxCard)
	consider(bankCardCtxENWords, bankCtxCard)
	consider(bankCardAcctCNWords, bankCtxAccount)
	consider(bankCardAcctENWords, bankCtxAccount)
	consider(bankCardOrderCNWords, bankCtxOrder)
	consider(bankCardOrderENWords, bankCtxOrder)
	return bestKind
}

func bankCardContextKind(text string, s, e int) bankCardCtxKind {
	ls := strings.LastIndexByte(text[:s], '\n') + 1
	lo := s - 64
	if lo < ls {
		lo = ls
	}
	for lo > ls && !utf8.RuneStart(text[lo]) {
		lo--
	}
	if k := bankCardNearestBeforeKind(text[lo:s]); k != bankCtxNone {
		return k
	}
	le := len(text)
	if nl := strings.IndexByte(text[e:], '\n'); nl >= 0 {
		le = e + nl
	}
	hi := e + 24
	if hi > le {
		hi = le
	}
	for hi > e && hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi--
	}
	after := text[e:hi]
	if cut := strings.IndexAny(after, ",;}]"); cut >= 0 {
		after = after[:cut]
	}
	return bankCardAfterKind(after)
}

// bankCardLooksLikeOrderDate 识别常见订单号中的日期前缀（如前 2-6 位业务前缀 + YYYYMMDD）：
// 连续数字串在前部嵌入合法公历日期时更像订单/流水编号，但仅作为降权/保留低置信线索依据，
// 不再单独作为删除真实银行卡命中的绝对条件。
func bankCardLooksLikeOrderDate(digits string) bool {
	if len(digits) < 16 {
		return false
	}
	maxOff := len(digits) - 8
	if maxOff > 4 {
		maxOff = 4
	}
	for off := 0; off <= maxOff; off++ {
		seg := digits[off : off+8]
		t, err := time.Parse("20060102", seg)
		if err != nil {
			continue
		}
		if t.Year() >= 1990 && t.Year() <= 2035 {
			return true
		}
	}
	return false
}

func validateBankCard(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	v := text[s:e]
	if isASCIILetter(prevByte(text, s)) || isASCIILetter(nextByte(text, e)) {
		return nil
	}
	formattedEarly := strings.ContainsAny(v, " -")
	if formattedEarly {
		// 分组数字被截断：候选前后仍有“分隔符+数字”分组延续时，
		// 这是更长分组号的一部分（如 20 位分组卡号的前 19 位），不得截断误报。
		if e+1 < len(text) && (text[e] == ' ' || text[e] == '-') && isDigit(text[e+1]) {
			return nil
		}
		if s >= 2 && (text[s-1] == ' ' || text[s-1] == '-') && isDigit(text[s-2]) {
			return nil
		}
		if isDigit(prevByte(text, s)) || isDigit(nextByte(text, e)) {
			return nil
		}
	}
	embedded, touches, runLen := embeddedDigitInfo(text, s, e)
	if embedded && (formattedEarly || !touches || runLen > 24) {
		return nil
	}
	digits := strings.NewReplacer(" ", "", "-", "").Replace(v)
	if len(digits) < 16 || len(digits) > 19 {
		return nil
	}
	if digits[0] < '2' || digits[0] > '6' {
		return nil
	}
	if !luhnValid(digits) {
		return nil
	}
	formatted := strings.ContainsAny(v, " -")
	dateLike := bankCardLooksLikeOrderDate(digits)
	kind := bankCardContextKind(text, s, e)
	meta := map[string]string{"length": strconv.Itoa(len(digits))}
	conf := 0
	switch kind {
	case bankCtxCard:
		// 明确银行卡字段上下文：高置信；日期形态/分组格式不降低明确卡号上下文。
		conf = 92
		if len(digits) == 19 {
			conf = 88
		}
		meta["context"] = "card"
	case bankCtxAccount:
		// 账户类字段（account/account_no/acct/acct_no）：可提高置信，但不等同 cardNumber。
		conf = 86
		if len(digits) == 19 {
			conf = 82
		}
		meta["context"] = "account"
	case bankCtxOrder:
		// 明确订单号/流水号/票据号字段上下文：排除，避免高置信误报。
		return nil
	default:
		switch {
		case dateLike:
			// 日期特征仅降低置信，不永久丢弃可能真卡（裸卡/格式化日期订单号均保持低置信）。
			conf = 46
			meta["context"] = "date-like"
		case formatted:
			// 仅空格/连字符格式不足以给出高置信或 92：保留中等置信线索。
			conf = 76
			meta["context"] = "formatted"
		default:
			// 仅 Luhn 校验的裸连续数字：低置信线索。
			conf = 58
			meta["context"] = "luhn-only"
		}
	}
	if embedded {
		// 长串内层卡号：Luhn 通过但分段不确定，置信封顶 58 并标记 embedded；
		// 订单上下文已在上方排除，日期形态已降至 46。
		if conf > 58 {
			conf = 58
		}
		meta["embedded"] = "1"
	}
	return &Match{Start: s, End: e, Normalized: digits, Confidence: conf, Meta: meta}
}
