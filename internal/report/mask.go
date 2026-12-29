package report

import (
	"regexp"
	"strings"

	"cormorant/internal/engine"
)

// 显示层打码：
// GUI/CLI/导出报告默认只给可辨认首尾，显式开关才显示完整值。
// 数据库仍明文存储，去重键/证据出处/指纹一律用原始值，不受打码影响。

// MaskValue 按规则类型打码单个原始值。规则按可辨认性分档：
// 邮箱/手机号/证件/银行卡按常见打码方式保留较多首尾；
// 凭据/Token/API Key/私钥等高敏只留少量首尾；
// 内网域名/服务器路径/堆栈/JS 端点不是秘密本身，原样保留。
func MaskValue(ruleID, value string) string {
	if value == "" {
		return value
	}
	switch ruleID {
	case "email":
		at := strings.LastIndex(value, "@")
		if at <= 0 {
			return maskMiddle(value, 1, 0)
		}
		return maskMiddle(value[:at], 1, 0) + value[at:]
	case "cn_mobile":
		return maskMiddle(value, 3, 4)
	case "cn_idcard", "cn_uscc":
		return maskMiddle(value, 4, 4)
	case "bankcard":
		return maskMiddle(value, 4, 4)
	case "private_ip":
		parts := strings.Split(value, ".")
		if len(parts) == 4 {
			return parts[0] + "." + parts[1] + ".*.*"
		}
		return maskMiddle(value, 2, 0)
	case "private_key":
		if i := strings.Index(value, "-----"); i >= 0 {
			if j := strings.Index(value[i+5:], "-----"); j >= 0 {
				return value[:i+5+j+5] + "（已打码）"
			}
		}
		return "（私钥已打码）"
	case "db_dsn":
		return maskDSN(value)
	case "authorization":
		// 保留方案名（Bearer/Basic），凭据部分只留首尾。
		if i := strings.IndexByte(value, ' '); i > 0 {
			return value[:i+1] + maskSecret(value[i+1:])
		}
		return maskSecret(value)
	case "internal_domain", "server_path", "stack_trace", "js_api_endpoint":
		return maskURLSecrets(value)
	case "oss_url":
		return maskURLSecrets(value)
	default:
		// hardcoded_cred / api_token / cloud_ak / jwt / session_cookie 等高敏。
		return maskSecret(value)
	}
}

// maskSecret 高敏值：保留少量首尾。已知前缀（sk-、AKIA 等）保留前缀便于辨认来源。
// 短值（<=8 字符）全遮：留首尾会露出 6~8 位弱口令的大半可猜空间。
func maskSecret(v string) string {
	r := []rune(v)
	if len(r) <= 8 {
		return "****"
	}
	for _, p := range []string{"sk-", "sk_", "AKIA", "ghp_", "github_pat_", "xoxb-", "xoxp-", "AIza"} {
		if strings.HasPrefix(v, p) && len(v) > len(p)+4 {
			return p + "****" + tail(v, 4)
		}
	}
	return string(r[:2]) + "****" + string(r[len(r)-2:])
}

func maskMiddle(v string, head, tailN int) string {
	r := []rune(v)
	if len(r) <= head+tailN {
		if len(r) <= 2 {
			return "****"
		}
		return string(r[:1]) + "****"
	}
	return string(r[:head]) + "****" + string(r[len(r)-tailN:])
}

func tail(v string, n int) string {
	r := []rune(v)
	if len(r) <= n {
		return v
	}
	return string(r[len(r)-n:])
}

// maskDSN 数据库连接串：只打码密码段，保留协议/用户/主机便于定位。
func maskDSN(v string) string {
	i := strings.Index(v, "://")
	if i < 0 {
		// 无 scheme 的 key=value 形式（password=...）。
		return maskKVSecrets(v)
	}
	rest := v[i+3:]
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return maskURLSecrets(v)
	}
	userinfo := rest[:at]
	if c := strings.IndexByte(userinfo, ':'); c >= 0 {
		userinfo = userinfo[:c+1] + "****"
	}
	return v[:i+3] + userinfo + "@" + maskURLSecrets(rest[at+1:])
}

var (
	kvSecretRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*=\s*([^\s;&"']+)`)
	urlQueryRe = regexp.MustCompile(`(?i)([?&](?:token|key|secret|password|passwd|pwd|auth|signature|sig)=)([^&#\s"']+)`)
	bearerRe   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})`)
	// 上下文里可能同行出现其它条目的秘密，兜底打码常见形态。
	ctxMobileRe = regexp.MustCompile(`\b1[3-9]\d{9}\b`)
	ctxEmailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	ctxAssignRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*["']([^"']{4,})["']`)
)

// maskKVSecrets 打码 key=value 形式的秘密值（连接串/上下文共用）。
func maskKVSecrets(v string) string {
	return kvSecretRe.ReplaceAllString(v, "$1=****")
}

// maskURLSecrets 打码 URL 中的 userinfo 密码与敏感 query 参数，路径本身保留。
func maskURLSecrets(v string) string {
	v = urlQueryRe.ReplaceAllString(v, "$1****")
	if i := strings.Index(v, "://"); i >= 0 {
		rest := v[i+3:]
		if at := strings.LastIndex(rest, "@"); at > 0 {
			if c := strings.IndexByte(rest[:at], ':'); c >= 0 {
				v = v[:i+3] + rest[:c+1] + "****" + rest[at:]
			}
		}
	}
	return v
}

// maskContext 打码上下文：先把本条原始值出现处换成打码形态，
// 再兜底打码 Bearer/Basic 与 key=value 形式的其它秘密。
func maskContext(ctx, ruleID, value string) string {
	if ctx == "" {
		return ctx
	}
	if len([]rune(value)) >= 4 {
		ctx = strings.ReplaceAll(ctx, value, MaskValue(ruleID, value))
	}
	ctx = bearerRe.ReplaceAllStringFunc(ctx, func(m string) string {
		parts := strings.Fields(m)
		if len(parts) == 2 {
			return parts[0] + " " + maskSecret(parts[1])
		}
		return m
	})
	ctx = ctxAssignRe.ReplaceAllStringFunc(ctx, func(m string) string {
		sub := ctxAssignRe.FindStringSubmatch(m)
		return strings.Replace(m, sub[2], maskSecret(sub[2]), 1)
	})
	ctx = ctxMobileRe.ReplaceAllStringFunc(ctx, func(m string) string { return MaskValue("cn_mobile", m) })
	ctx = ctxEmailRe.ReplaceAllStringFunc(ctx, func(m string) string { return MaskValue("email", m) })
	return maskKVSecrets(ctx)
}

// Masked 返回报告的打码副本（值/上下文/请求 URL 打码，其余字段原样）。
// 原报告不被修改；落库与去重仍用原始值。
func Masked(rep *Report) *Report {
	if rep == nil {
		return nil
	}
	out := *rep
	out.Findings = make([]*engine.Finding, len(rep.Findings))
	for i, f := range rep.Findings {
		if f == nil {
			continue
		}
		c := *f
		c.Value = MaskValue(f.RuleID, f.Value)
		c.Normalized = ""
		c.Locations = make([]engine.Location, len(f.Locations))
		for j, loc := range f.Locations {
			loc.Context = maskContext(loc.Context, f.RuleID, f.Value)
			loc.ReqURL = maskURLSecrets(loc.ReqURL)
			c.Locations[j] = loc
		}
		out.Findings[i] = &c
	}
	return &out
}
