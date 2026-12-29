package service

import (
	"strings"

	"cormorant/internal/domain"
)

// baselineSeverity 是 P1.3 的规则基线严重性（占位策略，不是 P1.4 策略引擎）。
//
// 设计约束（architecture §5.1）：禁止用 MatchConfidence 推导 Severity；
// 上下文修正 / verified-authorized 升格属 P1.4。此处只给保守基线，
// 保证 Finding 必填字段合法，且 tentative/placeholder 不抬高风险。
func baselineSeverity(ruleID string, placeholder, tentative bool) domain.Severity {
	if placeholder {
		return domain.SeverityInfo
	}
	if tentative {
		return domain.SeverityLow
	}
	switch ruleID {
	case "private_key", "db_dsn", "cloud_ak", "jwt", "oss_url":
		return domain.SeverityHigh
	case "hardcoded_cred", "session_cookie", "cn_idcard", "bankcard", "cn_uscc":
		return domain.SeverityMedium
	case "email", "cn_mobile", "private_ip":
		return domain.SeverityLow
	case "internal_domain", "server_path", "stack_trace":
		return domain.SeverityInfo
	default:
		return domain.SeverityMedium
	}
}

// checksumRules 是确有结构/校验位验证的规则集；其余规则不得标 format-valid（B15）。
var checksumRules = map[string]bool{
	"bankcard": true, "cn_idcard": true, "cn_uscc": true, "jwt": true,
}

// baselineValidation 给出验证状态保守值：仅校验位规则记 format-valid，
// 其余与 tentative 一律 unverified，不伪造验证结论（B15）。
func baselineValidation(ruleID string, tentative bool) domain.ValidationStatus {
	if tentative || !checksumRules[ruleID] {
		return domain.ValidationUnverified
	}
	return domain.ValidationFormatValid
}

// baselineExposure 从出处推导暴露面（P1.3 保守映射，P2 完整分析）。
func baselineExposure(source string) domain.ExposureContext {
	return baselineExposureFor(source, "")
}

// baselineExposureFor 按 HTTP 部位与路径推导暴露面（B15）：HAR 请求/响应
// 部位为 public-response；配置文件为 config；源码/页面文件为 repo，
// 不再把 JS/HTML 函数体无依据标成 config。其余普通文件保持既有 config 口径。
func baselineExposureFor(source, part string) domain.ExposureContext {
	switch part {
	case "req.url", "req.headers", "req.body", "resp.headers", "resp.body":
		return domain.ExposurePublicResponse
	case "script":
		return domain.ExposureRepo
	}
	lower := strings.ToLower(source)
	base := lower
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") ||
		strings.HasSuffix(base, ".toml") || strings.HasSuffix(base, ".ini") ||
		strings.HasSuffix(base, ".conf") || strings.HasSuffix(base, ".properties") ||
		base == ".npmrc" || strings.Contains(lower, "/.aws/") || strings.Contains(lower, "\\.aws\\") {
		return domain.ExposureConfig
	}
	for _, ext := range []string{
		".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm",
		".jsp", ".asp", ".aspx", ".php", ".java", ".py", ".go", ".rb",
		".cs", ".vue", ".svelte",
	} {
		if strings.HasSuffix(base, ext) {
			return domain.ExposureRepo
		}
	}
	return domain.ExposureConfig
}
