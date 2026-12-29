package mcp

import (
	"fmt"
	"strings"
)

// 本文件实现设计 §10.4(4) 默认 warnings 受控分类摘要：12 个固定稳定码与固定短语，
// 只按固定优先级聚合计数，绝不拼接原始告警的任何子串。

const (
	codeInputReadPermission  = "INPUT_READ_PERMISSION"
	codeInputReadNotFound    = "INPUT_READ_NOT_FOUND"
	codeBodyDecompressFailed = "BODY_DECOMPRESS_FAILED"
	codeBodyEncodingFallback = "BODY_ENCODING_FALLBACK"
	codeBodyDecodeFailed     = "BODY_DECODE_FAILED"
	codeBodyBudgetLimit      = "BODY_BUDGET_LIMIT"
	codeDirSkipVCSOrDeps     = "DIR_SKIP_VCS_OR_DEPS"
	codeDirSkipHidden        = "DIR_SKIP_HIDDEN"
	codeDirSkipNoContent     = "DIR_SKIP_NO_CONTENT"
	codeEmptyInput           = "EMPTY_INPUT"
	codeDirSkipSummary       = "DIR_SKIP_SUMMARY"
	codeHAROrParsePartial    = "HAR_OR_PARSE_PARTIAL"
	codeParseWarningOther    = "PARSE_WARNING_OTHER"
	codeDirEnvIncluded       = "DIR_ENV_INCLUDED"
	codeDirEnvExcluded       = "DIR_ENV_EXCLUDED"
	harUnclosedExactText     = "entries 数组未正常闭合（文件截断或损坏），已按切出的元素返回"
	omittedSummaryPrefix     = "另有 "
	omittedSummarySep        = " 条警告已省略（警告上限 "
	omittedSummarySuffix     = " 条）"
)

type warningRule struct {
	code      string
	fixedText string
	match     func(w string) bool
}

func containsAny(w string, subs ...string) bool {
	for _, s := range subs {
		if strings.Contains(w, s) {
			return true
		}
	}
	return false
}

func hasPrefixAny(w string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(w, p) {
			return true
		}
	}
	return false
}

// warningRules 严格按设计表格 1–12 的固定优先级与固定输出顺序排列。
var warningRules = []warningRule{
	{codeInputReadPermission, "部分输入文件因权限不足未读取", func(w string) bool {
		return containsAny(w, "Access is denied", "permission denied", "拒绝访问")
	}},
	{codeInputReadNotFound, "部分输入文件在读取时已不存在", func(w string) bool {
		return containsAny(w, "The system cannot find", "no such file", "无法找到指定的文件")
	}},
	{codeBodyDecompressFailed, "部分 HTTP 消息体解压失败已跳过", func(w string) bool {
		return strings.Contains(w, "解压失败，已跳过该消息体")
	}},
	{codeBodyEncodingFallback, "部分 HTTP 消息体编码不匹配已降级处理", func(w string) bool {
		return strings.Contains(w, "但数据不是压缩流，已按明文处理")
	}},
	{codeBodyDecodeFailed, "部分 HTTP 消息体解码失败已跳过", func(w string) bool {
		return strings.Contains(w, "，已跳过该消息体")
	}},
	{codeBodyBudgetLimit, "部分消息体解码超出资源大小上限", func(w string) bool {
		return strings.HasPrefix(w, "解码链累计输出超过上限 ")
	}},
	{codeDirSkipVCSOrDeps, "目录扫描跳过版本控制或依赖目录", func(w string) bool {
		return hasPrefixAny(w, "目录扫描已跳过 .git", "目录扫描已跳过依赖目录")
	}},
	{codeDirSkipHidden, "目录扫描跳过隐藏目录或隐藏文件", func(w string) bool {
		return hasPrefixAny(w, "目录扫描已跳过隐藏目录", "目录扫描已跳过隐藏文件")
	}},
	{codeEmptyInput, "空/纯空白输入已按 0 findings 完成", func(w string) bool {
		return strings.Contains(w, "空/纯空白输入，无可分析内容，已按 0 findings 完成")
	}},
	{codeDirSkipNoContent, "目录扫描跳过无可分析内容文件", func(w string) bool {
		return strings.HasPrefix(w, "目录扫描已跳过无可分析内容文件") ||
			strings.Contains(w, "无可分析内容（二进制/空文件/解析无片段），未计入有效分析文件")
	}},
	{codeDirEnvIncluded, "目录扫描已纳入 .env 环境配置文件", func(w string) bool {
		return strings.Contains(w, "已纳入") && strings.Contains(w, "个 .env")
	}},
	{codeDirEnvExcluded, "目录扫描已排除 .env 环境配置文件", func(w string) bool {
		return strings.Contains(w, ".env 环境配置文件") && strings.Contains(w, "排除")
	}},
	{codeDirSkipSummary, "目录扫描跳过统计汇总", func(w string) bool {
		return strings.HasPrefix(w, "目录扫描跳过统计：") ||
			strings.Contains(w, "项被跳过的隐藏/依赖/无内容条目未逐项列出")
	}},
	{codeHAROrParsePartial, "HAR 条目跳过或异常及警告省略汇总", matchHARWarn},
	{codeParseWarningOther, "其他解析或探测告警已汇总并隐藏原文", func(string) bool { return true }},
}

// summarizeWarnings 将原始告警映射为固定顺序、去重聚合的安全摘要（纯函数，不修改入参）。
func summarizeWarnings(raw []string) []string {
	out := make([]string, 0)
	if len(raw) == 0 {
		return out
	}
	counts := make([]int, len(warningRules))
	for _, w := range raw {
		for i, r := range warningRules {
			if r.match(w) {
				counts[i]++
				break
			}
		}
	}
	for i, r := range warningRules {
		if counts[i] > 0 {
			out = append(out, fmt.Sprintf("[%s] %s（%d 项）", r.code, r.fixedText, counts[i]))
		}
	}
	return out
}

// matchHARWarn 只匹配真实 warnSink 的 5 类固定结构，锚定开头、严格校验数字与后缀。
func matchHARWarn(w string) bool {
	// 1. 整串精确相等的无参告警。
	if w == harUnclosedExactText {
		return true
	}
	// 2. entries[<纯数字>] 前缀与固定后缀分类（进入 entries[ 分支后不再回落其他规则）。
	if strings.HasPrefix(w, "entries[") {
		rest := w[len("entries["):]
		k := 0
		for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' {
			k++
		}
		if k == 0 || k >= len(rest) || rest[k] != ']' {
			return false
		}
		afterBracket := rest[k+1:]
		if afterBracket == " 为空元素，已跳过" || afterBracket == " 为 null，已跳过" {
			return true
		}
		if strings.HasPrefix(afterBracket, " 解析失败，已跳过: ") {
			return true
		}
		return strings.HasPrefix(afterBracket, ": ")
	}
	// 3. 警告省略汇总精确结构。
	return matchOmittedSummaryExact(w)
}

func matchOmittedSummaryExact(w string) bool {
	if !strings.HasPrefix(w, omittedSummaryPrefix) || !strings.HasSuffix(w, omittedSummarySuffix) {
		return false
	}
	if len(w) < len(omittedSummaryPrefix)+len(omittedSummarySuffix) {
		return false
	}
	body := w[len(omittedSummaryPrefix) : len(w)-len(omittedSummarySuffix)]
	d1, d2, ok := strings.Cut(body, omittedSummarySep)
	if !ok || !isASCIIDigits(d1) || !isASCIIDigits(d2) {
		return false
	}
	return true
}

func isASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
