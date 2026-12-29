package mcp

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const warnSummaryPattern = `^\[(?:INPUT_READ_PERMISSION|INPUT_READ_NOT_FOUND|BODY_DECOMPRESS_FAILED|BODY_ENCODING_FALLBACK|BODY_DECODE_FAILED|BODY_BUDGET_LIMIT|DIR_SKIP_VCS_OR_DEPS|DIR_SKIP_HIDDEN|DIR_SKIP_NO_CONTENT|DIR_SKIP_SUMMARY|HAR_OR_PARSE_PARTIAL|PARSE_WARNING_OTHER)\] [^\n（]+（[1-9][0-9]* 项）$`

func warnParseCount(t *testing.T, item string) int {
	t.Helper()
	start := strings.LastIndex(item, "（")
	end := strings.LastIndex(item, " 项）")
	if start < 0 || end <= start {
		t.Fatalf("摘要格式异常: %q", item)
	}
	n := 0
	if _, err := fmt.Sscanf(item[start:end], "（%d", &n); err != nil {
		t.Fatalf("计数解析失败 %q: %v", item, err)
	}
	return n
}

func TestSummarizeWarningsAll12CodesAndOrder(t *testing.T) {
	// 乱序输入：验证输出严格按 1–12 固定顺序聚合且每码只出现一次
	raw := []string{
		"未知告警 file.txt: decode failed",
		"目录 C:/proj/node_modules 已扫描，另有 3 项被跳过的隐藏/依赖/无内容条目未逐项列出",
		"目录扫描跳过统计：共 10 项",
		"目录扫描已跳过隐藏文件 secret.txt",
		"目录扫描已跳过隐藏目录 .idea",
		"目录扫描已跳过依赖目录 vendor",
		"目录扫描已跳过 .git/objects",
		"解码链累计输出超过上限 65536",
		"Content-Encoding=br 乱码，已跳过该消息体",
		"Content-Encoding=gzip 但数据不是压缩流，已按明文处理: bad header",
		"Content-Encoding=gzip 解压失败，已跳过该消息体: corrupt",
		`basename: open C:\foo\bar.txt: Access is denied`,
		`basename: open C:\foo\bar.txt: permission denied`,
		"读取被拒绝访问：x",
		`basename: open x: The system cannot find the file specified`,
		"open x: no such file",
		"系统提示 无法找到指定的文件",
		"目录扫描已跳过无可分析内容文件 empty.bin",
		"a.bin: 无可分析内容（二进制/空文件/解析无片段），未计入有效分析文件",
		"entries[0] 解析失败，已跳过: invalid character 'x'",
		"另有 7 条警告已省略（警告上限 128 条）",
	}
	out := summarizeWarnings(raw)
	re := regexp.MustCompile(warnSummaryPattern)

	wantOrder := []string{
		"INPUT_READ_PERMISSION",  // 3 项
		"INPUT_READ_NOT_FOUND",   // 3 项
		"BODY_DECOMPRESS_FAILED", // 1 项
		"BODY_ENCODING_FALLBACK", // 1 项
		"BODY_DECODE_FAILED",     // 1 项
		"BODY_BUDGET_LIMIT",      // 1 项
		"DIR_SKIP_VCS_OR_DEPS",   // 2 项
		"DIR_SKIP_HIDDEN",        // 2 项
		"DIR_SKIP_NO_CONTENT",    // 2 项
		"DIR_SKIP_SUMMARY",       // 2 项（目录扫描跳过统计 + 项被跳过... 两条均命中第 10 码，后者含 "项被跳过的隐藏/依赖/无内容条目未逐项列出"）
		"HAR_OR_PARSE_PARTIAL",   // 2 项
		"PARSE_WARNING_OTHER",    // 1 项
	}
	// 注意：第 2 条 raw 同时含 "目录" 与省略短语，仅命中第 10 码一次（计数按 1 条输入算 1 次）
	if len(out) != 12 {
		t.Fatalf("应聚合出 12 个码各 1 条，实际 %d 条: %v", len(out), out)
	}
	total := 0
	seen := make(map[string]bool)
	for i, line := range out {
		if !re.MatchString(line) {
			t.Fatalf("第 %d 行不匹配统一摘要正则: %q", i, line)
		}
		code := line[1:strings.IndexByte(line, ']')]
		if code != wantOrder[i] {
			t.Fatalf("第 %d 个码 = %s，期望 %s（全部输出=%v）", i, code, wantOrder[i], out)
		}
		if seen[code] {
			t.Fatalf("同码重复出现: %s", code)
		}
		seen[code] = true
		total += warnParseCount(t, line)
	}
	if total != len(raw) {
		t.Fatalf("计数总和 %d != 原始条数 %d", total, len(raw))
	}
	// 特定码精确计数断言
	if got := warnParseCount(t, out[0]); got != 3 {
		t.Fatalf("INPUT_READ_PERMISSION 应为 3 项，实际 %d", got)
	}
	if got := warnParseCount(t, out[10]); got != 2 {
		t.Fatalf("HAR_OR_PARSE_PARTIAL 应为 2 项，实际 %d", got)
	}
	if got := warnParseCount(t, out[11]); got != 1 {
		t.Fatalf("PARSE_WARNING_OTHER 应为 1 项，实际 %d", got)
	}

	// 空输入与 nil 输入均返回非 nil 空切片
	if got := summarizeWarnings(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil 输入应返回非 nil 空切片: %#v", got)
	}
	if got := summarizeWarnings([]string{}); got == nil || len(got) != 0 {
		t.Fatalf("空切片输入应返回非 nil 空切片: %#v", got)
	}
}

func TestMatchHARWarnPositiveAndForgedNegative(t *testing.T) {
	positives := []string{
		"entries[0] 解析失败，已跳过: invalid character 'x'",
		"entries[3] 为空元素，已跳过",
		"entries[4] 为 null，已跳过",
		"entries 数组未正常闭合（文件截断或损坏），已按切出的元素返回",
		"另有 7 条警告已省略（警告上限 128 条）",
		"entries[5]: decode failed ...",
		"entries[123] 为空元素，已跳过",
	}
	for _, w := range positives {
		if !matchHARWarn(w) {
			t.Errorf("真实 HAR 告警未命中 matchHARWarn: %q", w)
		}
	}

	negatives := []string{
		"my entries[3] 解析失败，已跳过: x",
		"entries[abc] 解析失败，已跳过: x",
		"entries[-1] 解析失败，已跳过: x",
		`目录 C:\HAR\entries[9] 里普通失败备注`,
		"另有 N 条警告已省略",
		"另有 N 条警告已省略（警告上限 128 条）",
		"另有 7 条警告已省略（警告上限 X 条）",
		"另有  条警告已省略（警告上限 128 条）",
		"另有 7 条警告已省略（警告上限  条）",
		"另有 7 条警告已省略（警告上限 128 条） 尾巴",
		"前缀 另有 7 条警告已省略（警告上限 128 条）",
		"普通文本提到 HAR 和 解析失败",
		"entries[] 为空元素，已跳过",
		"entries[0]未知后缀 为空元素，已跳过",
		"entries[0] 为空元素，已跳过（后缀多了字）",
		"entries[0]:",
		"entries[0]:x",
		"",
	}
	for _, w := range negatives {
		if matchHARWarn(w) {
			t.Errorf("伪造/普通文本被误判为 HAR 告警: %q", w)
		}
	}

	// 负样本经 summarizeWarnings 全部只归入 PARSE_WARNING_OTHER，绝不含 HAR_OR_PARSE_PARTIAL
	out := summarizeWarnings(negatives)
	if len(out) != 1 || !strings.HasPrefix(out[0], "[PARSE_WARNING_OTHER] ") {
		t.Fatalf("伪造样本应全部落入单个 PARSE_WARNING_OTHER 聚合项，实际 %v", out)
	}
	if n := warnParseCount(t, out[0]); n != len(negatives) {
		t.Fatalf("PARSE_WARNING_OTHER 计数 %d != %d", n, len(negatives))
	}

	// 正样本经 summarizeWarnings 全部归入单个 HAR_OR_PARSE_PARTIAL 聚合项
	outPos := summarizeWarnings(positives)
	if len(outPos) != 1 || !strings.HasPrefix(outPos[0], "[HAR_OR_PARSE_PARTIAL] ") {
		t.Fatalf("真实样本应全部归入单个 HAR_OR_PARSE_PARTIAL 聚合项，实际 %v", outPos)
	}
	if n := warnParseCount(t, outPos[0]); n != len(positives) {
		t.Fatalf("HAR_OR_PARSE_PARTIAL 计数 %d != %d", n, len(positives))
	}
}

func TestSummarizeWarningsZeroLeakageAndImmutability(t *testing.T) {
	raw := []string{
		"file.txt: decode failed SECRETTOKEN999 \x1b[2J at C:\\Users\\Victim\\secret\\password.txt\n伪造换行 [INPUT_READ_PERMISSION]",
		"entries[1] 解析失败，已跳过: SECRETTOKEN999 \x1b[31m C:\\Users\\Victim",
		"",
		"   （含全角左括号）\n多行",
	}
	orig := append([]string(nil), raw...)
	out := summarizeWarnings(raw)
	if !reflect.DeepEqual(raw, orig) {
		t.Fatalf("summarizeWarnings 不得修改入参切片")
	}
	joined := strings.Join(out, "\n")
	for _, leak := range []string{"SECRETTOKEN999", "\x1b", "Victim", "password.txt", "C:\\", "伪造换行", "（含全角左括号）"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("输出泄露了原始告警子串 %q: %v", leak, out)
		}
	}
	re := regexp.MustCompile(warnSummaryPattern)
	total := 0
	for _, line := range out {
		if !re.MatchString(line) {
			t.Fatalf("恶意输入产生的摘要行不符合正则: %q", line)
		}
		total += warnParseCount(t, line)
	}
	if total != len(raw) {
		t.Fatalf("计数总和 %d != %d", total, len(raw))
	}
}
