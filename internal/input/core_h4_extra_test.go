package input

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func h4xWrite(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCoreH4SkipStatsAccurateAndSkipOnlyReasons 覆盖 CORE-H4 统计口径与跳过原因可达性：
// 二进制/空文件不计入实际扫描（有效分析）文件；读取文件/有效分析/无可分析内容/隐藏跳过
// 数字准确；仅含被跳过条目的目录保留完整跳过告警与统计；>64 隐藏文件明细上限与汇总准确；
// 嵌套 .env 正常纳入扫描。
func TestCoreH4SkipStatsAccurateAndSkipOnlyReasons(t *testing.T) {
	collectWarnings := func(srcs []FileSource) []string {
		var ws []string
		for _, s := range srcs {
			ws = append(ws, s.Warnings...)
		}
		return ws
	}
	findLine := func(ws []string, substr string) string {
		for _, w := range ws {
			if strings.Contains(w, substr) {
				return w
			}
		}
		return ""
	}

	// 1) 2 有效文本 + 1 二进制 + 1 隐藏文件：二进制不计实际扫描文件。
	root := t.TempDir()
	h4xWrite(t, root, "a.txt", `password="PlainAFilePass1"`)
	h4xWrite(t, root, "b.txt", `password="PlainBFilePass2"`)
	bin := make([]byte, 512)
	for i := range bin {
		bin[i] = byte(i*37 + 128)
	}
	bin[0] = 0
	h4xWrite(t, root, ".hidden_skip", "x")
	if err := os.WriteFile(filepath.Join(root, "image.bin"), bin, 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatal(err)
	}
	chunksByBase := map[string]int{}
	for _, s := range srcs {
		chunksByBase[filepath.Base(s.Path)] = len(s.Chunks)
	}
	if chunksByBase["image.bin"] != 0 || chunksByBase["a.txt"] == 0 || chunksByBase["b.txt"] == 0 {
		t.Errorf("二进制应为 0 chunk、文本应可分析: %v", chunksByBase)
	}
	ws := collectWarnings(srcs)
	summary := findLine(ws, "目录扫描跳过统计")
	for _, want := range []string{"跳过隐藏文件 1 个", "无可分析内容文件 1 个", "读取文件 3 个", "实际扫描文件 2 个"} {
		if !strings.Contains(summary, want) {
			t.Errorf("统计行缺少 %q: %q", want, summary)
		}
	}
	if findLine(ws, ".hidden_skip") == "" || findLine(ws, "image.bin") == "" {
		t.Errorf("隐藏文件/二进制跳过明细缺失: %v", ws)
	}

	// 2) 空文件无可分析 chunk，实际扫描文件为 0。
	rootEmpty := t.TempDir()
	h4xWrite(t, rootEmpty, "empty.txt", "")
	srcsEmpty, err := LoadPathSources(rootEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if len(srcsEmpty) != 1 || len(srcsEmpty[0].Chunks) != 0 {
		t.Errorf("空文件应读取但无可分析 chunk: %+v", srcsEmpty)
	}
	wsEmpty := collectWarnings(srcsEmpty)
	sumEmpty := findLine(wsEmpty, "目录扫描跳过统计")
	for _, want := range []string{"无可分析内容文件 1 个", "读取文件 1 个", "实际扫描文件 0 个"} {
		if !strings.Contains(sumEmpty, want) {
			t.Errorf("空文件统计缺少 %q: %q", want, sumEmpty)
		}
	}

	// 3) 仅含被跳过条目的目录：保留跳过原因与统计，不冒充已扫描文件。
	skipOnly := t.TempDir()
	h4xWrite(t, skipOnly, ".git/config", `password="OnlyGitSkip123"`)
	h4xWrite(t, skipOnly, ".secret", `password="OnlyHiddenSkip123"`)
	srcsSkip, err := LoadPathSources(skipOnly)
	if err != nil {
		t.Fatal(err)
	}
	if len(srcsSkip) != 1 || len(srcsSkip[0].Chunks) != 0 {
		t.Errorf("仅跳过目录应返回不可扫描占位且无 chunk: %+v", srcsSkip)
	}
	wsSkip := collectWarnings(srcsSkip)
	sumSkip := findLine(wsSkip, "目录扫描跳过统计")
	for _, must := range []string{".git", ".secret"} {
		if findLine(wsSkip, must) == "" {
			t.Errorf("仅跳过目录缺少跳过原因 %q: %v", must, wsSkip)
		}
	}
	for _, want := range []string{"跳过隐藏文件 1 个", "版本控制/依赖目录 1 个", "读取文件 0 个", "实际扫描文件 0 个"} {
		if !strings.Contains(sumSkip, want) {
			t.Errorf("仅跳过目录统计缺少 %q: %q", want, sumSkip)
		}
	}

	// 4) 80 个隐藏文件超过明细上限：统计仍准确、明细上限与省略计数正确。
	many := t.TempDir()
	for i := 0; i < 80; i++ {
		h4xWrite(t, many, fmt.Sprintf(".skip%02d", i), "x")
	}
	h4xWrite(t, many, "a.txt", `password="ManyNormalPass99"`)
	srcsMany, err := LoadPathSources(many)
	if err != nil {
		t.Fatal(err)
	}
	if len(srcsMany) != 1 || len(srcsMany[0].Chunks) == 0 {
		t.Errorf("80 隐藏文件时应仅保留 a.txt 可扫描: %+v", srcsMany)
	}
	wsMany := collectWarnings(srcsMany)
	if len(wsMany) != 66 {
		t.Errorf("80 隐藏文件告警行数应为 64 明细 + 1 省略 + 1 汇总 = 66，实际 %d", len(wsMany))
	}
	omitted := findLine(wsMany, "未逐项列出")
	if !strings.Contains(omitted, "另有 16 项") {
		t.Errorf("省略计数异常: %q", omitted)
	}
	sumMany := findLine(wsMany, "目录扫描跳过统计")
	for _, want := range []string{"跳过隐藏文件 80 个", "读取文件 1 个", "实际扫描文件 1 个"} {
		if !strings.Contains(sumMany, want) {
			t.Errorf("80 隐藏文件统计缺少 %q: %q", want, sumMany)
		}
	}

	// 5) 嵌套 .env 与 .env.* 纳入扫描。
	nested := t.TempDir()
	h4xWrite(t, nested, "sub/.env", `DB_PASSWORD="SubEnvPass987"`)
	h4xWrite(t, nested, "deep/nested/.env.production", `API_KEY="DeepEnvKey987xyz"`)
	srcsNested, err := LoadPathSources(nested)
	if err != nil {
		t.Fatal(err)
	}
	var nestedText strings.Builder
	for _, s := range srcsNested {
		for _, c := range s.Chunks {
			nestedText.WriteString(c.Text)
		}
	}
	for _, want := range []string{"SubEnvPass987", "DeepEnvKey987xyz"} {
		if !strings.Contains(nestedText.String(), want) {
			t.Errorf("嵌套 .env 内容未被扫描: 缺少 %q", want)
		}
	}
}
