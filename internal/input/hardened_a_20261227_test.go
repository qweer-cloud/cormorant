package input

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// A-M15: version/entries 为容器时探测不得失步；重复 log 第二个为真 HAR 应识别。
func TestHardenedProbeDesync(t *testing.T) {
	cases := map[string]string{
		"versionObject":         `{"log":{"version":{"x":1},"creator":{"name":"t"},"entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200}}]}}`,
		"versionArray":          `{"log":{"version":["1.2"],"entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200}}]}}`,
		"entriesObjectThenReal": `{"log":{"version":"1.2","entries":{"a":1},"entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200}}]}}`,
		"dupLogSecondReal":      `{"log":{"version":"1.2"},"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200}}]}}`,
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			chunks, warns, err := ParseSourceWarn("x.json", []byte(data))
			if err != nil {
				t.Fatalf("解析失败: %v warns=%v", err, warns)
			}
			found := false
			for _, c := range chunks {
				if strings.Contains(c.Text, "a.test") && c.HTTP != nil {
					found = true
				}
			}
			if !found {
				t.Fatalf("未按 HAR 解析出 entry chunk: %+v warns=%v", chunks, warns)
			}
		})
	}
}

// A-M17: base64url / encoding=base64url 应解码；未知 encoding 应告警。
func TestHardenedBase64URL(t *testing.T) {
	body := "password=UrlSafeSecret123"
	enc := base64.URLEncoding.EncodeToString([]byte(body))
	har := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"mimeType":"text/plain","encoding":"base64url","text":"` + enc + `"}}}]}}`
	chunks, warns, err := ParseSourceWarn("x.har", []byte(har))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	found := false
	for _, c := range chunks {
		if strings.Contains(c.Text, "UrlSafeSecret123") {
			found = true
		}
	}
	if !found {
		t.Fatalf("base64url 未解码: chunks=%+v warns=%v", chunks, warns)
	}
	// 标准 base64 内容含 -_ 字符（URL-safe 字母表）且 encoding=base64 时也应兜底。
	raw := []byte{0xfb, 0xff, 0xfe}
	_ = raw
	har2 := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"mimeType":"text/plain","encoding":"weirdenc","text":"hello"}}}]}}`
	_, warns2, err := ParseSourceWarn("x.har", []byte(har2))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	joined := strings.Join(warns2, "\n")
	if !strings.Contains(joined, "weirdenc") {
		t.Fatalf("未知 encoding 应告警，实际 warns=%v", warns2)
	}
}

func utf16Bytes(s string, be bool, bom bool) []byte {
	u := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	if bom {
		if be {
			buf.Write([]byte{0xFE, 0xFF})
		} else {
			buf.Write([]byte{0xFF, 0xFE})
		}
	}
	for _, c := range u {
		if be {
			buf.WriteByte(byte(c >> 8))
			buf.WriteByte(byte(c))
		} else {
			buf.WriteByte(byte(c))
			buf.WriteByte(byte(c >> 8))
		}
	}
	return buf.Bytes()
}

// A-M18: UTF-16LE/BE（有/无 BOM）、charset=latin1、单个 NUL 文本、1024 后二进制。
func TestHardenedEncoding(t *testing.T) {
	text := "password=UTF16Secret123\n"
	for name, data := range map[string][]byte{
		"leBOM":   utf16Bytes(text, false, true),
		"beBOM":   utf16Bytes(text, true, true),
		"leNoBOM": utf16Bytes(text, false, false),
		"beNoBOM": utf16Bytes(text, true, false),
	} {
		chunks, _, err := ParseSourceWarn("x.txt", data)
		if err != nil || len(chunks) != 1 || !strings.Contains(chunks[0].Text, "UTF16Secret123") {
			t.Errorf("%s: UTF-16 未解码 chunks=%+v err=%v", name, chunks, err)
		}
		if len(chunks) == 1 && chunks[0].ByteBase != nil {
			t.Errorf("%s: 转码后 ByteBase 应为 nil", name)
		}
	}
	// charset=ISO-8859-1: base64 载荷字节 0xE9 = é，不得被 GB18030 误转。
	latinB64 := base64.StdEncoding.EncodeToString([]byte("caf\xe9 password=LatinSecret123"))
	har := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/"},"response":{"status":200,"content":{"mimeType":"text/plain; charset=ISO-8859-1","encoding":"base64","text":"` + latinB64 + `"}}}]}}`
	chunks, _, err := ParseSourceWarn("x.har", []byte(har))
	if err != nil {
		t.Fatalf("HAR 解析失败: %v", err)
	}
	found := false
	for _, c := range chunks {
		if strings.Contains(c.Text, "café") && strings.Contains(c.Text, "LatinSecret123") {
			found = true
		}
	}
	if !found {
		t.Fatalf("charset latin1 未正确解码: %+v", chunks)
	}
	// 文本中单个 NUL 不应整文件丢弃。
	data := append([]byte("password=NulSecret123\n"), 0)
	data = append(data, []byte("tail\n")...)
	chunks, _, err = ParseSourceWarn("x.txt", data)
	if err != nil || len(chunks) != 1 || !strings.Contains(chunks[0].Text, "NulSecret123") {
		t.Fatalf("单 NUL 文本被丢弃: %+v err=%v", chunks, err)
	}
	// 前 1024 字节为文本、其后大量二进制控制字节：应判二进制跳过。
	bin := append([]byte(strings.Repeat("a", 1500)), bytes.Repeat([]byte{0, 1, 2, 3, 4, 5, 6, 7}, 400)...)
	chunks, _, err = ParseSourceWarn("x.bin", bin)
	if err != nil || len(chunks) != 0 {
		t.Fatalf("1024 后二进制未跳过: chunks=%d err=%v", len(chunks), err)
	}
}

func gzipOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A-M19: 合法双层 gzip,gzip 应解码；明文 + gzip,gzip 不得按明文回退；x-gzip+gzip 同理。
func TestHardenedDoubleGzip(t *testing.T) {
	double := gzipOf(t, gzipOf(t, []byte("password=DoubleGzipSecret")))
	out, skip, warns := decodeContent(double, "gzip,gzip")
	if skip || string(out) != "password=DoubleGzipSecret" {
		t.Fatalf("双层 gzip 未解码: out=%q skip=%v warns=%v", out, skip, warns)
	}
	out, skip, _ = decodeContent([]byte("plainSecretBody"), "gzip,gzip")
	if !skip || out != nil {
		t.Fatalf("明文+gzip,gzip 不应回退明文: out=%q skip=%v", out, skip)
	}
	out, skip, _ = decodeContent(double, "x-gzip, gzip")
	if skip || string(out) != "password=DoubleGzipSecret" {
		t.Fatalf("x-gzip+gzip 双层未解码: out=%q skip=%v", out, skip)
	}
	// 单层明文回退保留（导出工具兼容）但必须告警。
	out, skip, warns = decodeContent([]byte("plainSecretBody"), "gzip")
	if skip || string(out) != "plainSecretBody" || len(warns) == 0 {
		t.Fatalf("单层明文回退应保留+告警: out=%q skip=%v warns=%v", out, skip, warns)
	}
}

// A-M21: 预算溢出与失败释放。
func TestHardenedBudgetOverflowAndRelease(t *testing.T) {
	b := NewBudgetWithLimits(1024, 1024)
	defer b.Close()
	if err := b.ReserveRaw(512); err != nil {
		t.Fatal(err)
	}
	if err := b.ReserveRaw(math.MaxInt64); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("溢出请求应被拒绝，实际 %v", err)
	}
	if err := b.ReserveDecoded(math.MaxInt64); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("解码溢出请求应被拒绝，实际 %v", err)
	}
	// AdjustRaw(MinInt64) 不得溢出为负释放。
	if err := b.AdjustRaw(math.MinInt64); err != nil {
		t.Fatal(err)
	}
	if b.RawRemaining() != 1024 {
		t.Fatalf("AdjustRaw 溢出后剩余异常: %d", b.RawRemaining())
	}
}

// A-M21: 文件解析失败后 raw/decoded 预算应释放，后续文件可继续。
func TestHardenedBudgetReleaseOnParseFailure(t *testing.T) {
	dir := t.TempDir()
	// .har 扩展名但内容损坏：probe 跳过、HAR 解析失败。
	bad := filepath.Join(dir, "bad.har")
	if err := os.WriteFile(bad, []byte(`{"log":{"entries":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.txt")
	if err := os.WriteFile(good, []byte("password=GoodSecret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := NewBudgetWithLimits(4096, 4096)
	defer b.Close()
	if _, err := LoadPathSourcesBudget(context.Background(), bad, b); err == nil {
		t.Fatal("损坏 HAR 应报错")
	}
	if b.RawRemaining() != 4096 {
		t.Fatalf("失败后 raw 预算未释放，剩余 %d", b.RawRemaining())
	}
	srcs, err := LoadPathSourcesBudget(context.Background(), good, b)
	if err != nil || len(srcs) != 1 || len(srcs[0].Chunks) != 1 {
		t.Fatalf("失败后好文件应可加载: %+v err=%v", srcs, err)
	}
}

// 预算耗尽保留已解析部分：HAR 多 entry，解码预算只够前几条时
// LoadPathBudget 应返回部分 chunks + ErrBudgetExceeded，而非整批丢弃。
func TestHardenedBudgetPartialRetention(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	sb.WriteString(`{"log":{"version":"1.2","entries":[`)
	for i := 0; i < 10; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"request":{"method":"GET","url":"https://a.test/` + strings.Repeat("x", 200) + `"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"` + strings.Repeat("y", 200) + `"}}}`)
	}
	sb.WriteString(`]}}`)
	p := filepath.Join(dir, "big.har")
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	b := NewBudgetWithLimits(1<<20, 900)
	defer b.Close()
	chunks, err := LoadPathBudget(context.Background(), p, b)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("应返回预算耗尽错误，实际 %v", err)
	}
	if len(chunks) == 0 {
		t.Fatal("预算耗尽时已解析部分被整批丢弃")
	}
}

// .env 排除 / 隐藏包含开关（input 层）。
func TestHardenedDirOptions(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", "password=VisibleSecret1\n")
	write(".env", "DB_PASSWORD=EnvSecret123\n")
	write(".env.local", "DB_PASSWORD=EnvLocalSecret\n")
	write(".hidden.txt", "password=HiddenSecret1\n")
	write(".git/config", "password=GitSecret123\n")
	write(".cache/c.txt", "password=CacheSecret1\n")
	if err := os.Symlink(filepath.Join(dir, "a.txt"), filepath.Join(dir, ".link.txt")); err != nil {
		t.Logf("symlink 不可用: %v", err)
	}

	collect := func(opts DirOptions) (string, []string) {
		b := NewBudget()
		defer b.Close()
		srcs, err := LoadPathSourcesBudgetOpts(context.Background(), dir, b, opts)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}
		var texts []string
		var warns []string
		for _, s := range srcs {
			warns = append(warns, s.Warnings...)
			for _, c := range s.Chunks {
				texts = append(texts, c.Text)
			}
		}
		return strings.Join(texts, "\n"), warns
	}

	// 默认：.env 纳入 + 明文落库提示；隐藏跳过。
	text, warns := collect(DirOptions{})
	if !strings.Contains(text, "EnvSecret123") || strings.Contains(text, "HiddenSecret1") || strings.Contains(text, "GitSecret123") {
		t.Fatalf("默认行为异常: %q", text)
	}
	if !strings.Contains(strings.Join(warns, "\n"), "明文") {
		t.Fatalf("默认纳入 .env 应提示明文落库，warns=%v", warns)
	}
	// 排除 .env：不扫 + 跳过统计可见。
	text, warns = collect(DirOptions{ExcludeEnv: true})
	if strings.Contains(text, "EnvSecret123") || strings.Contains(text, "EnvLocalSecret") {
		t.Fatalf("--exclude-env 未生效: %q", text)
	}
	if !strings.Contains(strings.Join(warns, "\n"), ".env") {
		t.Fatalf("排除 .env 应有跳过统计，warns=%v", warns)
	}
	// 包含隐藏：.git/.cache/隐藏文件都扫，符号链接仍跳过告警。
	text, warns = collect(DirOptions{IncludeHidden: true})
	for _, want := range []string{"HiddenSecret1", "GitSecret123", "CacheSecret1", "EnvSecret123"} {
		if !strings.Contains(text, want) {
			t.Fatalf("include-hidden 未扫到 %s: %q warns=%v", want, text, warns)
		}
	}
	// 两开关组合。
	text, _ = collect(DirOptions{ExcludeEnv: true, IncludeHidden: true})
	if strings.Contains(text, "EnvSecret123") || !strings.Contains(text, "GitSecret123") {
		t.Fatalf("组合开关异常: %q", text)
	}
	// 显式 .env 文件 + ExcludeEnv：跳过并告警。
	b := NewBudget()
	defer b.Close()
	srcs, err := LoadPathSourcesBudgetOpts(context.Background(), filepath.Join(dir, ".env"), b, DirOptions{ExcludeEnv: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range srcs {
		if len(s.Chunks) != 0 {
			t.Fatalf("显式 .env 排除未生效: %+v", s)
		}
	}
	// EnumeratePathFiles 与加载一致。
	files, ewarns, err := EnumeratePathFiles(context.Background(), dir, DirOptions{ExcludeEnv: true, IncludeHidden: true})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(files, "\n")
	if strings.Contains(joined, ".env") || !strings.Contains(joined, ".git") {
		t.Fatalf("枚举异常: %v warns=%v", files, ewarns)
	}
}
