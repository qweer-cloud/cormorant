package input

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// secBuildHAR 用结构化数据构造 HAR JSON 字节，避免手写字符串拼接出错。
func secBuildHAR(t *testing.T, entries []map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"log": map[string]any{"entries": entries},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func secGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func secEntry(url string) map[string]any {
	return map[string]any{"request": map[string]any{"url": url}}
}

// TestHARMalformedMatrix 覆盖威胁模型攻击面 #2 的畸形 HAR/JSON 输入矩阵：
// 不得 panic、不得无限递归，错误语义明确，不把坏结构当成功解析。
func TestHARMalformedMatrix(t *testing.T) {
	cases := []struct {
		name    string
		data    string
		wantErr bool
		warnSub string
	}{
		{"empty", "", true, ""},
		{"null", "null", true, ""},
		{"array", "[]", true, ""},
		{"object-empty", "{}", true, ""},
		{"log-not-object", `{"log":[]}`, true, ""},
		{"entries-not-array", `{"log":{"entries":{}}}`, true, ""},
		{"entries-null", `{"log":{"entries":null}}`, true, ""},
		{"entries-empty", `{"log":{"entries":[]}}`, true, ""},
		{"entry-null", `{"log":{"entries":[null]}}`, true, "null"},
		{"entry-number", `{"log":{"entries":[123]}}`, true, "解析失败"},
		{"entry-syntax-broken", `{"log":{"entries":[{"request":{"url":"https://a.test"}`, true, "截断"},
		{"wrong-field-types", `{"log":{"entries":[{"request":{"url":123},"response":{"content":{"encoding":true}}}]}}`, true, "解析失败"},
		{"valid-with-bad-sibling", `{"log":{"entries":[` +
			`{"request":{"url":"https://ok.test/path"}},` +
			`{"request":{"url":123}}` +
			`]}}`, false, "entries[1]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("ParseHAR panic: %v", r)
					}
				}()
				chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "fuzz.har", strings.NewReader(tc.data))
				if tc.wantErr && err == nil {
					t.Fatalf("期望返回错误，实际 chunks=%d warns=%v", len(chunks), warns)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("不应失败: %v (warns=%v)", err, warns)
				}
				if err == nil && len(chunks) == 0 {
					t.Fatalf("无错误但无 chunk")
				}
				if tc.warnSub != "" && !warnHit(warns, tc.warnSub) {
					t.Fatalf("期望告警含 %q，实际 %v", tc.warnSub, warns)
				}
			}()
			// ParseSource 回退路径同样不得 panic。
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("ParseSource panic: %v", r)
					}
				}()
				_, _ = ParseSource("fuzz.har", []byte(tc.data))
			}()
		})
	}
}

// TestDeepJSONNoPanic 覆盖极深 JSON 嵌套（非 log 字段与 entries 内）：
// 受 decoder 深度上限保护，不 panic、不无限递归，并保留合法 entry。
func TestDeepJSONNoPanic(t *testing.T) {
	const depth = 12000
	deep := strings.Repeat("[", depth) + strings.Repeat("]", depth)

	t.Run("outside-log", func(t *testing.T) {
		data := `{"junk":` + deep + `,"log":{"entries":[]}}`
		_, _, err := ParseHARReaderWarnContext(context.Background(), "deep.har", strings.NewReader(data))
		if err == nil {
			t.Fatal("超过 decoder 深度上限应返回明确错误")
		}
	})

	t.Run("inside-entry", func(t *testing.T) {
		data := `{"log":{"entries":[` +
			`{"request":{"url":"https://example.test/ok"}},` +
			`{"request":{"url":"https://example.test/deep","junk":` + deep + `}}` +
			`]}}`
		chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "deep.har", strings.NewReader(data))
		if err != nil {
			t.Fatalf("合法 entry 应保留，实际错误: %v", err)
		}
		if len(chunks) == 0 {
			t.Fatal("应保留未被损坏的 entry")
		}
		if !warnHit(warns, "entries[1]") {
			t.Fatalf("深嵌套 entry 应被告警跳过: %v", warns)
		}
	})
}

// TestLongStringBounded 单个字段 MB 级仍受文件/解析预算约束，不崩溃、不超量复制。
func TestLongStringBounded(t *testing.T) {
	big := strings.Repeat("A", 2<<20)
	data := secBuildHAR(t, []map[string]any{{
		"request": map[string]any{
			"url":     "https://example.test/big",
			"headers": []map[string]any{{"name": "X-Big", "value": big}},
		},
	}})
	chunks, _, err := ParseHARReaderWarnContext(context.Background(), "big.har", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	total := 0
	for _, c := range chunks {
		total += len(c.Text)
	}
	if total == 0 || total > 4<<20 {
		t.Fatalf("chunk 总大小不合理: %d", total)
	}
}

// TestDuplicateJSONKeys 重复 Key 的处理必须确定性且不 panic（后写/先写都不允许绕过扫描）。
func TestDuplicateJSONKeys(t *testing.T) {
	data := `{"log":{"entries":[{"request":{"url":"https://first.test/a"}}],` +
		`"entries":[{"request":{"url":"https://second.test/b"}}]}}`
	run := func() []string {
		chunks, _, err := ParseHARReaderWarnContext(context.Background(), "dup.har", strings.NewReader(data))
		if err != nil && len(chunks) == 0 {
			return nil
		}
		var out []string
		for _, c := range chunks {
			out = append(out, c.Path+"|"+c.Text)
		}
		return out
	}
	a, b := run(), run()
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("重复 key 解析不确定: %v vs %v", a, b)
	}
	if len(a) == 0 {
		t.Fatal("重复 entries 时至少应解析其中一个数组")
	}
}

// TestEncodingMatrix 异常 Unicode/编码输入：不 panic，输出文本始终是合法 UTF-8。
func TestEncodingMatrix(t *testing.T) {
	gbkShouji := []byte{0xCA, 0xD6, 0xBB, 0xFA} // GB18030/GBK "手机"
	cases := []struct {
		name  string
		data  []byte
		check func(string) bool
	}{
		{"utf8-bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte("hello 13912345678")...), func(s string) bool {
			return !strings.HasPrefix(s, "\ufeff") && strings.Contains(s, "13912345678")
		}},
		{"invalid-utf8", []byte{0xff, 0xfe, 'a', 0x80, 'b'}, func(s string) bool {
			return utf8.ValidString(s) && len(s) > 0
		}},
		{"gb18030", gbkShouji, func(s string) bool { return strings.Contains(s, "手机") }},
		{"bidi-controls", []byte("safe\u202etxt\u2066x\u2069\x1b[31m"), func(s string) bool { return len(s) > 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chunks, err := ParseSource("enc.txt", tc.data)
			if err != nil {
				t.Fatalf("ParseSource: %v", err)
			}
			if len(chunks) == 0 {
				t.Fatal("文本输入应有 chunk")
			}
			if !utf8.ValidString(chunks[0].Text) {
				t.Fatal("解析输出必须是合法 UTF-8")
			}
			if !tc.check(chunks[0].Text) {
				t.Fatalf("解码结果不符预期: %q", chunks[0].Text)
			}
		})
	}
	// NUL 字节按二进制跳过，不产生文本 chunk。
	if chunks, err := ParseSource("bin.dat", []byte{'a', 0, 'b'}); err != nil || len(chunks) != 0 {
		t.Fatalf("二进制内容应跳过: chunks=%d err=%v", len(chunks), err)
	}
}

// TestEmptyAndTinyFiles 空文件不报错且不产生非空文本；极小文件正常读取。
func TestEmptyAndTinyFiles(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cs, err := LoadPath(empty)
	if err != nil {
		t.Fatalf("空文件不应报错: %v", err)
	}
	for _, c := range cs {
		if c.Text != "" {
			t.Fatalf("空文件不应产生内容: %q", c.Text)
		}
	}

	tiny := filepath.Join(dir, "tiny.txt")
	if err := os.WriteFile(tiny, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSources(tiny)
	if err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 1 || srcs[0].Size != 1 || srcs[0].SHA256 == "" {
		t.Fatalf("极小文件元数据异常: %+v", srcs)
	}
	if len(srcs[0].Chunks) != 1 || srcs[0].Chunks[0].Text != "a" {
		t.Fatalf("极小文件内容异常: %+v", srcs[0].Chunks)
	}
}

// TestFileSizeLimit 超限文件被明确拒绝（错误含上限与已跳过），上限内正常读取。
// 使用可配置的 loadFileSourceLimit 避免在单测中构造 64MB 文件。
func TestFileSizeLimit(t *testing.T) {
	dir := t.TempDir()
	limit := int64(1 << 20)

	okPath := filepath.Join(dir, "ok.txt")
	okData := bytes.Repeat([]byte("a"), int(limit))
	if err := os.WriteFile(okPath, okData, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := loadFileSourceLimit(context.Background(), okPath, limit, nil)
	if err != nil {
		t.Fatalf("上限内文件应可读: %v", err)
	}
	if src.Size != limit {
		t.Fatalf("Size=%d 期望 %d", src.Size, limit)
	}

	bigPath := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(bigPath, append(okData, 'b'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = loadFileSourceLimit(context.Background(), bigPath, limit, nil)
	if err == nil {
		t.Fatal("超限文件应报错")
	}
	if !strings.Contains(err.Error(), "已跳过") || !strings.Contains(err.Error(), "1 MB") {
		t.Fatalf("错误语义应明确包含上限与已跳过: %v", err)
	}
}

// TestSpecialFileRejected 设备/FIFO 等非普通文件拒绝读取（不阻塞、不无限读）。
func TestSpecialFileRejected(t *testing.T) {
	p := os.DevNull
	info, err := os.Stat(p)
	if err != nil || info.Mode().IsRegular() {
		t.Skipf("当前平台 %q 不是可控的特殊文件，跳过", p)
	}
	_, err = loadFileSourceLimit(context.Background(), p, 1<<20, nil)
	if err == nil || !strings.Contains(err.Error(), "不是普通文件") {
		t.Fatalf("特殊文件应被拒绝，实际 err=%v", err)
	}
	if _, err := LoadPath(p); err == nil || !strings.Contains(err.Error(), "不是普通文件") {
		t.Fatalf("LoadPath 特殊文件应被拒绝，实际 err=%v", err)
	}
}

// TestPathTraversalNamesNoWrite 恶意文件名/.. 路径只作为读取目标，不向被扫描目录写盘。
func TestPathTraversalNamesNoWrite(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "..evil_攻击_1.txt"
	target := filepath.Join(dir, name)
	if err := os.WriteFile(target, []byte("手机 13912345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	tricky := dir + sep + "sub" + sep + ".." + sep + name
	chunks, err := LoadPath(tricky)
	if err != nil {
		t.Fatalf("含 .. 的合法路径应可读取: %v", err)
	}
	if len(chunks) == 0 || !strings.Contains(chunks[0].Text, "13912345678") {
		t.Fatalf("内容读取异常: %+v", chunks)
	}
	after, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatalf("扫描不应写盘: before=%d after=%d", len(before), len(after))
	}
}

// TestDirWalkSkipsHiddenAndNonRegular 目录遍历遵守隐藏/node_modules/vendor 跳过规则，
// 不跟随符号链接（平台可创建时验证）。
func TestDirWalkSkipsHiddenAndNonRegular(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("normal.txt", "手机 13912345678")
	mustWrite("nested/z.txt", "手机 13912345679")
	mustWrite(".hidden.txt", "手机 13912345670")
	mustWrite(".hiddendir/a.txt", "手机 13912345671")
	mustWrite("node_modules/x.txt", "手机 13912345672")
	mustWrite("vendor/y.txt", "手机 13912345673")

	if err := os.Symlink(filepath.Join(root, "normal.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Logf("平台不允许创建符号链接，跳过符号链接验证: %v", err)
	}

	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatalf("LoadPathSources: %v", err)
	}
	got := map[string]bool{}
	for _, s := range srcs {
		rel, _ := filepath.Rel(root, s.Path)
		got[filepath.ToSlash(rel)] = true
	}
	want := map[string]bool{"normal.txt": true, "nested/z.txt": true}
	for k := range want {
		if !got[k] {
			t.Errorf("缺少应扫描文件 %s，实际 %v", k, got)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("不应扫描 %s（隐藏/依赖目录/符号链接应跳过）", k)
		}
	}
}

// TestDecompressBombCapped 单条消息体解压超限必须放弃并告警，不 OOM、不产生巨型 chunk。
// 使用较小的可配置上限（等价于 SEC-1/INV-2.3 的边界逻辑）。
func TestDecompressBombCapped(t *testing.T) {
	old := maxDecompressedBytes
	maxDecompressedBytes = 64 << 10
	defer func() { maxDecompressedBytes = old }()

	bomb := secGzip(t, bytes.Repeat([]byte("A"), 1<<20))
	entry := map[string]any{
		"request": map[string]any{"url": "https://example.test/bomb"},
		"response": map[string]any{
			"headers": []map[string]any{{"name": "Content-Encoding", "value": "gzip"}},
			"content": map[string]any{"text": base64.StdEncoding.EncodeToString(bomb), "encoding": "base64"},
		},
	}
	data := secBuildHAR(t, []map[string]any{entry})
	chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "bomb.har", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("仍应保留 URL chunk，实际错误: %v", err)
	}
	for _, c := range chunks {
		if len(c.Text) > 2<<10 {
			t.Fatalf("超限消息体不应进入 chunks: len=%d path=%s", len(c.Text), c.Path)
		}
	}
	if !warnHit(warns, "上限") && !warnHit(warns, "跳过") {
		t.Fatalf("解压超限应显式告警: %v", warns)
	}
}

// TestHARTotalDecodeBudget 多条 entry 累计内容超过总预算时，后续内容跳过并给出
// 一次显式告警；总 chunk 字节有界（SEC-3）。
func TestHARTotalDecodeBudget(t *testing.T) {
	oldTotal := maxTotalDecodedBytes
	maxTotalDecodedBytes = 200 << 10
	defer func() { maxTotalDecodedBytes = oldTotal }()

	body := strings.Repeat("B", 60<<10)
	var entries []map[string]any
	for i := 0; i < 6; i++ {
		entries = append(entries, map[string]any{
			"request": map[string]any{"url": "https://example.test/" + string(rune('a'+i))},
			"response": map[string]any{
				"content": map[string]any{"text": body},
			},
		})
	}
	data := secBuildHAR(t, entries)
	chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "budget.har", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	total := 0
	for _, c := range chunks {
		total += len(c.Text)
	}
	if int64(total) > maxTotalDecodedBytes {
		t.Fatalf("chunk 总量 %d 超过预算 %d", total, maxTotalDecodedBytes)
	}
	if !warnHit(warns, "总内容上限") {
		t.Fatalf("应给出总预算告警: %v", warns)
	}
	// 预算告警只出现一次，不无限刷屏。
	n := 0
	for _, w := range warns {
		if strings.Contains(w, "总内容上限") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("总预算告警应仅出现一次，实际 %d 次: %v", n, warns)
	}
}

// TestDirectoryBudget 目录扫描原始文件总字节预算（SEC-4）：超限明确报错，
// 不静默读入无界总量。通过缩小预算变量验证边界逻辑。
func TestDirectoryBudget(t *testing.T) {
	old := maxDirRawBytes
	maxDirRawBytes = 2048
	defer func() { maxDirRawBytes = old }()

	dir := t.TempDir()
	// 两个文件刚好 2048 字节（预算内），第三个 1 字节触发超限。
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), bytes.Repeat([]byte("a"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), bytes.Repeat([]byte("b"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSources(dir)
	if err != nil {
		t.Fatalf("预算内目录应成功: %v", err)
	}
	if len(srcs) != 2 {
		t.Fatalf("应读取 2 个文件，实际 %d", len(srcs))
	}
	if err := os.WriteFile(filepath.Join(dir, "c.txt"), []byte("c"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadPathSources(dir)
	if err == nil || !strings.Contains(err.Error(), "总大小超过上限") {
		t.Fatalf("目录超预算应明确报错，实际 err=%v", err)
	}
}

// TestMissingAndUnreadable 不存在路径明确报错；目录中跳过不可读/二进制文件不失败。
func TestMissingAndUnreadable(t *testing.T) {
	if _, err := LoadPath(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("不存在文件应返回错误")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bin.dat"), []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSources(dir)
	if err != nil {
		t.Fatalf("目录含二进制文件不应整体失败: %v", err)
	}
	if len(srcs) != 1 || len(srcs[0].Chunks) != 0 {
		t.Fatalf("二进制文件应为 0 chunk: %+v", srcs)
	}
}

type secZeroReader struct{ remaining int64 }

func (z *secZeroReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	for i := range p {
		p[i] = 'a'
	}
	z.remaining -= int64(len(p))
	return len(p), nil
}

// TestBoundedReadStdin 标准输入有界读取（SEC-4）：超限明确拒绝，正常输入原样返回。
func TestBoundedReadStdin(t *testing.T) {
	got, err := ReadStdinLimited(strings.NewReader("hello"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("正常 stdin 读取失败: %q err=%v", got, err)
	}
	_, err = ReadStdinLimited(&secZeroReader{remaining: maxFileSize + 1})
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超限 stdin 应返回明确错误，实际 err=%v", err)
	}
}

// TestCapReaderStopsAtLimit 有界读取器：读到上限后多读 1 字节确认超限并返回错误；
// 恰好等于上限不报错。
func TestCapReaderStopsAtLimit(t *testing.T) {
	cr := &capReader{r: bytes.NewReader(make([]byte, 4096)), remaining: 1024, limit: 1024}
	data, err := io.ReadAll(cr)
	if !errors.Is(err, errFileTooLarge) {
		t.Fatalf("超限应返回 errFileTooLarge，实际 %v", err)
	}
	if len(data) != 1024 || cr.used != 1024 {
		t.Fatalf("已读数据应有界: len=%d used=%d", len(data), cr.used)
	}

	cr2 := &capReader{r: bytes.NewReader(make([]byte, 1024)), remaining: 1024, limit: 1024}
	data2, err := io.ReadAll(cr2)
	if err != nil {
		t.Fatalf("恰好等于上限不应报错: %v", err)
	}
	if len(data2) != 1024 {
		t.Fatalf("应读完 1024 字节，实际 %d", len(data2))
	}
}
