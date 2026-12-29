package input

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDirEntry 供 WalkDir 错误注入测试使用（云端以 root 运行，chmod 000 不产生权限错误）。
type fakeDirEntry struct {
	name string
	dir  bool
	info fs.FileInfo
}

func (e fakeDirEntry) Name() string { return e.name }
func (e fakeDirEntry) IsDir() bool  { return e.dir }
func (e fakeDirEntry) Type() fs.FileMode {
	if e.dir {
		return fs.ModeDir
	}
	return 0
}
func (e fakeDirEntry) Info() (fs.FileInfo, error) { return e.info, nil }

type fakeFileInfo struct {
	name string
	dir  bool
}

func (i fakeFileInfo) Name() string { return i.name }
func (i fakeFileInfo) Size() int64  { return 0 }
func (i fakeFileInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (i fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (i fakeFileInfo) IsDir() bool        { return i.dir }
func (i fakeFileInfo) Sys() any           { return nil }

// 不可读子目录（遍历最前）不得毁掉整批扫描：告警+跳过，其余好文件照常。
func TestFinishingUnreadableSubdirSkippedWithWarning(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "good.txt")
	if err := os.WriteFile(good, []byte("password=GoodSecret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := walkDirFn
	defer func() { walkDirFn = orig }()
	walkDirFn = func(r string, fn fs.WalkDirFunc) error {
		if err := fn(r, fakeDirEntry{name: filepath.Base(r), dir: true, info: fakeFileInfo{name: filepath.Base(r), dir: true}}, nil); err != nil {
			return err
		}
		// 不可读子目录排在好文件之前（旧行为在此直接 return err 整批丢失）。
		sub := filepath.Join(r, "aaa-noaccess")
		if err := fn(sub, fakeDirEntry{name: "aaa-noaccess", dir: true, info: fakeFileInfo{name: "aaa-noaccess", dir: true}}, fs.ErrPermission); err != nil {
			if err == fs.SkipDir {
				// 允许以 SkipDir 表达跳过该子目录
			} else {
				return err
			}
		}
		st, err := os.Stat(good)
		if err != nil {
			return err
		}
		return fn(good, fakeDirEntry{name: "good.txt", info: st}, nil)
	}
	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatalf("不可读子目录不应使整批失败: %v", err)
	}
	var texts, warns string
	for _, s := range srcs {
		for _, ch := range s.Chunks {
			texts += ch.Text
		}
		warns += strings.Join(s.Warnings, "\n") + "\n"
	}
	if !strings.Contains(texts, "GoodSecret123") {
		t.Fatalf("好文件结果丢失: srcs=%+v", srcs)
	}
	if !strings.Contains(warns, "aaa-noaccess") {
		t.Fatalf("不可读子目录应有可见告警, warns=%q", warns)
	}
}

// 目录内符号链接跳过必须有警告，不得静默漏扫。
func TestFinishingSymlinkSkipWarns(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(target, []byte("password=LinkSecret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("无法创建符号链接: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("无法创建目录符号链接: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "good.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatal(err)
	}
	var warns, texts string
	for _, s := range srcs {
		warns += strings.Join(s.Warnings, "\n") + "\n"
		for _, ch := range s.Chunks {
			texts += ch.Text
		}
	}
	if strings.Contains(texts, "LinkSecret123") {
		t.Fatal("目录内符号链接不应被跟随扫描（越界）")
	}
	if !strings.Contains(warns, "link.txt") || !strings.Contains(warns, "linkdir") {
		t.Fatalf("符号链接跳过应逐项告警, warns=%q", warns)
	}
}

// 高价值隐藏位置（.github/.aws/.npmrc）纳入扫描，其余隐藏项仍跳过并告警。
func TestFinishingHiddenHighValueLocationsScanned(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".github/workflows/ci.yml", "token: ghSecret123456\n")
	write(".aws/credentials", "aws_secret_access_key = AwsSecret123456\n")
	write(".npmrc", "//registry.npmjs.org/:_authToken=NpmSecret123456\n")
	write(".hidden-secret.txt", "password=HiddenSecret123\n")
	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatal(err)
	}
	var texts string
	for _, s := range srcs {
		for _, ch := range s.Chunks {
			texts += ch.Text
		}
	}
	for _, want := range []string{"ghSecret123456", "AwsSecret123456", "NpmSecret123456"} {
		if !strings.Contains(texts, want) {
			t.Errorf("高价值隐藏位置未扫描: %s texts=%q", want, texts)
		}
	}
	if strings.Contains(texts, "HiddenSecret123") {
		t.Error("普通隐藏文件仍应跳过")
	}
}

// 文件数上限：超限告警并保留已收集部分，不整批失败。
func TestFinishingDirFileCountLimitWarnsAndKeepsPartial(t *testing.T) {
	orig := maxFilesPerDir
	maxFilesPerDir = 3
	defer func() { maxFilesPerDir = orig }()
	root := t.TempDir()
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%d.txt", i)), []byte(fmt.Sprintf("content-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatalf("超文件数上限不应整批失败: %v", err)
	}
	chunks := 0
	var warns string
	for _, s := range srcs {
		chunks += len(s.Chunks)
		warns += strings.Join(s.Warnings, "\n")
	}
	if chunks != 3 {
		t.Fatalf("应只保留上限内 3 个文件, chunks=%d", chunks)
	}
	if !strings.Contains(warns, "文件数") || !strings.Contains(warns, "上限") {
		t.Fatalf("超限应有明确告警, warns=%q", warns)
	}
}

// HAR entry 数与 chunk 数上限：超限告警、保留上限内部分。
func TestFinishingHAREntryAndChunkLimits(t *testing.T) {
	buildHAR := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"log":{"entries":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"request":{"method":"GET","url":"https://x.test/%d?password=EntrySecret%d","headers":[]},"response":{"status":200,"headers":[],"content":{"text":""}}}`, i, i)
		}
		b.WriteString(`]}}`)
		return b.String()
	}
	t.Run("entry limit", func(t *testing.T) {
		orig := maxHAREntries
		maxHAREntries = 2
		defer func() { maxHAREntries = orig }()
		chunks, warns, err := ParseHARReaderWarn("x.har", strings.NewReader(buildHAR(5)))
		if err != nil {
			t.Fatal(err)
		}
		joined := ""
		for _, ch := range chunks {
			joined += ch.Text
		}
		if !strings.Contains(joined, "EntrySecret0") || strings.Contains(joined, "EntrySecret4") {
			t.Fatalf("entry 上限截断不正确: %q", joined)
		}
		if !strings.Contains(strings.Join(warns, "\n"), "entry") {
			t.Fatalf("entry 超限应告警: %v", warns)
		}
	})
	t.Run("chunk limit", func(t *testing.T) {
		orig := maxChunksPerParse
		maxChunksPerParse = 2
		defer func() { maxChunksPerParse = orig }()
		chunks, warns, err := ParseHARReaderWarn("x.har", strings.NewReader(buildHAR(5)))
		if err != nil {
			t.Fatal(err)
		}
		if len(chunks) != 2 {
			t.Fatalf("chunk 上限应保留 2 个, got %d", len(chunks))
		}
		if !strings.Contains(strings.Join(warns, "\n"), "chunk") {
			t.Fatalf("chunk 超限应告警: %v", warns)
		}
	})
}

// 解码预算为 0 不得回退到 64MB 默认：非空内容应被跳过/拒绝。
func TestFinishingDecodeLimitZeroNoFallback(t *testing.T) {
	out, skip, warns, limited, err := decodeContentBudget(context.Background(), []byte("hello-secret"), "", 0)
	if err == nil && !skip && len(out) > 0 {
		t.Fatalf("limit=0 不应回退默认放行: out=%q skip=%v warns=%v limited=%v", out, skip, warns, limited)
	}
	if !limited && err == nil {
		t.Fatalf("limit=0 应标记 limited 或返回错误: skip=%v warns=%v", skip, warns)
	}
	// gzip 内容同样不得在 0 预算下解出
	gz := gzipBytesT(t, []byte("hello-secret"))
	out, skip, _, limited, err = decodeContentBudget(context.Background(), gz, "gzip", 0)
	if err == nil && !skip && len(out) > 0 {
		t.Fatalf("gzip limit=0 不应解出内容: out=%q", out)
	}
	if !limited && err == nil {
		t.Fatal("gzip limit=0 应标记 limited 或返回错误")
	}
}

// HAR response.redirectURL 必须建模扫描。
func TestFinishingHARRedirectURLScanned(t *testing.T) {
	har := `{"log":{"entries":[{"request":{"method":"GET","url":"https://x.test/login","headers":[]},"response":{"status":302,"redirectURL":"https://x.test/cb?password=RedirectSecret123","headers":[],"content":{"text":""}}}]}}`
	chunks, _, err := ParseHARReaderWarn("x.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ch := range chunks {
		if strings.Contains(ch.Text, "RedirectSecret123") {
			found = true
			if ch.Path != "entries[0].response.redirect_url" {
				t.Errorf("redirectURL chunk 路径不正确: %q", ch.Path)
			}
		}
	}
	if !found {
		t.Fatalf("redirectURL 未扫描: %+v", chunks)
	}
}
