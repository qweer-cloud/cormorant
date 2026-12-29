package atomicfile_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cormorant/internal/atomicfile"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestWriteFileNewAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out.txt")

	if err := atomicfile.WriteFile(p, func(w io.Writer) error {
		_, err := io.WriteString(w, "first")
		return err
	}); err != nil {
		t.Fatalf("新建写入失败: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "first" {
		t.Fatalf("内容错误: %q err=%v", b, err)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "out.txt" {
		t.Fatalf("不得残留临时文件: %v", names)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("POSIX 导出文件权限应为 0600，实际 %o", perm)
		}
	}

	// 覆盖既有文件：放宽权限后仍应收紧为 0600。
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.WriteFile(p, func(w io.Writer) error {
		_, err := io.WriteString(w, "second")
		return err
	}); err != nil {
		t.Fatalf("覆盖写入失败: %v", err)
	}
	b, err = os.ReadFile(p)
	if err != nil || string(b) != "second" {
		t.Fatalf("覆盖内容错误: %q err=%v", b, err)
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Fatalf("覆盖后不得残留临时文件: %v", names)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("覆盖后权限应为 0600，实际 %o", perm)
		}
	}
}

// TestWriteFileCallbackFailureKeepsTarget 写入回调失败：不创建目标（新建）/
// 保留旧文件（覆盖），且清理临时文件。
func TestWriteFileCallbackFailureKeepsTarget(t *testing.T) {
	dir := t.TempDir()
	boom := errors.New("boom-write")

	// 目标不存在：失败后不创建空文件或半成品。
	newPath := filepath.Join(dir, "new.txt")
	err := atomicfile.WriteFile(newPath, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回写回调错误，实际 %v", err)
	}
	if _, statErr := os.Lstat(newPath); !os.IsNotExist(statErr) {
		t.Fatalf("写失败不得创建目标文件: %v", statErr)
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Fatalf("写失败不得残留临时文件: %v", names)
	}

	// 目标已存在：失败后内容与权限保持原样。
	oldPath := filepath.Join(dir, "old.txt")
	if err := os.WriteFile(oldPath, []byte("sentinel-old"), 0o640); err != nil {
		t.Fatal(err)
	}
	err = atomicfile.WriteFile(oldPath, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial-overwrite")
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回写回调错误，实际 %v", err)
	}
	b, rerr := os.ReadFile(oldPath)
	if rerr != nil || string(b) != "sentinel-old" {
		t.Fatalf("失败后旧文件应保留: %q err=%v", b, rerr)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "old.txt" {
		t.Fatalf("失败后不得残留临时文件: %v", names)
	}
}

// TestWriteFileRejectsUnsafeTarget 目标为目录/符号链接时拒绝替换，不跟随链接、
// 不改写目标且不残留临时文件。
func TestWriteFileRejectsUnsafeTarget(t *testing.T) {
	dir := t.TempDir()

	// 目录目标。
	dirTarget := filepath.Join(dir, "outdir")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	err := atomicfile.WriteFile(dirTarget, func(w io.Writer) error {
		_, err := io.WriteString(w, "x")
		return err
	})
	if !errors.Is(err, atomicfile.ErrUnsafeTarget) {
		t.Fatalf("目录目标应 ErrUnsafeTarget，实际 %v", err)
	}
	fi, serr := os.Stat(dirTarget)
	if serr != nil || !fi.IsDir() {
		t.Fatalf("目录目标应保持原样: fi=%v err=%v", fi, serr)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "outdir" {
		t.Fatalf("目录目标失败不得残留临时文件: %v", names)
	}

	// 符号链接目标（Windows 无权限时跳过）。
	realPath := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realPath, []byte("real-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("当前环境无法创建符号链接: %v", err)
	}
	err = atomicfile.WriteFile(linkPath, func(w io.Writer) error {
		_, err := io.WriteString(w, "through-link")
		return err
	})
	if !errors.Is(err, atomicfile.ErrUnsafeTarget) {
		t.Fatalf("符号链接目标应 ErrUnsafeTarget，实际 %v", err)
	}
	li, lerr := os.Lstat(linkPath)
	if lerr != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("符号链接目标应保持为链接: fi=%v err=%v", li, lerr)
	}
	b, rerr := os.ReadFile(realPath)
	if rerr != nil || string(b) != "real-sentinel" {
		t.Fatalf("不得经链接改写目标文件: %q err=%v", b, rerr)
	}
	for _, n := range dirNames(t, dir) {
		if strings.Contains(n, ".tmp.") {
			t.Fatalf("拒绝目标后残留临时文件: %v", n)
		}
	}
}

func TestWriteFileInvalidArgs(t *testing.T) {
	if err := atomicfile.WriteFile("", func(w io.Writer) error { return nil }); err == nil {
		t.Fatal("空路径应失败")
	}
	if err := atomicfile.WriteFile(filepath.Join(t.TempDir(), "x"), nil); err == nil {
		t.Fatal("nil write 回调应失败")
	}
	if err := atomicfile.WriteFileWithOpen(filepath.Join(t.TempDir(), "x"), nil, func(w io.Writer) error { return nil }); err == nil {
		t.Fatal("nil openTemp 应失败")
	}
}

// TestWriteFileWithOpenExclusive 调用方以 O_EXCL + 0600 创建同目录临时文件：
// 回调拿到同目录路径，写入成功后目标文件权限 0600；创建失败直接返回错误且无残留。
func TestWriteFileWithOpenExclusive(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.txt")
	var seenTmp string
	err := atomicfile.WriteFileWithOpen(out, func(p string) (*os.File, error) {
		seenTmp = p
		return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}, func(w io.Writer) error {
		_, err := io.WriteString(w, "atomic-content")
		return err
	})
	if err != nil {
		t.Fatalf("WriteFileWithOpen: %v", err)
	}
	if filepath.Dir(seenTmp) != dir || !strings.Contains(filepath.Base(seenTmp), ".tmp.") {
		t.Fatalf("临时文件应位于目标同目录且带 .tmp. 标记: %q", seenTmp)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "atomic-content" {
		t.Fatalf("内容错误: %q err=%v", b, err)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "report.txt" {
		t.Fatalf("不得残留临时文件: %v", names)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("权限应为 0600，实际 %o", perm)
		}
	}

	// 创建函数失败：返回错误、不创建目标、无残留。
	openErr := errors.New("open-denied")
	badOut := filepath.Join(dir, "bad.txt")
	err = atomicfile.WriteFileWithOpen(badOut, func(p string) (*os.File, error) {
		return nil, openErr
	}, func(w io.Writer) error { return nil })
	if !errors.Is(err, openErr) {
		t.Fatalf("应返回 openTemp 错误，实际 %v", err)
	}
	if _, statErr := os.Lstat(badOut); !os.IsNotExist(statErr) {
		t.Fatalf("创建失败不得产生目标文件: %v", statErr)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "report.txt" {
		t.Fatalf("创建失败后不得残留临时文件: %v", names)
	}
}
