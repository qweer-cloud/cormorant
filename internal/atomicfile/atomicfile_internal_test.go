package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 说明：以下失败注入测试在 Windows/Linux 上验证「错误返回、旧目标内容不变、临时文件清理」
// 这一有限保证；不验证也不主张 Windows MoveFileExW 保留旧目标 ACL/ADS/属性等价语义
// （实际边界见 replace_windows.go 与包文档）。

func internalDirNames(t *testing.T, dir string) []string {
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

func prepareExistingTarget(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(p, []byte("old-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertOldTargetIntactAndNoTemp(t *testing.T, dir, target string) {
	t.Helper()
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "old-sentinel" {
		t.Fatalf("失败后旧目标内容应保持不变: %q err=%v", b, err)
	}
	names := internalDirNames(t, dir)
	if len(names) != 1 || names[0] != filepath.Base(target) {
		t.Fatalf("失败后不得残留临时文件: %v", names)
	}
}

// TestWriteOpsSyncFailure Sync 失败：返回包装错误、旧目标保持原样、临时文件清理，
// 且不把已写入临时文件的内容回退为 O_TRUNC 直写目标。
func TestWriteOpsSyncFailure(t *testing.T) {
	dir := t.TempDir()
	target := prepareExistingTarget(t, dir)
	boom := errors.New("boom-sync")

	err := writeFileWithOps(target, defaultOpenTemp, func(w io.Writer) error {
		_, werr := io.WriteString(w, "new-content")
		return werr
	}, fileOps{
		syncFile: func(f *os.File) error { return boom },
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回 Sync 注入错误，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "同步临时文件失败") {
		t.Fatalf("错误信息应标明同步失败: %v", err)
	}
	assertOldTargetIntactAndNoTemp(t, dir, target)
}

// TestWriteOpsCloseFailure Close 失败：返回包装错误、旧目标保持原样、临时文件清理。
// 注入的 close 先真实关闭句柄再返回错误，保证跨平台（尤其 Windows）可删除临时文件。
func TestWriteOpsCloseFailure(t *testing.T) {
	dir := t.TempDir()
	target := prepareExistingTarget(t, dir)
	boom := errors.New("boom-close")

	err := writeFileWithOps(target, defaultOpenTemp, func(w io.Writer) error {
		_, werr := io.WriteString(w, "new-content")
		return werr
	}, fileOps{
		closeFile: func(f *os.File) error {
			cerr := f.Close()
			if cerr != nil {
				return cerr
			}
			return boom
		},
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回 Close 注入错误，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "关闭临时文件失败") {
		t.Fatalf("错误信息应标明关闭失败: %v", err)
	}
	assertOldTargetIntactAndNoTemp(t, dir, target)
}

// TestWriteOpsReplaceFailure 既有目标替换失败：返回包装错误、旧目标保持原样
// （禁止回退 O_TRUNC 直写）、临时文件清理。
func TestWriteOpsReplaceFailure(t *testing.T) {
	dir := t.TempDir()
	target := prepareExistingTarget(t, dir)
	boom := errors.New("boom-replace")

	err := writeFileWithOps(target, defaultOpenTemp, func(w io.Writer) error {
		_, werr := io.WriteString(w, "new-content")
		return werr
	}, fileOps{
		replace: func(target, replacement string) error { return boom },
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回替换注入错误，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "替换目标失败") {
		t.Fatalf("错误信息应标明替换失败: %v", err)
	}
	assertOldTargetIntactAndNoTemp(t, dir, target)

	// 确认临时内容未被直写/截断到目标文件。
	if b, rerr := os.ReadFile(target); rerr != nil || strings.Contains(string(b), "new-content") {
		t.Fatalf("替换失败不得把新内容写入目标: %q err=%v", b, rerr)
	}
}

// TestWriteOpsRenameFailureNoTarget 目标不存在时 rename 失败：不创建目标、清理临时文件。
func TestWriteOpsRenameFailureNoTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "new.txt")
	boom := errors.New("boom-rename")

	err := writeFileWithOps(target, defaultOpenTemp, func(w io.Writer) error {
		_, werr := io.WriteString(w, "new-content")
		return werr
	}, fileOps{
		rename: func(oldpath, newpath string) error { return boom },
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应返回 rename 注入错误，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "替换目标失败") {
		t.Fatalf("错误信息应标明替换失败: %v", err)
	}
	if _, statErr := os.Lstat(target); !os.IsNotExist(statErr) {
		t.Fatalf("rename 失败不得创建目标: %v", statErr)
	}
	if names := internalDirNames(t, dir); len(names) != 0 {
		t.Fatalf("rename 失败不得残留临时文件: %v", names)
	}
}
