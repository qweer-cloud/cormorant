package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/cli"
)

// TestCLIExportRefusesDirectoryTarget 目标为目录：导出失败、目录保持原样、
// 不残留临时文件（不得 O_TRUNC 直写目标）。
func TestCLIExportRefusesDirectoryTarget(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "outdir")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "--format", "json", "-o", outDir}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("目录目标应失败 code=1，实际 %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "写入输出文件失败") {
		t.Fatalf("错误信息应明确写入失败: %s", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("文件导出失败不应写 stdout: %s", out.String())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "outdir" {
		t.Fatalf("失败后不得残留临时文件或新文件: %v", ents)
	}
	fi, err := os.Stat(outDir)
	if err != nil || !fi.IsDir() {
		t.Fatalf("目录目标应保持原样: fi=%v err=%v", fi, err)
	}
}

// TestCLIExportRefusesSymlinkAndPreservesTarget 目标为符号链接：拒绝替换，
// 链接指向的原文件内容保持不变，不把明文写入链接目标。
func TestCLIExportRefusesSymlinkAndPreservesTarget(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realPath, []byte("sentinel-real"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("当前环境无法创建符号链接: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "--format", "json", "-o", linkPath}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("符号链接目标应失败 code=1，实际 %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "写入输出文件失败") {
		t.Fatalf("错误信息应明确写入失败: %s", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("失败不应写 stdout: %s", out.String())
	}
	b, err := os.ReadFile(realPath)
	if err != nil || string(b) != "sentinel-real" {
		t.Fatalf("不得改写链接目标文件: %q err=%v", b, err)
	}
	li, err := os.Lstat(linkPath)
	if err != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("符号链接应保持为链接: fi=%v err=%v", li, err)
	}
	for _, n := range dirEntryNames(t, dir) {
		if strings.Contains(n, ".tmp.") {
			t.Fatalf("失败后残留临时文件: %s", n)
		}
	}
}

// TestCLIExportLeavesNoTempFilesOnSuccess 正常导出：仅保留目标文件，不残留同目录临时文件。
func TestCLIExportLeavesNoTempFilesOnSuccess(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "--format", "json", "-o", outPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("正常导出失败 code=%d stderr=%s", code, errBuf.String())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "report.json" {
		t.Fatalf("导出后目录应仅含目标文件: %v", filepathNames(ents))
	}
	b, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(b), `"findings"`) {
		t.Fatalf("导出内容异常: len=%d err=%v", len(b), err)
	}
}

func dirEntryNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return filepathNames(ents)
}

func filepathNames(ents []os.DirEntry) []string {
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}
