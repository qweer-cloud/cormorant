package atomicfile_test

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"cormorant/internal/atomicfile"
)

// C-18：回调拿到的 Writer 不能断言回 *os.File。
func TestWriterNotFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.txt")
	err := atomicfile.WriteFile(p, func(w io.Writer) error {
		if _, ok := w.(*os.File); ok {
			t.Error("回调 Writer 不得是 *os.File")
		}
		_, err := io.WriteString(w, "x")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// C-18：openTemp 接缝返回异路径文件应拒绝且不删除该文件。
func TestOpenTempSeamRejected(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other.txt")
	if err := os.WriteFile(other, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "out.txt")
	err := atomicfile.WriteFileWithOpen(target,
		func(path string) (*os.File, error) {
			return os.OpenFile(other, os.O_RDWR, 0o600)
		},
		func(w io.Writer) error { _, err := io.WriteString(w, "x"); return err })
	if err == nil {
		t.Fatal("异路径 openTemp 应拒绝")
	}
	b, rerr := os.ReadFile(other)
	if rerr != nil || string(b) != "keep" {
		t.Fatalf("异路径文件被动过: %q %v", b, rerr)
	}
}

// C-06/C-10：符号链接/只读/硬链接目标拒绝。
func TestTargetGuards(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 属性/DACL 实机验证")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(real, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(real, link); err == nil {
		if err := atomicfile.WriteFile(link, func(w io.Writer) error {
			_, err := io.WriteString(w, "new")
			return err
		}); err == nil {
			t.Error("符号链接目标应拒绝")
		}
	}
	hard := filepath.Join(dir, "hard.txt")
	if err := os.Link(real, hard); err == nil {
		if err := atomicfile.WriteFile(real, func(w io.Writer) error {
			_, err := io.WriteString(w, "new")
			return err
		}); err == nil {
			t.Error("硬链接目标应拒绝（防别名同步改写）")
		}
		_ = os.Remove(hard)
	}
	ro := filepath.Join(dir, "ro.txt")
	if err := os.WriteFile(ro, []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := atomicfile.WriteFile(ro, func(w io.Writer) error {
			_, err := io.WriteString(w, "new")
			return err
		}); err == nil {
			t.Error("只读目标应拒绝")
		}
	}
}

// C-18：SweepStaleTemps 只清本包命名残留。
func TestSweepStaleTemps(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "report.html.tmp.0123456789abcdef01234567")
	keep := filepath.Join(dir, "report.html")
	otherTmp := filepath.Join(dir, "unrelated.tmp.0123")
	for _, p := range []string{stale, keep, otherTmp} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	n, err := atomicfile.SweepStaleTemps(dir, time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("Sweep n=%d err=%v", n, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("残留 tmp 未清扫")
	}
	for _, p := range []string{keep, otherTmp} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s 不应被清扫", filepath.Base(p))
		}
	}
}
