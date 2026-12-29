package sqlite_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cormorant/internal/store/sqlite"
)

// TestSQLiteRejectsDSNSpecialPath 数据库路径不得注入 DSN 参数或包含控制字符
// （SEC-7）：? / # / 控制字符一律明确报错且不创建文件。
func TestSQLiteRejectsDSNSpecialPath(t *testing.T) {
	dir := t.TempDir()
	cases := []string{
		filepath.Join(dir, "a?mode=ro.db"),
		filepath.Join(dir, "a#frag.db"),
		filepath.Join(dir, "a\nname.db"),
		filepath.Join(dir, "a\x00name.db"),
		filepath.Join(dir, "a\x1bname.db"),
		"",
	}
	for _, p := range cases {
		st, err := sqlite.Open(p)
		if err == nil {
			_ = st.Close()
			t.Errorf("路径 %q 应被拒绝", p)
			continue
		}
		if st != nil {
			t.Errorf("路径 %q 出错时不应返回 Store", p)
		}
		if p == "" {
			if !strings.Contains(err.Error(), "必填") {
				t.Errorf("空路径错误信息不明确: %v", err)
			}
			continue
		}
		if !strings.Contains(err.Error(), "非法字符") {
			t.Errorf("路径 %q 错误信息应说明非法字符: %v", p, err)
		}
		if _, serr := os.Stat(p); serr == nil {
			t.Errorf("路径 %q 被拒绝后不应创建文件", p)
		}
	}

	ok := filepath.Join(dir, "ok.db")
	st, err := sqlite.Open(ok)
	if err != nil {
		t.Fatalf("正常路径应可打开: %v", err)
	}
	if st.Path() != ok {
		t.Errorf("Path()=%q 期望 %q", st.Path(), ok)
	}
	_ = st.Close()
}

// TestSQLiteDBFilePermissions POSIX 下数据库文件最小权限 0600（含已存在的宽松
// 权限文件被收紧）。Windows 由目录继承 ACL 控制，平台限制登记为 SEC-12。
func TestSQLiteDBFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACL 由目录继承控制（SEC-12 平台限制），POSIX 权限测试跳过")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "perm.db")

	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	check0600 := func(p string) {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			return
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s 权限=%o，期望 600", p, perm)
		}
	}
	check0600(path)
	check0600(path + "-wal")
	check0600(path + "-shm")

	// 已存在且权限宽松的文件在 Open 后应收紧。
	loose := filepath.Join(dir, "loose.db")
	if err := os.WriteFile(loose, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := sqlite.Open(loose)
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()
	check0600(loose)
}
