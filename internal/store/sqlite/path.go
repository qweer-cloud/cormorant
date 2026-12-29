package sqlite

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// validatePath 拒绝不可见/危险的数据库路径：为空、控制字符、?/#
// （Windows 文件名本就非法 ?，# 虽合法但为避免 DSN 歧义历史口径保留拒绝）、
// Windows 备用数据流冒号与尾随点/空格（别名绕过）。
// 百分号与空格等合法字符经 DSN URL 转义正确处理（C-09）。
func validatePath(path string) error {
	if path == "" {
		return fmt.Errorf("sqlite: 数据库路径必填")
	}
	for _, r := range path {
		if r == '?' || r == '#' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("sqlite: 数据库路径包含非法字符 %q（不允许 ?、# 或控制字符）", r)
		}
	}
	if runtime.GOOS == "windows" {
		base := filepath.Base(path)
		if strings.Contains(base, ":") {
			return fmt.Errorf("sqlite: 数据库文件名包含非法字符 ':'（备用数据流）")
		}
		if strings.HasSuffix(base, ".") || strings.HasSuffix(base, " ") {
			return fmt.Errorf("sqlite: 数据库文件名不得以点或空格结尾")
		}
	}
	return nil
}

// canonicalDBPath 把数据库路径规范化为最终真实路径，使同一库经
// 符号链接父目录、junction、subst、8.3 短名、大小写别名打开时
// 得到同一路径（租约锁与权限收紧随之收敛，防别名绕过）。
// 最终分量本身是符号链接/重解析点时拒绝（不跟随写穿，C-10）；
// 父目录不存在时先创建（0700）再规范化（writable=true），
// 只读打开不创建任何目录/文件。
func canonicalDBPath(path string, writable bool) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("sqlite: 规范化数据库路径失败: %w", err)
	}
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if writable {
		if err := ensureParentDir(dir); err != nil {
			return "", err
		}
	}
	// 父目录规范化（解链接/junction/subst/8.3）。
	if resolved, err := resolveDirPath(dir); err == nil {
		dir = resolved
	} else if writable {
		return "", fmt.Errorf("sqlite: 规范化数据库目录失败: %w", err)
	}
	full := filepath.Join(dir, base)
	if fi, err := os.Lstat(full); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("sqlite: 数据库路径是符号链接，拒绝跟随（请使用真实路径）")
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("sqlite: 数据库路径不是普通文件")
		}
		// 已存在文件：以最终路径为准（Windows 大小写/8.3 收敛）。
		if resolved, err := resolveFilePath(full); err == nil && resolved != "" {
			full = resolved
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("sqlite: 访问数据库失败: %w", mapErr(err))
	}
	return full, nil
}

// ensureParentDir 创建缺失的父目录链（0700）。已存在的父目录不改权限
// （可能是用户指定目录，擅自 chmod 0700 会破坏其共享语义；库文件本身
// 恒收紧，见 harden 实现）。
func ensureParentDir(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			// 父目录链接：由 resolveDirPath 解析到真实目录，不在此拒绝。
			return nil
		}
		if !fi.IsDir() {
			return fmt.Errorf("sqlite: 数据库父路径不是目录")
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("sqlite: 创建数据库目录失败: %w", err)
	}
	return nil
}

// dsn 构造 modernc 驱动 DSN：路径经 URL 转义（%XX、空格、UNC 均正确，
// C-09），每连接 PRAGMA：busy_timeout、foreign_keys、secure_delete=ON
// （删除覆写，C-03）。journal_mode 只在 init 设置（库级持久）。
func dsn(path string) string {
	return buildDSN(path, false)
}

func readOnlyDSN(path string) string {
	return buildDSN(path, true)
}

func buildDSN(path string, readOnly bool) string {
	u := url.URL{Scheme: "file"}
	slash := filepath.ToSlash(path)
	if strings.HasPrefix(slash, "//") {
		// UNC：\\server\share\x.db -> file://server/share/x.db
		rest := strings.TrimPrefix(slash, "//")
		host, tail, _ := strings.Cut(rest, "/")
		u.Host = host
		u.Path = "/" + tail
	} else if len(slash) >= 2 && slash[1] == ':' {
		// Windows 盘符：C:/a/b.db -> file:///C:/a/b.db
		u.Path = "/" + slash
	} else {
		u.Path = slash
	}
	q := url.Values{}
	if readOnly {
		q.Set("mode", "ro")
	}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "secure_delete(ON)")
	if readOnly {
		q.Add("_pragma", "query_only(1)")
	}
	u.RawQuery = q.Encode()
	return u.String()
}
