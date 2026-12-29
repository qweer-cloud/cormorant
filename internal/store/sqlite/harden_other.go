//go:build !windows

package sqlite

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// dbSidecarPaths 主库及旁路文件（WAL/SHM/租约锁）。
func dbSidecarPaths(path string) []string {
	return []string{path, path + "-wal", path + "-shm", writerLeaseLockPath(path)}
}

func resolveDirPath(dir string) (string, error) {
	return filepath.EvalSymlinks(dir)
}

func resolveFilePath(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

// prepareDBFiles 在打开 SQLite 前预创建主库/WAL/SHM/锁文件并收紧 0600，
// 关闭 WAL/SHM 以 umask 默认权限创建的窗口（C-01）。已存在文件修复权限；
// 符号链接拒绝跟随（O_NOFOLLOW + Lstat，C-10）。预创建的空 WAL/SHM
// 由 SQLite 正常接管（零长 WAL 视为空，SHM 自动重建）。
func prepareDBFiles(path string) error {
	for _, p := range dbSidecarPaths(path) {
		if err := ensurePrivateFilePOSIX(p); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateFilePOSIX(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("sqlite: %s 不是普通文件，拒绝跟随", filepath.Base(path))
		}
		// 显式只读（无任何写权限位，如 chmod 444）：读写打开必须明确
		// 失败，不得静默改回可写后迁移。按权限位判定而非试写，
		// 避免 root 的 CAP_DAC_OVERRIDE 绕过用户只读意图。
		if fi.Mode().Perm()&0o222 == 0 {
			return fmt.Errorf("sqlite: %s 为只读文件（readonly），读写打开拒绝；历史查询请用只读打开", filepath.Base(path))
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("sqlite: 访问数据库文件失败: %w", err)
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("sqlite: 打开数据库文件失败（只读/readonly 或无权限）: %w", mapErr(err))
	}
	f := os.NewFile(uintptr(fd), path)
	// 只收紧不放宽：去除 group/other 位，绝不给只读文件添加写权限
	// （用户显式 chmod 444 的库应明确失败，而非被静默改回可写迁移）。
	if st, err := f.Stat(); err == nil && st.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(st.Mode().Perm() & 0o600); err != nil {
			_ = f.Close()
			return fmt.Errorf("sqlite: 设置数据库文件权限失败: %w", err)
		}
	} else if err != nil {
		_ = f.Close()
		return fmt.Errorf("sqlite: 检查数据库文件权限失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sqlite: 关闭数据库文件失败: %w", mapErr(err))
	}
	return nil
}

// hardenDBFiles init 后复检/修复主库与旁路文件权限，错误不吞（C-01）。
// WAL/SHM 可能已被 checkpoint 删除：不存在时跳过（下次创建由
// prepareDBFiles 与 SQLite 继承主库权限共同保证，见测试）。
func hardenDBFiles(path string) error {
	for _, p := range dbSidecarPaths(path) {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) && p != path {
				continue
			}
			return fmt.Errorf("sqlite: 检查数据库文件权限失败: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("sqlite: %s 不是普通文件", filepath.Base(p))
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(p, fi.Mode().Perm()&0o600); err != nil {
				return fmt.Errorf("sqlite: 收紧 %s 权限失败: %w", filepath.Base(p), err)
			}
		}
	}
	return nil
}

// checkDBFilesPrivacy 只读校验主库/旁路文件权限（不修改）。
func checkDBFilesPrivacy(path string) error {
	for _, p := range dbSidecarPaths(path) {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) && p != path {
				continue
			}
			return fmt.Errorf("sqlite: 检查数据库文件权限失败: %w", err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("sqlite: %s 权限 %o 过宽（期望 600）", filepath.Base(p), fi.Mode().Perm())
		}
	}
	return nil
}

// hardenLeaseFile 收紧租约锁句柄权限（句柄式，不跟随路径）。
func hardenLeaseFile(f *os.File) error {
	return f.Chmod(0o600)
}

// extraLeaseLock 对主库文件本身加 flock：硬链接别名指向同一 inode 时
// 租约仍互斥（锁文件路径别名无法覆盖硬链接）。flock 与 SQLite 的
// POSIX fcntl 锁互不干扰。返回 acquired=false 表示其他实例持有。
func extraLeaseLock(dbPath string) (*os.File, bool, error) {
	fd, err := unix.Open(dbPath, unix.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false, fmt.Errorf("sqlite: 打开数据库文件加租约失败: %w", mapErr(err))
	}
	f := os.NewFile(uintptr(fd), dbPath)
	ok, lerr := lockByteRange(f)
	if lerr != nil {
		_ = f.Close()
		return nil, false, lerr
	}
	if !ok {
		_ = f.Close()
		return nil, false, nil
	}
	return f, true, nil
}

func unlockExtraLease(f *os.File) {
	if f == nil {
		return
	}
	unlockByteRange(f)
	_ = f.Close()
}

var errNotRegular = errors.New("sqlite: 不是普通文件")
