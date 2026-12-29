//go:build !windows

package secretstore

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const algFile0600 byte = 2

func platformDataDir() (string, error) {
	// XDG 规范：相对路径的 XDG_DATA_HOME 应忽略（防 cwd 重定向，C-26）。
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "cormorant"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("无法确定用户目录")
	}
	return filepath.Join(home, ".local", "share", "cormorant"), nil
}

// platformProtect 在非 Windows 平台使用 0600 文件保存密钥（POSIX 边界：
// 明文落盘，仅靠文件权限；产品平台为 Windows 11 + DPAPI）。
func platformProtect(plain []byte) (byte, []byte, error) {
	out := make([]byte, len(plain))
	copy(out, plain)
	return algFile0600, out, nil
}

func platformUnprotect(alg byte, payload []byte) ([]byte, error) {
	if alg != algFile0600 {
		return nil, errors.New("密钥保护算法不受支持")
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	return out, nil
}

// hardenDir 收紧密钥目录为 0700：先 Lstat 拒绝符号链接（不跟随改权限，
// C-10），再 chmod 修复宽权限并复检（不砖化，C-17）。
func hardenDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return errors.New("密钥目录不是普通目录")
	}
	// 只收紧不放宽：不给只读目录添加写权限。
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, st.Mode().Perm()&0o700); err != nil {
			return err
		}
	}
	st, err = os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return errors.New("密钥目录权限过宽且无法修复")
	}
	return nil
}

func hardenNewFile(path string) error { return hardenExistingFile(path) }

// hardenExistingFile 修复密钥相关文件权限为 0600 并复检；
// 符号链接/非普通文件拒绝（不跟随，C-10），宽权限 chmod 修复（C-17）。
func hardenExistingFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return errors.New("密钥路径不是普通文件")
	}
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, st.Mode().Perm()&0o600); err != nil {
			return err
		}
		st, err = os.Lstat(path)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return errors.New("密钥文件权限过宽且无法修复")
		}
	}
	return nil
}

// syncDir fsync 目录，使目录项（创建/rename）落盘。
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// replaceFileSync 原子替换文件（rename）并由调用方 syncDir。
func replaceFileSync(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// secureRemove 覆写后删除文件（POSIX 明文密钥残留清理）；
// 符号链接只删链接本身，不跟随。文件不存在视为成功。
func secureRemove(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() && fi.Size() > 0 {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NOFOLLOW, 0)
		if err == nil {
			zeros := make([]byte, 8192)
			remaining := fi.Size()
			for remaining > 0 {
				n := int64(len(zeros))
				if remaining < n {
					n = remaining
				}
				if _, werr := unix.Write(fd, zeros[:n]); werr != nil {
					break
				}
				remaining -= n
			}
			_ = unix.Fsync(fd)
			_ = unix.Close(fd)
		}
	}
	return os.Remove(path)
}
