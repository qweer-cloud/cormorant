//go:build windows

package sqlite

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
)

// dbSidecarPaths 主库及旁路文件（WAL/SHM/租约锁）。
func dbSidecarPaths(path string) []string {
	return []string{path, path + "-wal", path + "-shm", writerLeaseLockPath(path)}
}

// resolveDirPath 经句柄取最终路径（解 junction/subst/8.3/大小写别名）。
func resolveDirPath(dir string) (string, error) {
	return finalPathByHandle(dir, true)
}

func resolveFilePath(path string) (string, error) {
	return finalPathByHandle(path, false)
}

func finalPathByHandle(path string, isDir bool) (string, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if isDir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(p16, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	// 父目录是 junction 时 OPEN_REPARSE_POINT 拿到链接本身；
	// GetFinalPathNameByHandle 仍返回最终目标路径（VOLUME_NAME_DOS）。
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return stripExtendedPrefix(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
}

func stripExtendedPrefix(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// prepareDBFiles 在打开 SQLite 前预创建主库/WAL/SHM/锁文件并施加
// 仅当前用户+SYSTEM 的受保护 DACL（C-01），关闭 WAL/SHM 继承父目录
// 宽 ACL 的窗口。失败明确报错（fail closed），不静默降级。
// 注：不支持 ACL 的文件系统（FAT/exFAT/部分网络共享）上 Open 将失败，
// 这是明文库的预期边界，错误信息会说明。
func prepareDBFiles(path string) error {
	for _, p := range dbSidecarPaths(path) {
		if err := ensurePrivateFileWindows(p); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateFileWindows(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("sqlite: %s 不是普通文件，拒绝跟随", filepath.Base(path))
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("sqlite: 访问数据库文件失败: %w", err)
	} else {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil && !os.IsExist(err) {
			return fmt.Errorf("sqlite: 创建数据库文件失败: %w", mapErr(err))
		}
		if f != nil {
			if err := f.Close(); err != nil {
				return fmt.Errorf("sqlite: 关闭数据库文件失败: %w", mapErr(err))
			}
		}
	}
	return applyPrivateDACL(path)
}

// hardenDBFiles init 后复检/修复主库与旁路文件 DACL，错误不吞。
// WAL/SHM 可能已被 checkpoint 删除或重建：存在则收紧，不存在跳过
// （重建时继承主库所在目录；下次 Open 的 prepareDBFiles 再收紧）。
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
		if err := applyPrivateDACL(p); err != nil {
			return err
		}
	}
	return nil
}

// checkDBFilesPrivacy 只读校验主库/旁路文件 DACL（不修改）。
func checkDBFilesPrivacy(path string) error {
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
		if err := verifyPrivateDACLPath(p); err != nil {
			return fmt.Errorf("sqlite: %s 权限过宽或未受保护: %w", filepath.Base(p), err)
		}
	}
	return nil
}

// hardenLeaseFile 收紧租约锁文件 DACL（经路径句柄式施加）。
func hardenLeaseFile(f *os.File) error {
	return applyPrivateDACL(f.Name())
}

// extraLeaseLock Windows 无 flock 等价物：字节范围锁加在主库文件上会
// 与 SQLite 读写冲突，硬链接别名残余靠最终路径规范化缓解（junction/
// subst/8.3 已收敛），硬链接同库不同名列实机清单。
func extraLeaseLock(dbPath string) (*os.File, bool, error) {
	return nil, true, nil
}

func unlockExtraLease(f *os.File) {}

func currentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u.User.Sid == nil {
		return "", fmt.Errorf("sqlite: 读取当前用户 SID 失败")
	}
	return u.User.Sid.String(), nil
}

// applyPrivateDACL 句柄式施加受保护 DACL（仅 SYSTEM+当前用户）并回读校验。
func applyPrivateDACL(path string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;" + sid + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("sqlite: 构造安全描述符失败: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("sqlite: 读取 DACL 失败")
	}
	h, err := openForDACL(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		return fmt.Errorf("sqlite: 设置 %s DACL 失败（文件系统可能不支持 ACL）: %w", filepath.Base(path), err)
	}
	return verifyPrivateDACLHandle(h)
}

func openForDACL(path string) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("sqlite: 路径编码失败: %w", err)
	}
	h, err := windows.CreateFile(p16,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("sqlite: 打开 %s 设置 DACL 失败: %w", filepath.Base(path), err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("sqlite: 检查文件属性失败: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("sqlite: %s 是重解析点，拒绝跟随", filepath.Base(path))
	}
	return h, nil
}

func verifyPrivateDACLPath(path string) error {
	h, err := openForDACL(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return verifyPrivateDACLHandle(h)
}

// verifyPrivateDACLHandle 回读 DACL：须 protected，ACE 仅 SYSTEM+当前用户。
func verifyPrivateDACLHandle(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return fmt.Errorf("sqlite: 回读 DACL 失败")
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("sqlite: 回读 DACL 控制位失败")
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("DACL 未受保护（仍继承父目录）")
	}
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	s := sd.String()
	di := strings.Index(s, "D:")
	if di < 0 {
		return fmt.Errorf("DACL 缺失")
	}
	rest := s[di+2:]
	if si := strings.Index(rest, "S:"); si >= 0 {
		rest = rest[:si]
	}
	if !strings.HasPrefix(rest, "P") {
		return fmt.Errorf("DACL 未受保护（SDDL 无 P 标志）")
	}
	allowed := map[string]bool{"SY": true, "S-1-5-18": true, sid: true}
	seen := 0
	for {
		open := strings.Index(rest, "(")
		if open < 0 {
			break
		}
		closeIdx := strings.Index(rest[open:], ")")
		if closeIdx < 0 {
			return fmt.Errorf("DACL SDDL 解析失败")
		}
		parts := strings.Split(rest[open+1:open+closeIdx], ";")
		if len(parts) != 6 || parts[0] != "A" || !allowed[parts[5]] {
			return fmt.Errorf("DACL 含未授权 ACE %q", rest[open:open+closeIdx+1])
		}
		seen++
		rest = rest[open+closeIdx+1:]
	}
	if seen == 0 {
		return fmt.Errorf("DACL 无 ACE")
	}
	return nil
}
