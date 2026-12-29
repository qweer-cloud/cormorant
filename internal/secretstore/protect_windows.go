//go:build windows

package secretstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiEntropy 为应用级附加熵（公开常量，不作为秘密；用于域分离）。
var dpapiEntropy = []byte("Cormorant/local_secret/v1")

const algDPAPI byte = 1

func platformDataDir() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return "", errors.New("LOCALAPPDATA 未设置")
	}
	return filepath.Join(local, "Cormorant"), nil
}

// platformProtect 用当前用户范围的 DPAPI 保护明文（CRYPTPROTECT_UI_FORBIDDEN）。
func platformProtect(plain []byte) (byte, []byte, error) {
	in := makeBlob(plain)
	ent := makeBlob(dpapiEntropy)
	var out windows.DataBlob
	err := windows.CryptProtectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(dpapiEntropy)
	if err != nil {
		return 0, nil, errors.New("DPAPI CryptProtectData 失败")
	}
	defer freeBlob(&out)
	if out.Data == nil || out.Size == 0 {
		return 0, nil, errors.New("DPAPI 输出为空")
	}
	view := unsafe.Slice(out.Data, int(out.Size))
	res := make([]byte, len(view))
	copy(res, view)
	for i := range view {
		view[i] = 0
	}
	return algDPAPI, res, nil
}

// platformUnprotect 解封本包 DPAPI 密文；算法不匹配或解密失败返回错误。
func platformUnprotect(alg byte, payload []byte) ([]byte, error) {
	if alg != algDPAPI {
		return nil, errors.New("密钥保护算法不受支持")
	}
	if len(payload) == 0 {
		return nil, errors.New("密钥负载为空")
	}
	in := makeBlob(payload)
	ent := makeBlob(dpapiEntropy)
	var out windows.DataBlob
	err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(dpapiEntropy)
	if err != nil {
		return nil, errors.New("DPAPI CryptUnprotectData 失败")
	}
	defer freeBlob(&out)
	if out.Data == nil || out.Size == 0 {
		return nil, errors.New("DPAPI 输出为空")
	}
	view := unsafe.Slice(out.Data, int(out.Size))
	res := make([]byte, len(view))
	copy(res, view)
	for i := range view {
		view[i] = 0
	}
	return res, nil
}

func makeBlob(b []byte) windows.DataBlob {
	if len(b) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func freeBlob(b *windows.DataBlob) {
	if b != nil && b.Data != nil {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
		b.Data = nil
		b.Size = 0
	}
}

// hardenDir 为密钥目录设置受保护 DACL：仅 SYSTEM 与当前用户完全控制，禁止继承。
func hardenDir(dir string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + sid + ")"
	return applyDACLHandle(dir, sddl, true)
}

func hardenNewFile(path string) error { return hardenExistingFile(path) }

// hardenExistingFile 重新施加并校验受保护 DACL（仅 SYSTEM+当前用户）；
// 句柄式操作且拒绝重解析点，不跟随链接改目标权限（C-10）。
func hardenExistingFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return errors.New("密钥路径不是普通文件")
	}
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;" + sid + ")"
	return applyDACLHandle(path, sddl, false)
}

func currentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", errors.New("读取当前用户 SID 失败")
	}
	if u.User.Sid == nil {
		return "", errors.New("当前用户 SID 为空")
	}
	return u.User.Sid.String(), nil
}

// applyDACLHandle 以句柄（OPEN_REPARSE_POINT）施加受保护 DACL 并回读校验：
// DACL 必须 protected 且 ACE 主体仅 SYSTEM 与当前用户。
func applyDACLHandle(path, sddl string, isDir bool) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("路径编码失败")
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if isDir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(p16,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return fmt.Errorf("打开文件设置 DACL 失败: %w", err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("检查文件属性失败: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("密钥路径是重解析点，拒绝跟随")
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return errors.New("构造安全描述符失败")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("读取 DACL 失败")
	}
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		return fmt.Errorf("设置 DACL 失败: %w", err)
	}
	return verifyProtectedDACL(h)
}

// verifyProtectedDACL 回读句柄 DACL：须 protected，ACE 仅 SYSTEM+当前用户。
func verifyProtectedDACL(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return errors.New("回读 DACL 失败")
	}
	control, _, err := sd.Control()
	if err != nil {
		return errors.New("回读 DACL 控制位失败")
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("DACL 未受保护（仍继承父目录）")
	}
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	// 经 SDDL 文本核对 ACE 主体集合（与 mcp 层同思路，独立实现）。
	s := sd.String()
	di := strings.Index(s, "D:")
	if di < 0 {
		return errors.New("DACL 缺失")
	}
	rest := s[di+2:]
	if si := strings.Index(rest, "S:"); si >= 0 {
		rest = rest[:si]
	}
	if !strings.HasPrefix(rest, "P") {
		return errors.New("DACL 未受保护（SDDL 无 P 标志）")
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
			return errors.New("DACL SDDL 解析失败")
		}
		ace := rest[open+1 : open+closeIdx]
		parts := strings.Split(ace, ";")
		if len(parts) != 6 {
			return errors.New("DACL ACE 格式异常")
		}
		if parts[0] != "A" {
			return fmt.Errorf("DACL 含非允许 ACE 类型 %q", parts[0])
		}
		if !allowed[parts[5]] {
			return fmt.Errorf("DACL 含未授权主体 %q", parts[5])
		}
		seen++
		rest = rest[open+closeIdx+1:]
	}
	if seen == 0 {
		return errors.New("DACL 无 ACE")
	}
	return nil
}

// syncDir Windows 目录项耐久：文件内容 Sync + MoveFileEx WRITE_THROUGH
// 已覆盖主要路径；目录句柄 FlushFileBuffers 在多数文件系统上不受支持，
// 此处尽力而为且不把平台限制误报为失败（NTFS 元数据日志保证目录项）。
func syncDir(dir string) error {
	p16, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	_ = windows.FlushFileBuffers(h)
	return nil
}

// publishNoReplace 把 tmp 发布为 dst（dst 必须不存在）：
// MoveFileEx 不带 REPLACE_EXISTING，目标存在即失败，WRITE_THROUGH 落盘。
func publishNoReplace(tmpPath, dst string) error {
	tp, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dp, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(tp, dp, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return os.ErrExist
		}
		return err
	}
	return nil
}

// replaceFileSync 原子替换文件（REPLACE_EXISTING|WRITE_THROUGH）。
func replaceFileSync(oldpath, newpath string) error {
	op, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return err
	}
	np, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(op, np, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// secureRemove 删除文件。Windows 上密钥文件为 DPAPI 密文，覆写对
// SSD/NTFS 无可靠擦除语义，直接删除；不存在视为成功。
func secureRemove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
