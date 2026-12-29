//go:build windows

package atomicfile

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// replaceFile 在 Windows 上用 MoveFileExW 替换既有目标文件
// （MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH）。
// 旧目标 DACL 已由 preserveTargetSecurity 复制到临时文件；
// ADS/属主/创建时间不保留。失败禁止回退 O_TRUNC 直写。
func replaceFile(target, replacement string) error {
	tp, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	rp, err := windows.UTF16PtrFromString(replacement)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(rp, tp, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("MoveFileExW: %w", err)
	}
	return nil
}

// moveNewFile 新建分支同样 WRITE_THROUGH（C-05：与替换分支耐久性一致），
// 不带 REPLACE_EXISTING，目标被并发创建时失败而非覆盖。
func moveNewFile(oldpath, newpath string) error {
	op, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return err
	}
	np, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(op, np, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("MoveFileExW: %w", err)
	}
	return nil
}

// syncParentDir Windows 目录项耐久由 MOVEFILE_WRITE_THROUGH 保证，no-op。
func syncParentDir(dir string) error { return nil }

// preserveTargetSecurity 把旧目标的 DACL（含 protected 标志）复制到
// 临时文件，使替换后权限不回退为父目录继承（C-06）。读取或设置失败
// 返回错误，调用方中止替换（fail closed），不静默放宽。
func preserveTargetSecurity(target, tmp string) error {
	sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return fmt.Errorf("读取目标 DACL 失败: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("解析目标 DACL 失败: %w", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("读取目标安全描述符控制位失败: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	// dacl 为 nil 表示 NULL DACL（所有人完全控制）：原样复制该语义，
	// 不擅自收紧或放宽；SetNamedSecurityInfo 以 nil DACL 表达。
	err = windows.SetNamedSecurityInfo(tmp, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		return fmt.Errorf("复制目标 DACL 到临时文件失败: %w", err)
	}
	return nil
}

// checkReplaceable 拒绝只读属性目标（静默替换绕过只读意图）。
// 硬链接数经句柄信息检查：nlink>1 拒绝（其他链接名保留旧明文）。
func checkReplaceable(path string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o200 == 0 {
		return fmt.Errorf("%w: 目标为只读文件，拒绝静默替换", ErrUnsafeTarget)
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p16, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("atomicfile: 检查目标链接数失败: %w", err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("atomicfile: 检查目标链接数失败: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: 目标为重解析点", ErrUnsafeTarget)
	}
	if info.NumberOfLinks > 1 {
		return fmt.Errorf("%w: 目标有 %d 个硬链接，拒绝替换", ErrUnsafeTarget, info.NumberOfLinks)
	}
	return nil
}
