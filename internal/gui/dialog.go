//go:build windows

package gui

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 原生文件/目录选择框（IFileOpenDialog COM），替代原 walk.FileDialog。
// 只做本地路径选择，不读文件内容。

var (
	clsidFileOpenDialog = windows.GUID{Data1: 0xDC1C5A9C, Data2: 0xE88A, Data3: 0x4DDE,
		Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	iidIFileOpenDialog = windows.GUID{Data1: 0xD57C7288, Data2: 0xD4AD, Data3: 0x4768,
		Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60}}
	iidIShellItem = windows.GUID{Data1: 0x43826D1E, Data2: 0xE718, Data3: 0x42EE,
		Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE}}
)

const (
	fosPickFolders     = 0x00000020
	fosForceFilesystem = 0x00000040
	fosAllowMulti      = 0x00000200
	fosFileMustExist   = 0x00001000
	fosPathMustExist   = 0x00000800
	sigdnFileSysPath   = 0x80058000
	hrCancelled        = 0x800704C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
)

// IFileDialog vtable 槽位（IUnknown 3 + IModalWindow::Show 1 起）。
const (
	vtRelease     = 2
	vtShow        = 3
	vtSetOptions  = 9
	vtGetOptions  = 10
	vtSetTitle    = 17
	vtGetResult   = 20 // IFileDialog::GetResult
	vtGetResults  = 27 // IFileOpenDialog::GetResults
	vtItemCount   = 3  // IShellItemArray::GetCount（IUnknown 后）
	vtItemAt      = 4  // IShellItemArray::GetItemAt
	vtDisplayName = 5  // IShellItem::GetDisplayName
)

type comVtbl [64]uintptr

func comCall(obj unsafe.Pointer, slot int, args ...uintptr) uintptr {
	vtbl := *(**comVtbl)(obj)
	fn := vtbl[slot]
	all := append([]uintptr{uintptr(obj)}, args...)
	r, _, _ := syscall.SyscallN(fn, all...)
	return r
}

func comRelease(obj unsafe.Pointer) {
	if obj != nil {
		comCall(obj, vtRelease)
	}
}

func shellItemPath(item unsafe.Pointer) string {
	var p *uint16
	hr := comCall(item, vtDisplayName, uintptr(sigdnFileSysPath), uintptr(unsafe.Pointer(&p)))
	if int32(hr) < 0 || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

// pickPaths 弹出选择框：folder=true 选目录（单选），否则多选文件。
// 用户取消返回 (nil, nil)。
func pickPaths(owner uintptr, title string, folder bool) ([]string, error) {
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err != nil {
		// S_FALSE（已初始化）不是错误；RPC_E_CHANGED_MODE 时沿用现有模式。
		if err != windows.Errno(windows.S_FALSE) && err != windows.Errno(windows.RPC_E_CHANGED_MODE) {
			return nil, err
		}
	}
	var dlg unsafe.Pointer
	ole32 := windows.NewLazySystemDLL("ole32.dll")
	r, _, _ := ole32.NewProc("CoCreateInstance").Call(
		uintptr(unsafe.Pointer(&clsidFileOpenDialog)), 0,
		uintptr(windows.CLSCTX_INPROC_SERVER),
		uintptr(unsafe.Pointer(&iidIFileOpenDialog)),
		uintptr(unsafe.Pointer(&dlg)))
	if int32(r) < 0 || dlg == nil {
		return nil, fmt.Errorf("创建文件选择框失败: 0x%08x", uint32(r))
	}
	defer comRelease(dlg)

	var opts uint32
	comCall(dlg, vtGetOptions, uintptr(unsafe.Pointer(&opts)))
	opts |= fosForceFilesystem | fosPathMustExist
	if folder {
		opts |= fosPickFolders
	} else {
		opts |= fosAllowMulti | fosFileMustExist
	}
	comCall(dlg, vtSetOptions, uintptr(opts))
	if title != "" {
		t, _ := windows.UTF16PtrFromString(title)
		comCall(dlg, vtSetTitle, uintptr(unsafe.Pointer(t)))
	}
	if r := comCall(dlg, vtShow, owner); int32(r) < 0 {
		if uint32(r) == hrCancelled {
			return nil, nil
		}
		return nil, fmt.Errorf("打开选择框失败: 0x%08x", uint32(r))
	}
	if folder {
		var item unsafe.Pointer
		if r := comCall(dlg, vtGetResult, uintptr(unsafe.Pointer(&item))); int32(r) < 0 || item == nil {
			return nil, fmt.Errorf("读取所选目录失败: 0x%08x", uint32(r))
		}
		defer comRelease(item)
		if p := shellItemPath(item); p != "" {
			return []string{p}, nil
		}
		return nil, nil
	}
	var arr unsafe.Pointer
	if r := comCall(dlg, vtGetResults, uintptr(unsafe.Pointer(&arr))); int32(r) < 0 || arr == nil {
		return nil, fmt.Errorf("读取所选文件失败: 0x%08x", uint32(r))
	}
	defer comRelease(arr)
	var count uint32
	comCall(arr, vtItemCount, uintptr(unsafe.Pointer(&count)))
	var out []string
	for i := uint32(0); i < count; i++ {
		var item unsafe.Pointer
		if r := comCall(arr, vtItemAt, uintptr(i), uintptr(unsafe.Pointer(&item))); int32(r) < 0 || item == nil {
			continue
		}
		if p := shellItemPath(item); p != "" {
			out = append(out, p)
		}
		comRelease(item)
	}
	return out, nil
}

// MsgBox 原生消息框（启动失败等界面不可用时用）。
func MsgBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	b, _ := windows.UTF16PtrFromString(text)
	_, _ = windows.MessageBox(0, b, t, windows.MB_OK|windows.MB_ICONERROR)
}

// shellOpen 用资源管理器打开目录（ShellExecuteW，不起 shell 进程）。
func shellOpen(dir string) error {
	dll := windows.NewLazySystemDLL("shell32.dll")
	proc := dll.NewProc("ShellExecuteW")
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)), 0, 0, 1) // SW_SHOWNORMAL
	if r <= 32 {
		return fmt.Errorf("打开目录失败（%d）：%s", r, dir)
	}
	return nil
}
