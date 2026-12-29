//go:build windows

package mcp

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// platformFileIdentity 以句柄读取卷序列号+文件索引与硬链接数（D-02/D-03）。
func platformFileIdentity(path string) (string, uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return "", 0, err
	}
	id := fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	return id, info.NumberOfLinks, nil
}

// platformFinalPath 以句柄解析最终路径（展开 subst/8.3/junction 别名，D-01）。
// 打开时带 FILE_FLAG_OPEN_REPARSE_POINT 语义由调用方先行 reparse 检查保证；
// 此处普通打开后 GetFinalPathNameByHandle 返回规范化 DOS 路径。
func platformFinalPath(path string) (string, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p16, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	size := uint32(512)
	for i := 0; i < 8; i++ {
		buf := make([]uint16, size)
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], size, 0 /* FILE_NAME_NORMALIZED */)
		if err != nil {
			return "", err
		}
		if n > 0 && n < size {
			out := windows.UTF16ToString(buf[:n])
			out = strings.TrimPrefix(out, `\\?\`)
			return out, nil
		}
		if n >= size {
			size = n + 1
		} else {
			size *= 2
		}
	}
	return "", fmt.Errorf("解析最终路径失败")
}
