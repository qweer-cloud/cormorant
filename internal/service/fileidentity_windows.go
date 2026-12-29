//go:build windows

package service

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func fileInfoByHandle(path string) (*windows.ByHandleFileInformation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// fileLinkCount 返回文件硬链接数（NumberOfLinks）。
func fileLinkCount(path string) (uint32, error) {
	info, err := fileInfoByHandle(path)
	if err != nil {
		return 0, err
	}
	return info.NumberOfLinks, nil
}

// fileIdentityKey 返回卷序列号+文件索引身份键，用于重叠输入去重。
func fileIdentityKey(path string) (string, error) {
	info, err := fileInfoByHandle(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}
