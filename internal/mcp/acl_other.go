//go:build !windows

package mcp

import "errors"

func platformFileAttrs(path string) (uint32, error) {
	return 0xFFFFFFFF, errors.New("不支持的平台安全能力：文件属性检查")
}

func platformLongPath(path string) (string, error) {
	return "", errors.New("不支持的平台安全能力：长路径展开")
}

func applyProtectedDirDACL(path string) error {
	return errors.New("不支持的平台安全能力：目录 DACL 加固")
}

func applyProtectedFileDACL(path string) error {
	return errors.New("不支持的平台安全能力：文件 DACL 加固")
}

func checkProtectedFileDACL(path string) error {
	return errors.New("不支持的平台安全能力：文件 DACL 校验")
}

func checkCustomDirSecurity(dir string) error {
	return errors.New("不支持的平台安全能力：自定义目录安全校验")
}

func moveFileNoReplace(oldPath, newPath string) error {
	return errors.New("不支持的平台安全能力：防覆盖移动")
}

func isTargetExistsErr(err error) bool {
	return false
}

func checkProtectedDirDACL(path string) error {
	return errors.New("不支持的平台安全能力：目录 DACL 校验")
}
