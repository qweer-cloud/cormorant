//go:build !windows && !linux

package secretstore

import "os"

// publishNoReplace 把 tmp 发布为 dst（dst 必须不存在，绝不覆盖）。
// 非 Linux POSIX 无 renameat2，硬链接不支持时明确失败（不静默覆盖）。
func publishNoReplace(tmpPath, dst string) error {
	return os.Link(tmpPath, dst)
}
