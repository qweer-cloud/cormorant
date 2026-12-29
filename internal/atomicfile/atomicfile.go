// Package atomicfile 提供「先写同目录临时文件，再替换目标」的报告导出写入。
//
// 保证边界（有限，不构成安全边界）：
//   - 写入/渲染失败时不创建或覆盖目标文件；
//   - 目标为符号链接、目录、硬链接（nlink>1）或其他非普通文件时拒绝替换；
//     只读目标（POSIX 无写位）拒绝静默替换；
//   - 临时文件与目标同目录（同卷），以 O_EXCL + 0600 创建，写入后 Sync
//     并 Close 才替换；替换后 Sync 父目录（POSIX），Windows 新建与替换
//     均用 MoveFileExW + MOVEFILE_WRITE_THROUGH，成功返回即目录项落盘；
//   - 替换失败直接返回错误，**禁止**回退为 O_TRUNC 直写目标；
//   - 失败时删除临时文件，删除失败与主错误一并返回（不吞错）；
//     崩溃残留的 *.tmp.* 可用 SweepStaleTemps 清扫。
//
// 权限语义：
//   - POSIX 目标恒为 0600（报告含明文秘密，SEC-10 优先于原文件共享模式；
//     原 0640 等模式不保留，xattr/ACL 不保留，inode 更换）；
//   - Windows 替换既有目标前把旧目标 DACL 复制到临时文件再替换，
//     避免回退父目录宽 ACL；ADS/属主/创建时间不保留。新建目标时
//     DACL 继承父目录（调用方应保证父目录 ACL 受控）。
//
// TOCTOU 限制：替换前的两次 Lstat 仅缩小竞态窗口，不消除 TOCTOU；
// 仅当父目录受调用方控制且不存在不可信并发修改者时才可主张有限替换保证。
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// ErrUnsafeTarget 目标路径不是可替换的普通文件（符号链接/目录/硬链接/只读等）。
var ErrUnsafeTarget = errors.New("atomicfile: 目标不是可替换的普通文件")

// ErrTooLarge 写入内容超过上限。
var ErrTooLarge = errors.New("atomicfile: 写入内容超过上限")

// ErrDurability 目标已替换，但父目录同步失败，崩溃后可见性未确认。
// 调用方应提示用户重新导出/校验，而不是当作普通写入失败重试覆盖。
var ErrDurability = errors.New("atomicfile: 目标已写入但目录同步失败")

// MaxWriteBytes 单次原子写上限（防回调无界写满磁盘，C-18）。
const MaxWriteBytes = 1 << 30 // 1 GiB

// OpenTempFunc 以 O_EXCL 语义创建同目录临时文件并返回可写句柄。
// path 由 WriteFileWithOpen 生成（位于目标同目录）；实现必须使用
// os.O_CREATE|os.O_EXCL 与 0600 权限，已存在时必须失败而非截断。
// 返回句柄经校验：非 nil、Name 与 path 一致、为普通文件；不合规直接报错，
// 且不会删除非本包创建的文件（C-18 接缝校验）。
type OpenTempFunc func(path string) (*os.File, error)

// defaultOpenTemp 默认临时文件创建：O_EXCL + 0600。
func defaultOpenTemp(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// WriteFile 将 write 产生的内容原子写入 path（默认以 O_EXCL + 0600 创建临时文件）。
// write 只拿到受限 io.Writer（不能 Seek/Chmod/Close 或保留句柄改最终文件），
// 写入总量受 MaxWriteBytes 限制。
func WriteFile(path string, write func(io.Writer) error) error {
	return WriteFileWithOpen(path, defaultOpenTemp, write)
}

// WriteFileWithOpen 同 WriteFile，但由调用方提供临时文件创建函数（openTemp）。
func WriteFileWithOpen(path string, openTemp OpenTempFunc, write func(io.Writer) error) error {
	return writeFileWithOps(path, openTemp, write, fileOps{})
}

// fileOps 为内部故障注入接缝（仅本包内部测试替换；生产路径零值回退真实 OS 调用）。
type fileOps struct {
	syncFile  func(*os.File) error
	closeFile func(*os.File) error
	rename    func(oldpath, newpath string) error // 新建分支移动
	replace   func(target, replacement string) error
	syncDir   func(dir string) error
	remove    func(path string) error
}

func (o fileOps) doSync(f *os.File) error {
	if o.syncFile != nil {
		return o.syncFile(f)
	}
	return f.Sync()
}

func (o fileOps) doClose(f *os.File) error {
	if o.closeFile != nil {
		return o.closeFile(f)
	}
	return f.Close()
}

func (o fileOps) doRename(oldpath, newpath string) error {
	if o.rename != nil {
		return o.rename(oldpath, newpath)
	}
	return moveNewFile(oldpath, newpath)
}

func (o fileOps) doReplace(target, replacement string) error {
	if o.replace != nil {
		return o.replace(target, replacement)
	}
	return replaceFile(target, replacement)
}

func (o fileOps) doSyncDir(dir string) error {
	if o.syncDir != nil {
		return o.syncDir(dir)
	}
	return syncParentDir(dir)
}

func (o fileOps) doRemove(path string) error {
	if o.remove != nil {
		return o.remove(path)
	}
	return os.Remove(path)
}

// limitedWriter 受限写入包装：只暴露 Write，带总量上限。
// 回调无法类型断言回 *os.File，因此不能 Seek/Truncate/Chmod/Close
// 或在替换后保留句柄继续改最终文件（C-18）。
type limitedWriter struct {
	w     io.Writer
	limit int64
	n     int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n+int64(len(p)) > l.limit {
		return 0, ErrTooLarge
	}
	n, err := l.w.Write(p)
	l.n += int64(n)
	return n, err
}

// writeFileWithOps 是 WriteFileWithOpen 的实际实现（ops 仅供包内测试注入失败）。
func writeFileWithOps(path string, openTemp OpenTempFunc, write func(io.Writer) error, ops fileOps) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("atomicfile: 输出路径为空")
	}
	if openTemp == nil {
		return errors.New("atomicfile: 临时文件创建函数为空")
	}
	if write == nil {
		return errors.New("atomicfile: write 回调为空")
	}

	// 0) 预检查：存在时必须是可替换普通文件。
	if _, err := targetExists(path); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	suffix, err := randomSuffix()
	if err != nil {
		return fmt.Errorf("atomicfile: 生成临时文件名失败: %w", err)
	}
	tmp := filepath.Join(dir, base+".tmp."+suffix)
	f, err := openTemp(tmp)
	if err != nil {
		return fmt.Errorf("atomicfile: 创建临时文件失败: %w", err)
	}
	// 接缝校验（C-18）：句柄必须确实指向本包生成的 tmp 普通文件；
	// 不合规时只关句柄，绝不删除可能不属于本包的文件。
	if err := validateTempHandle(f, tmp); err != nil {
		if f != nil {
			_ = ops.doClose(f)
		}
		return err
	}
	cleanup := func(mainErr error) error {
		if rerr := ops.doRemove(tmp); rerr != nil && !os.IsNotExist(rerr) {
			return errors.Join(mainErr, fmt.Errorf("atomicfile: 删除临时文件失败（残留明文临时文件 %s）: %w", tmp, rerr))
		}
		return mainErr
	}

	// POSIX：显式收紧 0600，即使调用方 openTemp 权限更宽也不放宽。
	if runtime.GOOS != "windows" {
		if cerr := f.Chmod(0o600); cerr != nil {
			_ = ops.doClose(f)
			return cleanup(fmt.Errorf("atomicfile: 收紧临时文件权限失败: %w", cerr))
		}
	}

	if err := write(&limitedWriter{w: f, limit: MaxWriteBytes}); err != nil {
		_ = ops.doClose(f)
		return cleanup(err)
	}
	if err := ops.doSync(f); err != nil {
		_ = ops.doClose(f)
		return cleanup(fmt.Errorf("atomicfile: 同步临时文件失败: %w", err))
	}
	if err := ops.doClose(f); err != nil {
		return cleanup(fmt.Errorf("atomicfile: 关闭临时文件失败: %w", err))
	}

	// 再检查目标（仅缩小 TOCTOU 窗口，不消除竞态）。
	exists, err := targetExists(path)
	if err != nil {
		return cleanup(err)
	}
	if !exists {
		if err := ops.doRename(tmp, path); err != nil {
			return cleanup(fmt.Errorf("atomicfile: 替换目标失败: %w", err))
		}
	} else {
		// Windows：替换前把旧目标 DACL 复制到 tmp，避免回退父目录 ACL（C-06）。
		// POSIX 为 no-op（恒 0600）。
		if err := preserveTargetSecurity(path, tmp); err != nil {
			return cleanup(fmt.Errorf("atomicfile: 保留目标权限失败: %w", err))
		}
		if err := ops.doReplace(path, tmp); err != nil {
			return cleanup(fmt.Errorf("atomicfile: 替换目标失败: %w", err))
		}
	}
	// 目录项耐久（C-05）：POSIX fsync 父目录；Windows 已由
	// MOVEFILE_WRITE_THROUGH 保证，syncParentDir 为 no-op。
	if err := ops.doSyncDir(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrDurability, err)
	}
	return nil
}

func validateTempHandle(f *os.File, tmp string) error {
	if f == nil {
		return errors.New("atomicfile: 临时文件创建函数返回 nil 句柄")
	}
	if filepath.Clean(f.Name()) != filepath.Clean(tmp) {
		return fmt.Errorf("atomicfile: 临时文件句柄路径 %q 与预期 %q 不一致，拒绝使用", f.Name(), tmp)
	}
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("atomicfile: 检查临时文件失败: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: 临时文件不是普通文件", ErrUnsafeTarget)
	}
	return nil
}

// randomSuffix 生成临时文件名随机后缀（12 字节 hex）。
func randomSuffix() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// targetExists 检查目标状态：不存在 (false,nil)；符号链接/目录/硬链接/
// 只读/非普通文件返回 ErrUnsafeTarget。
func targetExists(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("atomicfile: 检查目标失败: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: 目标为符号链接", ErrUnsafeTarget)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%w: 目标不是普通文件", ErrUnsafeTarget)
	}
	if err := checkReplaceable(path, fi); err != nil {
		return false, err
	}
	return true, nil
}

// staleTmpPattern 本包临时文件命名：<base>.tmp.<24 hex>。
var staleTmpPattern = regexp.MustCompile(`\.tmp\.[0-9a-f]{24}$`)

// SweepStaleTemps 清扫 dir 内本包命名规则的残留临时文件（崩溃/断电遗留，
// 可能含报告明文）。只删除修改时间早于 maxAge 的普通文件；符号链接只删
// 链接本身不跟随；maxAge<=0 表示全部清扫。返回删除数；单个删除失败
// 汇总返回（不静默）。调用方应在启动时对导出目录调用（maxAge 建议 24h，
// 避免删掉其他进程正在写的临时文件）。
func SweepStaleTemps(dir string, maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("atomicfile: 读取目录失败: %w", err)
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	var errs []error
	for _, e := range entries {
		if !staleTmpPattern.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		if fi.IsDir() {
			continue
		}
		if maxAge > 0 && fi.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(p); err != nil {
			errs = append(errs, fmt.Errorf("删除残留临时文件 %s: %w", p, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}
