package sqlite

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// writerLeaseLockPath 返回跨进程写者租约锁文件路径。
// 锁文件不含任何秘密，且永不删除（删除锁文件会造成 unlink 后新旧句柄各自持锁的竞争）。
func writerLeaseLockPath(dbPath string) string {
	return dbPath + ".writer.lock"
}

// acquireWriterLease 非阻塞尝试获取数据库跨进程写者租约（对 Windows 并发首建锁文件的
// 瞬时共享/ACL 竞争错误做有界退避重试；对已持有锁立即返回 acquired=false）：
//   - 获取成功：返回打开的 *os.File（acquired=true），调用方持有至 Store.Close；
//   - 已被其他活跃进程/Store 句柄持有：关闭本次探测句柄并返回 acquired=false, err=nil；
//   - 真正的打开/权限/加锁系统错误返回非 nil error。
func acquireWriterLease(dbPath string) (f *os.File, extra *os.File, acquired bool, err error) {
	p := writerLeaseLockPath(dbPath)
	deadline := time.Now().Add(3 * time.Second)
	delay := 15 * time.Millisecond
	for {
		lf, acquired, err := tryAcquireLeaseOnce(p)
		if err != nil {
			if isTransientLeaseLockErr(err) && time.Now().Before(deadline) {
				time.Sleep(delay)
				if delay < 120*time.Millisecond {
					delay *= 2
				}
				continue
			}
			return nil, nil, false, err
		}
		if !acquired {
			return nil, nil, false, nil
		}
		// POSIX 额外对主库文件 flock：硬链接别名同 inode 仍互斥。
		ef, eacquired, eerr := extraLeaseLock(dbPath)
		if eerr != nil {
			unlockByteRange(lf)
			_ = lf.Close()
			return nil, nil, false, eerr
		}
		if !eacquired {
			unlockByteRange(lf)
			_ = lf.Close()
			return nil, nil, false, nil
		}
		return lf, ef, true, nil
	}
}

func tryAcquireLeaseOnce(p string) (*os.File, bool, error) {
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, false, fmt.Errorf("sqlite: 写者租约锁不是普通文件，拒绝跟随")
		}
	} else if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("sqlite: 检查写者租约锁失败: %w", err)
	}
	lf, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		if isTransientLeaseLockErr(err) {
			// 原样包装保留原始 Win32 错误码供上层 errors.Is 判定。
			return nil, false, err
		}
		return nil, false, fmt.Errorf("sqlite: 打开写者租约锁失败: %w", err)
	}
	if err := hardenLeaseFile(lf); err != nil {
		_ = lf.Close()
		return nil, false, fmt.Errorf("sqlite: 收紧写者租约锁权限失败: %w", err)
	}
	fi, serr := lf.Stat()
	if serr != nil {
		_ = lf.Close()
		return nil, false, fmt.Errorf("sqlite: 检查写者租约锁文件失败: %w", serr)
	}
	if !fi.Mode().IsRegular() {
		_ = lf.Close()
		return nil, false, fmt.Errorf("sqlite: 写者租约锁不是普通文件")
	}
	ok, lerr := lockByteRange(lf)
	if lerr != nil {
		_ = lf.Close()
		return nil, false, lerr
	}
	if !ok {
		// 锁由对端活跃实例的句柄持有：关闭本次独立探测句柄不会释放对端的锁。
		_ = lf.Close()
		return nil, false, nil
	}
	return lf, true, nil
}

// globalLeasePins 对存活租约文件保持强引用（键为锁文件路径，值为打开的句柄）。
// Go 标准库把 os.File 的关闭 finalizer 挂在未导出内层对象上；若无外部强引用，
// 调用方未 Close 但进程仍存活时，GC 可能回收锁文件句柄并静默释放跨进程锁。
// 租约只允许由 Store.Close（releaseLease）或进程退出（内核关句柄）释放。
var (
	globalLeasePinsMu sync.Mutex
	globalLeasePins   = make(map[string]*os.File)
)

func pinLeaseFile(f *os.File) {
	if f == nil {
		return
	}
	globalLeasePinsMu.Lock()
	globalLeasePins[f.Name()] = f
	globalLeasePinsMu.Unlock()
}

func unpinLeaseFile(f *os.File) {
	if f == nil {
		return
	}
	globalLeasePinsMu.Lock()
	if cur, ok := globalLeasePins[f.Name()]; ok && cur == f {
		delete(globalLeasePins, f.Name())
	}
	globalLeasePinsMu.Unlock()
}

// releaseLease 释放写者租约（先解锁再关闭句柄，锁文件保留在磁盘上）。可安全重复调用。
func (s *Store) releaseLease() {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	if s.leaseFile == nil && s.extraLease == nil {
		return
	}
	lf := s.leaseFile
	ef := s.extraLease
	s.leaseFile = nil
	s.extraLease = nil
	if ef != nil {
		unlockExtraLease(ef)
		unpinLeaseFile(ef)
	}
	unlockByteRange(lf)
	_ = lf.Close()
	unpinLeaseFile(lf)
}

// OwnsWriterLease 报告本 Store 是否持有跨进程写者租约。
// 仅持有租约的 Store 在 Open 时执行了 recoverInterrupted，应用层也只应在
// OwnsWriterLease()==true 时调用 Service.Recover，避免误标其他活跃进程的 pending/running 任务。
func (s *Store) OwnsWriterLease() bool {
	if s == nil {
		return false
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	return s.leaseFile != nil
}
