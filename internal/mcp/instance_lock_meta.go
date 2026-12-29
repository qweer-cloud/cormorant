package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// 实例锁文件前 1 字节被 LockFileEx 锁定，持锁实例把非秘密诊断信息
// （pid/启动时间/db 路径）写在偏移 1 之后，第二实例据此报清是谁持有。
type instanceLockMeta struct {
	PID       int    `json:"pid"`
	StartedAt string `json:"started_at"`
	DBPath    string `json:"db_path"`
	ExePath   string `json:"exe_path,omitempty"`
}

func writeInstanceLockMeta(f *os.File, dbPath string) error {
	if f == nil {
		return fmt.Errorf("实例锁句柄为空")
	}
	exe, _ := os.Executable()
	b, err := json.Marshal(instanceLockMeta{
		PID: os.Getpid(), StartedAt: time.Now().Format(time.RFC3339), DBPath: dbPath, ExePath: exe,
	})
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(append(b, '\n'), 1); err != nil {
		return err
	}
	if err := f.Truncate(int64(1 + len(b) + 1)); err != nil {
		return err
	}
	return f.Sync()
}

// clearInstanceLockMeta 正常释放前清掉诊断信息，避免残留旧 pid 误导。
func clearInstanceLockMeta(f *os.File) {
	if f != nil {
		_ = f.Truncate(1)
	}
}

func readInstanceLockMeta(lockPath string) (instanceLockMeta, bool) {
	f, err := os.Open(lockPath)
	if err != nil {
		return instanceLockMeta{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(io.NewSectionReader(f, 1, 4096), 4096))
	if err != nil || len(b) == 0 {
		return instanceLockMeta{}, false
	}
	var meta instanceLockMeta
	if err := json.Unmarshal(b, &meta); err != nil || meta.PID <= 0 {
		return instanceLockMeta{}, false
	}
	return meta, true
}

// formatInstanceLockConflict 第二实例启动失败的 stderr 诊断文案。
func formatInstanceLockConflict(lockPath, dbPath string) string {
	if meta, ok := readInstanceLockMeta(lockPath); ok {
		return fmt.Sprintf("拒绝启动：已有 cormorant mcp 实例持有该数据库的单实例锁（holder pid=%d，exe=%s，启动时间=%s，db=%s）；这不是 GUI 占用，不要重复启动同一 MCP；确认该进程退出后锁会自动释放，再重试。不同客户端/版本并行调试可各用不同目录下的 --db <dir>\\mcp.db 避免互斥",
			meta.PID, meta.ExePath, meta.StartedAt, meta.DBPath)
	}
	return fmt.Sprintf("拒绝启动：已有 cormorant mcp 实例持有该数据库的单实例锁（holder pid/启动时间未知，db=%s）；这不是 GUI 占用，不要重复启动同一 MCP；确认占用进程退出后锁会自动释放，再重试", dbPath)
}
