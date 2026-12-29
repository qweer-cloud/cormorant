package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstanceLockMetaRoundTripAndConflictText(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "mcp.db.instance.lock")
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// 前 1 字节为锁字节，元数据写在偏移 1 之后
	if _, err := f.WriteAt([]byte{0}, 0); err != nil {
		t.Fatal(err)
	}
	if err := writeInstanceLockMeta(f, `C:\data\mcp\mcp.db`); err != nil {
		t.Fatal(err)
	}
	meta, ok := readInstanceLockMeta(lockPath)
	if !ok || meta.PID != os.Getpid() || meta.DBPath != `C:\data\mcp\mcp.db` || meta.StartedAt == "" || meta.ExePath == "" {
		t.Fatalf("元数据往返错误: %+v ok=%v", meta, ok)
	}
	msg := formatInstanceLockConflict(lockPath, `C:\data\mcp\mcp.db`)
	for _, want := range []string{"holder pid=", "exe=", "启动时间=", "不是 GUI 占用", "不要重复启动", "并行调试"} {
		if !strings.Contains(msg, want) {
			t.Errorf("冲突文案缺 %q: %s", want, msg)
		}
	}
	clearInstanceLockMeta(f)
	_ = f.Close()
	if _, ok := readInstanceLockMeta(lockPath); ok {
		t.Error("清除后不应读到旧元数据")
	}
	msg = formatInstanceLockConflict(lockPath, `C:\data\mcp\mcp.db`)
	if !strings.Contains(msg, "未知") || !strings.Contains(msg, "不是 GUI 占用") {
		t.Errorf("未知 holder 文案错误: %s", msg)
	}
}
