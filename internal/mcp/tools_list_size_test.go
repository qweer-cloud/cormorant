package mcp

import (
	"strings"
	"testing"
	"time"
)

// tools/list 体积预算：公共说明只在 server instructions 发一次，
// schema 长 description 截断展示。修复前 86136 字节，修复后约 57.8KB。
func TestToolsListSizeBudgetAndExamples(t *testing.T) {
	pc := probeStart(t, probeBackend(t))
	pc.initOK("2025-11-25")
	pc.send(`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`)
	line := pc.mustRecv(5 * time.Second)
	t.Logf("tools/list frame bytes=%d", len(line))
	if len(line) > 65000 {
		t.Fatalf("tools/list %d 字节，超 65000 预算", len(line))
	}
	for _, want := range []string{`"analyze"`, "例:{", "【错误处理】", "PERMISSION_DENIED", "PATH_FORBIDDEN"} {
		if !strings.Contains(line, want) {
			t.Fatalf("tools/list 缺 %q", want)
		}
	}
	if strings.Count(line, "例:{") < 4 {
		t.Fatalf("关键工具示例不足: %d", strings.Count(line, "例:{"))
	}
	pc.close()
}
