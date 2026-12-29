package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	mcpsrv "cormorant/internal/mcp"
)

// MCP 启动失败时客户端往往只报 Connection closed，stderr 诊断看不到。
// 这里把 stderr 先收进内存缓冲，进程非零退出时落盘到 exe 同目录
// cormorant-mcp.log（--log <path> 改位置，--log=off 关闭）。
// 缓冲内容只有 RunMain 已脱敏的诊断行，不含秘密值；正常退出不写文件。

const mcpDiagCap = 64 << 10

type diagBuffer struct {
	buf bytes.Buffer
}

func (d *diagBuffer) Write(p []byte) (int, error) {
	if d.buf.Len() < mcpDiagCap {
		room := mcpDiagCap - d.buf.Len()
		if len(p) > room {
			d.buf.Write(p[:room])
		} else {
			d.buf.Write(p)
		}
	}
	return len(p), nil
}

// extractMCPLogArg 取出 --log 参数（RunMain 不认识它），其余原样透传。
func extractMCPLogArg(args []string) (clean []string, logPath string, disabled bool) {
	clean = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--log" && i+1 < len(args):
			logPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--log="):
			logPath = strings.TrimPrefix(a, "--log=")
		default:
			clean = append(clean, a)
		}
	}
	if strings.EqualFold(strings.TrimSpace(logPath), "off") {
		return clean, "", true
	}
	return clean, strings.TrimSpace(logPath), false
}

func defaultMCPLogPath() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "cormorant-mcp.log"
	}
	return filepath.Join(filepath.Dir(exe), "cormorant-mcp.log")
}

// runMCPWith 跑 MCP 服务；非零退出时把诊断缓冲追加落盘。
func runMCPWith(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	clean, logPath, disabled := extractMCPLogArg(args)
	diag := &diagBuffer{}
	code := mcpsrv.RunMain(clean, stdin, stdout, io.MultiWriter(stderr, diag))
	if code != 0 && !disabled {
		if logPath == "" {
			logPath = defaultMCPLogPath()
		}
		writeMCPStartupLog(logPath, code, diag.buf.String())
	}
	return code
}

// failMCPStartup 用于 RunMain 之前就失败（如标准句柄无效）：同样落盘。
func failMCPStartup(args []string, reason string) int {
	_, logPath, disabled := extractMCPLogArg(args)
	if !disabled {
		if logPath == "" {
			logPath = defaultMCPLogPath()
		}
		writeMCPStartupLog(logPath, 1, reason+"\n")
	}
	return 1
}

func writeMCPStartupLog(path string, code int, diag string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		_ = f.Truncate(0)
		_, _ = f.Seek(0, io.SeekStart)
	}
	fmt.Fprintf(f, "[%s] cormorant mcp 退出码 %d\n%s", time.Now().Format(time.RFC3339), code, diag)
	if diag == "" || !strings.HasSuffix(diag, "\n") {
		fmt.Fprintln(f, "（无 stderr 诊断）")
	}
}
