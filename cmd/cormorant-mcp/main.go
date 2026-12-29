// Command cormorant-mcp 以本地 stdio 传输运行 Cormorant MCP Server（Windows 专用安全边界）。
package main

import (
	"os"

	mcpsrv "cormorant/internal/mcp"
)

func main() {
	os.Exit(mcpsrv.RunMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
