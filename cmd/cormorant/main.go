// Command cormorant 是单 exe 三模式入口：
// 无参数（双击）开 GUI；mcp 子命令跑 MCP stdio 服务；其余子命令走 CLI。
package main

import (
	"os"

	"cormorant/internal/cli"
)

// modeFor 按参数决定运行模式：gui / mcp / cli。
func modeFor(args []string) string {
	if len(args) == 0 {
		return "gui"
	}
	if args[0] == "mcp" {
		return "mcp"
	}
	return "cli"
}

func main() {
	args := os.Args[1:]
	switch modeFor(args) {
	case "gui":
		os.Exit(runGUI())
	case "mcp":
		os.Exit(runMCP(args[1:]))
	default:
		attachConsole()
		os.Exit(cli.Run(args, os.Stdin, os.Stdout, os.Stderr))
	}
}
