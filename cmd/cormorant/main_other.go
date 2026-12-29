//go:build !windows

package main

import (
	"os"

	"cormorant/internal/cli"
)

// 非 Windows 无 GUI（唯一支持平台 Windows 11）：无参数保持 CLI 用法提示。
func runGUI() int {
	return cli.Run(nil, os.Stdin, os.Stdout, os.Stderr)
}

func attachConsole() {}

func runMCP(args []string) int {
	return runMCPWith(args, os.Stdin, os.Stdout, os.Stderr)
}
