//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"cormorant/internal/gui"
	"cormorant/internal/report"
)

func runGUI() int {
	if err := gui.Run(); err != nil {
		gui.MsgBox("Cormorant 启动失败", report.SanitizeDisplay(err.Error()))
		return 1
	}
	return 0
}

// runMCP 跑 MCP stdio 服务。绝不 AttachConsole：客户端以管道拉起时
// 任一标准句柄无效（常见于 stderr 未接管道）都会触发旧逻辑 attach，
// 而 AttachConsole 会把标准句柄重置为控制台句柄，冲掉 stdin/stdout
// 管道，表现为客户端 Connection closed、进程随即退出。
// 这里直接用 GetStdHandle 的原始管道句柄构造文件传入 RunMain；
// 句柄真无效则落盘日志后退出，不弹窗、不猜。
func runMCP(args []string) int {
	stdin, err := stdFile(windows.STD_INPUT_HANDLE, "stdin")
	if err != nil {
		return failMCPStartup(args, fmt.Sprintf("MCP 启动失败：标准输入句柄无效: %v", err))
	}
	stdout, err := stdFile(windows.STD_OUTPUT_HANDLE, "stdout")
	if err != nil {
		return failMCPStartup(args, fmt.Sprintf("MCP 启动失败：标准输出句柄无效: %v", err))
	}
	// stderr 无效不致命：诊断改走日志缓冲，协议管道不受影响。
	stderr, err := stdFile(windows.STD_ERROR_HANDLE, "stderr")
	if err != nil {
		return runMCPWith(args, stdin, stdout, discardWriter{})
	}
	return runMCPWith(args, stdin, stdout, stderr)
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// stdFile 用原始标准句柄构造 os.File。GUI 子系统下 Go 的 os.Stdin 等
// 在句柄无效时是占位文件，读它只会 EOF；以 GetStdHandle 为准才可靠。
func stdFile(id uint32, name string) (*os.File, error) {
	h, err := windows.GetStdHandle(id)
	if err != nil {
		return nil, err
	}
	if !validStdHandle(h) {
		return nil, fmt.Errorf("句柄为空或无效")
	}
	if _, err := windows.GetFileType(h); err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func validStdHandle(h windows.Handle) bool {
	return h != 0 && h != windows.InvalidHandle
}

// attachConsole 处理单 exe 的子系统取舍：发布版以 GUI 子系统编译
// （-H windowsgui），双击开 GUI 不弹控制台黑框；代价是 CLI/MCP 模式
// 启动时可能没有有效标准句柄。
//
// 仅 CLI 模式用：标准句柄已有效（终端继承、重定向文件）时什么都不做；
// 句柄无效时 AttachConsole 接回父进程终端并重开 CONIN$/CONOUT$，
// 无父终端时 AllocConsole 新开控制台让输出可见。
// MCP 模式绝不走这里（见 runMCP，AttachConsole 会冲掉协议管道）。
//
// 已知取舍：GUI 子系统进程从终端启动时 shell 不等待其结束，
// 退出码不能靠 %ERRORLEVEL%/$LASTEXITCODE 立即读取；需要等结果时
// 用 Start-Process -Wait 或把输出重定向到文件。换来的是双击零黑框，
// 且关控制台不再误杀 GUI。控制台子系统+隐藏窗口的方案双击必闪黑框，
// 故不采用。
func attachConsole() {
	invalid := map[uint32]bool{}
	for _, id := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		h, err := windows.GetStdHandle(id)
		if err != nil || h == 0 || h == windows.InvalidHandle {
			invalid[id] = true
		}
	}
	if len(invalid) == 0 {
		return
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	attach := kernel32.NewProc("AttachConsole")
	// ATTACH_PARENT_PROCESS = (DWORD)-1
	if r, _, _ := attach.Call(^uintptr(0)); r == 0 {
		if r, _, _ := kernel32.NewProc("AllocConsole").Call(); r == 0 {
			return
		}
	}
	if invalid[windows.STD_INPUT_HANDLE] {
		if f, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
			_ = windows.SetStdHandle(windows.STD_INPUT_HANDLE, windows.Handle(f.Fd()))
			os.Stdin = f
		}
	}
	for _, id := range []uint32{windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		if !invalid[id] {
			continue
		}
		f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
		if err != nil {
			continue
		}
		_ = windows.SetStdHandle(id, windows.Handle(f.Fd()))
		if id == windows.STD_OUTPUT_HANDLE {
			os.Stdout = f
		} else {
			os.Stderr = f
		}
	}
}
