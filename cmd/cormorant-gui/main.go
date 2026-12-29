//go:build windows

package main

import (
	"os"

	"cormorant/internal/gui"
	"cormorant/internal/report"
)

func main() {
	if err := gui.Run(); err != nil {
		gui.MsgBox("Cormorant 启动失败", report.SanitizeDisplay(err.Error()))
		os.Exit(1)
	}
}
