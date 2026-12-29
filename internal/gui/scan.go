//go:build windows

// Package gui 提供 Windows 原生桌面界面，扫描通过产品集成层（Service）执行。
package gui

import (
	"context"
	"fmt"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// ScanOptions 控制扫描时的引擎行为。GUI 里默认保留全部条目，
// 级别/置信度过滤在界面上实时完成，避免每次勾选都重扫文件。
type ScanOptions struct {
	NoContext bool
	// ExcludeEnv 排除 .env/.env.*（默认纳入，秘密明文落库）。
	ExcludeEnv bool
	// IncludeHidden 包含全部隐藏文件/目录（符号链接仍跳过）。
	IncludeHidden bool
}

// Scan 经产品集成层（app.Runtime → Service → SQLite 持久化）扫描给定文件或目录。
// Raw-First：返回包含完整原始 Finding 与 Evidence 的报告，不做脱敏。
// 返回的 error 文本在展示边界经 report.SanitizeDisplay 中和控制字符/bidi（不掩码
// 秘密值，也不修改或回写底层 Task/错误的原始内容）。
func Scan(paths []string, opt ScanOptions) (*report.Report, error) {
	// SEC-11：app.Open 内部从 SecretProvider 取得密钥构造 HMAC 指纹器，
	// 密钥不可用/损坏一律 fail closed，不产生报告。
	rt, err := app.Open(app.Options{
		EngineOptions: engine.Options{NoContext: opt.NoContext},
	})
	if err != nil {
		return nil, fmt.Errorf("初始化失败: %s", report.SanitizeDisplay(err.Error()))
	}
	defer rt.Close()

	res, err := rt.RunScan(context.Background(), app.ScanRequest{
		Name:          "gui-scan",
		InputPaths:    paths,
		ExcludeEnv:    opt.ExcludeEnv,
		IncludeHidden: opt.IncludeHidden,
	})
	if err != nil {
		return nil, fmt.Errorf("扫描失败: %s", report.SanitizeDisplay(err.Error()))
	}
	if res == nil || res.Detail == nil || res.Report == nil {
		return nil, fmt.Errorf("扫描失败: 未返回结果")
	}
	if res.Detail.Status != domain.TaskStatusCompleted {
		reason := res.Detail.FailReason
		if reason == "" {
			reason = string(res.Detail.Status)
		}
		return nil, fmt.Errorf("扫描失败: %s", report.SanitizeDisplay(reason))
	}
	return res.Report, nil
}
