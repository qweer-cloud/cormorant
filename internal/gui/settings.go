package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// guiSettings 设置页可调项，持久化为数据库同目录 gui-settings.json。
// 只放真实生效的项：影响扫描面板默认勾选与显示打码。
type guiSettings struct {
	ShowFull      bool `json:"showFull"`      // 默认显示完整值（关=默认打码）
	HideTierC     bool `json:"hideTierC"`     // 默认隐藏待确认(C类)
	HidePlacehold bool `json:"hidePlacehold"` // 默认隐藏占位示例
	ExcludeEnv    bool `json:"excludeEnv"`    // 扫描默认排除 .env
	IncludeHidden bool `json:"includeHidden"` // 扫描默认包含隐藏目录
}

func defaultSettings() guiSettings {
	return guiSettings{HideTierC: true, HidePlacehold: true}
}

func settingsPath(dbPath string) string {
	if dbPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(dbPath), "gui-settings.json")
}

// loadSettings 读取设置；文件缺失或损坏时用默认值，不拦启动。
func loadSettings(dbPath string) guiSettings {
	s := defaultSettings()
	p := settingsPath(dbPath)
	if p == "" {
		return s
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return s
	}
	var got guiSettings
	if json.Unmarshal(b, &got) == nil {
		return got
	}
	return s
}

func (s guiSettings) save(dbPath string) error {
	p := settingsPath(dbPath)
	if p == "" {
		return nil
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// mcpExePath 返回当前 exe 自身路径：单 exe 三模式，MCP 配置的
// command 指向自身、args 加 "mcp" 子命令，不再需要独立 MCP exe。
// exists=false 仅在拿不到自身路径时出现，界面据此提示改填实际路径。
func mcpExePath() (path string, exists bool) {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "cormorant.exe", false
	}
	if _, err := os.Stat(exe); err == nil {
		return exe, true
	}
	return exe, false
}
