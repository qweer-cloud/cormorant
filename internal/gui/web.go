//go:build windows

package gui

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	webview "github.com/jchv/go-webview2"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// 界面为内嵌 HTML/CSS（WebView2 渲染，Windows 11 自带 Runtime），
// 全部资源本地内嵌，不联网加载。业务逻辑仍在 app.go，界面只做展示与转发。

//go:embed ui.html
var uiHTML string

//go:embed assets/banner.jpg
var bannerJPG []byte

//go:embed assets/sidefoot.jpg
var sidefootJPG []byte

//go:embed assets/icon.png
var iconPNG []byte

type findingDTO struct {
	Idx     int    `json:"idx"`
	Tier    string `json:"tier"`
	Type    string `json:"type"`
	Rule    string `json:"rule"`
	Value   string `json:"value"`
	Conf    int    `json:"conf"`
	Count   int    `json:"count"`
	Loc     string `json:"loc"`
	Verdict string `json:"verdict"`
	Report  string `json:"report"`
	Loose   bool   `json:"loose"`
}

type taskDTO struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Findings int    `json:"findings"`
	Created  string `json:"created"`
	Input    string `json:"input"`
	Source   string `json:"source"` // local / mcp
}

type stateDTO struct {
	Version       string       `json:"version"`
	DBPath        string       `json:"dbPath"`
	Status        string       `json:"status"`
	Progress      int          `json:"progress"`
	Scanning      bool         `json:"scanning"`
	ShowFull      bool         `json:"showFull"`
	Paths         string       `json:"paths"`
	Selected      int          `json:"selected"`
	Detail        string       `json:"detail"`
	Filter        filterDTO    `json:"filter"`
	Settings      guiSettings  `json:"settings"`
	MCPPath       string       `json:"mcpPath"`
	DesktopPath   string       `json:"desktopPath"`
	MCPFound      bool         `json:"mcpFound"`
	MCPDBPath     string       `json:"mcpDbPath"`
	MCPDBReadable bool         `json:"mcpDbReadable"`
	MCPDBNote     string       `json:"mcpDbNote"`
	ReadOnly      bool         `json:"readOnly"` // 当前结果为 MCP 只读查看
	Stats         statsDTO     `json:"stats"`
	Findings      []findingDTO `json:"findings"`
	Tasks         []taskDTO    `json:"tasks"`
}

type filterDTO struct {
	Tier    int    `json:"tier"`
	Conf    int    `json:"conf"`
	Verdict int    `json:"verdict"`
	Report  int    `json:"report"`
	HideT   bool   `json:"hideT"`
	HideP   bool   `json:"hideP"`
	Search  string `json:"search"`
}

type statsDTO struct {
	Total     int `json:"total"`
	ALevel    int `json:"aLevel"`
	Confirmed int `json:"confirmed"`
	Ready     int `json:"ready"`
	// 分来源真实计数（本机/MCP 独立库，同去重键跨库不合并，界面明示拆分）。
	LocalTotal     int `json:"localTotal"`
	MCPTotal       int `json:"mcpTotal"`
	LocalConfirmed int `json:"localConfirmed"`
	MCPConfirmed   int `json:"mcpConfirmed"`
	LocalReady     int `json:"localReady"`
	MCPReady       int `json:"mcpReady"`
}

// snapshot 构造界面状态（真实后端数据；无数据即真实空状态，不造数字）。
func (s *appState) snapshot() stateDTO {
	dto := stateDTO{
		Version: app.Version, Status: s.status, Progress: s.progress,
		Scanning: s.scanning, ShowFull: s.showFull, Paths: s.paths, Selected: s.selected,
		Filter: filterDTO{Tier: s.filter.tier, Conf: s.filter.conf,
			Verdict: s.filter.verdict, Report: s.filter.report,
			HideT: s.filter.hideT, HideP: s.filter.hideP, Search: s.filter.search},
		Findings: []findingDTO{}, Tasks: []taskDTO{},
		Settings: s.settings,
	}
	dto.MCPPath, dto.MCPFound = mcpExePath()
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dto.DesktopPath = filepath.Join(home, "Desktop")
	}
	dto.MCPDBPath = s.mcpStatus.Path
	dto.MCPDBReadable = s.mcpStatus.Readable
	dto.MCPDBNote = s.mcpStatus.Note
	dto.ReadOnly = s.currentSource == taskSourceMCP
	if s.rt != nil {
		dto.DBPath = s.rt.DBPath()
	}
	// 统计卡：本机与 MCP 注册表分来源真实计数后相加，界面明示拆分，
	// 同去重键跨库出现时不冒充已合并。A 级取当前报告 A 类条数，
	// 未载入报告时取两库注册表 high/critical 计数之和。
	localStats := countRegistry(s.allRegistry)
	mcpStats := countRegistry(s.mcpRegistry)
	dto.Stats = statsDTO{
		Total:      localStats.Total + mcpStats.Total,
		ALevel:     localStats.ALevel + mcpStats.ALevel,
		Confirmed:  localStats.Confirmed + mcpStats.Confirmed,
		Ready:      localStats.Ready + mcpStats.Ready,
		LocalTotal: localStats.Total, MCPTotal: mcpStats.Total,
		LocalConfirmed: localStats.Confirmed, MCPConfirmed: mcpStats.Confirmed,
		LocalReady: localStats.Ready, MCPReady: mcpStats.Ready,
	}
	if s.rep != nil {
		a := 0
		for _, f := range s.activeFindings() {
			if f.Tier == "A" {
				a++
			}
		}
		dto.Stats.ALevel = a
		if dto.Stats.Total == 0 {
			dto.Stats.Total = len(s.activeFindings())
		}
	}
	for i, f := range s.current {
		val := f.Value
		if !s.showFull {
			val = report.MaskValue(f.RuleID, val)
		}
		d := findingDTO{Idx: i, Tier: cellText(f.Tier), Type: cellText(f.Type),
			Rule: cellText(f.RuleID), Value: cellText(val), Conf: f.Confidence,
			Count: f.Count, Loc: firstLocation(f), Verdict: "pending", Report: "none",
			Loose: f.Loose}
		if entries := s.registryFor(f); len(entries) > 0 {
			d.Verdict = string(entries[0].Verdict)
			d.Report = string(entries[0].ReportStatus)
		}
		dto.Findings = append(dto.Findings, d)
	}
	if f := s.selectedFinding(); f != nil {
		if s.showFull {
			dto.Detail = detailTextFor(f)
		} else {
			masked := report.Masked(&report.Report{Findings: []*engine.Finding{f}})
			dto.Detail = detailTextFor(masked.Findings[0])
		}
	}
	for _, t := range s.tasks {
		dto.Tasks = append(dto.Tasks, taskDTO{
			ID: string(t.ID), Name: cellText(t.Name), Status: string(t.Status),
			Findings: t.TotalFindings, Input: cellText(t.InputPath), Source: t.Source,
			Created: t.CreatedAt.Local().Format("2006-01-02 15:04"),
		})
	}
	return dto
}

// Run 启动 WebView2 窗口，阻塞直到窗口关闭。
// WebView2 Runtime 缺失时明确报错（Windows 11 默认自带；精简系统可能被移除），
// 不静默降级成半残界面。
func Run() error {
	rt, err := app.Open(app.Options{})
	if err != nil {
		return err
	}
	s := newAppState(rt)
	defer func() {
		if s.run != nil && s.rt != nil {
			_ = s.rt.Service().ReleaseSession(context.Background(), s.run.TaskID, s.run.SessionID)
		}
		_ = rt.Close()
	}()
	s.refreshOverview()

	w := webview.NewWithOptions(webview.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		WindowOptions: webview.WindowOptions{
			Title:  "Cormorant · 离线敏感信息提取",
			Width:  1500,
			Height: 940,
			Center: true,
			IconId: 2, // rsrc 嵌入的鸬鹚图标组 ID
		},
	})
	if w == nil {
		return fmt.Errorf("WebView2 Runtime 不可用：Windows 11 默认自带，若被精简移除请安装 Microsoft Edge WebView2 Runtime 后重试")
	}
	defer w.Destroy()
	// 去掉系统标题栏，改 HTML 自绘标题栏（见 frame_windows.go）。
	makeFrameless(uintptr(w.Window()))

	push := func() {
		s.mu.Lock()
		dto := s.snapshot()
		s.mu.Unlock()
		b, _ := json.Marshal(dto)
		w.Dispatch(func() { w.Eval("window.__push(" + string(b) + ")") })
	}
	s.notify = push
	// 界面弹窗走 JS toast（经 Dispatch 回主线程）。
	toast := func(msg string) {
		b, _ := json.Marshal(msg)
		w.Dispatch(func() { w.Eval("toast(" + string(b) + ")") })
	}
	owner := uintptr(w.Window())

	bind := func(name string, f interface{}) {
		if err := w.Bind(name, f); err != nil {
			panic(err)
		}
	}
	bind("winControl", func(action string) { winControl(owner, action) })
	bind("winDrag", func() { winDrag(owner) })
	bind("winResize", func(dir string) { winResize(owner, dir) })
	bind("winIsMax", func() bool { return winIsMax(owner) })
	bind("refresh", func() {
		s.mu.Lock()
		s.refreshOverview()
		s.mu.Unlock()
		push()
	})
	bind("pickPaths", func(folder bool) string {
		title := "选择文件或 HAR"
		if folder {
			title = "选择目录"
		}
		paths, err := pickPaths(owner, title, folder)
		if err != nil {
			toast(safeAuxDisplay(err.Error()))
			return ""
		}
		s.mu.Lock()
		for _, p := range paths {
			s.paths = appendPath(s.paths, p)
		}
		out := s.paths
		s.mu.Unlock()
		push()
		return out
	})
	bind("startScan", func(paths string, excludeEnv, includeHidden bool) {
		s.mu.Lock()
		s.paths = paths
		s.mu.Unlock()
		s.onScan(splitPaths(paths), excludeEnv, includeHidden, toast)
	})
	bind("cancelScan", func() { s.onCancel() })
	bind("setShowFull", func(v bool) {
		s.mu.Lock()
		s.applySetting("showFull", v)
		s.mu.Unlock()
		push()
	})
	bind("setSetting", func(key string, v bool) {
		s.mu.Lock()
		s.applySetting(key, v)
		s.mu.Unlock()
		push()
	})
	bind("openDBDir", func() string {
		if s.rt == nil {
			return "数据库未打开。"
		}
		dir := filepath.Dir(s.rt.DBPath())
		if err := shellOpen(dir); err != nil {
			return safeAuxDisplay(err.Error())
		}
		return ""
	})
	bind("setFilter", func(tier, conf, verdict, report int, hideT, hideP bool, search string) {
		s.mu.Lock()
		s.filter = filterState{tier: tier, conf: conf, verdict: verdict,
			report: report, hideT: hideT, hideP: hideP, search: search}
		s.applyFilter()
		s.mu.Unlock()
		push()
	})
	bind("selectRow", func(i int) {
		s.mu.Lock()
		s.selected = i
		s.mu.Unlock()
		push()
	})
	bind("sortBy", func(col int, desc bool) {
		s.mu.Lock()
		order := sortAscending
		if desc {
			order = sortDescending
		}
		_ = s.model.Sort(col, order)
		s.current = s.model.items
		s.selected = -1
		s.mu.Unlock()
		push()
	})
	bind("markVerdict", func(v string) string {
		s.mu.Lock()
		err := s.onMarkVerdict(domain.Verdict(v))
		s.mu.Unlock()
		push()
		if err != nil {
			return err.Error()
		}
		return ""
	})
	bind("markReport", func(v string) string {
		s.mu.Lock()
		err := s.onMarkReport(domain.ReportStatus(v))
		s.mu.Unlock()
		push()
		if err != nil {
			return err.Error()
		}
		return ""
	})
	bind("runGate", func(title, summary string) map[string]interface{} {
		s.mu.Lock()
		res, err := s.onReportGate(title, summary)
		s.mu.Unlock()
		push()
		if err != nil {
			return map[string]interface{}{"error": err.Error()}
		}
		checks := make([]map[string]interface{}, 0, len(res.Checks))
		for _, c := range res.Checks {
			checks = append(checks, map[string]interface{}{
				"check": c.Check, "pass": c.Pass, "owner": c.Owner, "fix": c.Fix})
		}
		return map[string]interface{}{"pass": res.Pass, "failed": res.Failed, "checks": checks}
	})
	bind("exportReport", func(format int) string {
		dirs, err := pickPaths(owner, "选择导出目录", true)
		if err != nil {
			return safeAuxDisplay(err.Error())
		}
		if len(dirs) == 0 {
			return ""
		}
		s.mu.Lock()
		path, err := s.onExport(dirs[0], format)
		s.mu.Unlock()
		if err != nil {
			return err.Error()
		}
		return "已保存到：\n" + safeAuxDisplay(path)
	})
	bind("loadTask", func(id, source string) string {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, t := range s.tasks {
			if string(t.ID) == id && t.Source == source {
				if err := s.onHistory(t); err != nil {
					return err.Error()
				}
				go push()
				return ""
			}
		}
		return "未找到该历史任务。"
	})

	html := strings.ReplaceAll(uiHTML, "__BANNER__",
		"data:image/jpeg;base64,"+base64.StdEncoding.EncodeToString(bannerJPG))
	html = strings.ReplaceAll(html, "__SIDEFOOT__",
		"data:image/jpeg;base64,"+base64.StdEncoding.EncodeToString(sidefootJPG))
	html = strings.ReplaceAll(html, "__ICON__",
		"data:image/png;base64,"+base64.StdEncoding.EncodeToString(iconPNG))
	s.mu.Lock()
	initial, _ := json.Marshal(s.snapshot())
	s.mu.Unlock()
	html = strings.Replace(html, "if(window.__initial)",
		"window.__initial="+string(initial)+";if(window.__initial)", 1)
	w.SetHtml(html)
	w.Run()
	return nil
}
