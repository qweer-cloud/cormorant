//go:build windows

package gui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"cormorant/internal/app"
	"cormorant/internal/atomicfile"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// sortOrder 表格排序方向（原 walk.SortOrder 的本地等价物）。
type sortOrder int

const (
	sortAscending sortOrder = iota
	sortDescending
)

type resultModel struct {
	items []*engine.Finding
}

func (m *resultModel) RowCount() int { return len(m.items) }

func (m *resultModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.items) {
		return ""
	}
	f := m.items[row]
	switch col {
	case 0:
		return cellText(f.Tier)
	case 1:
		return cellText(f.Type)
	case 2:
		return cellText(f.RuleID)
	case 3:
		return fmt.Sprintf("%d", f.Confidence)
	case 4:
		if f.CountUnknown {
			return "未知"
		}
		return fmt.Sprintf("%d", f.Count)
	case 5:
		return cellText(f.Value)
	case 6:
		return cellText(firstLocation(f))
	}
	return ""
}

func (m *resultModel) Sort(col int, order sortOrder) error {
	lessOf := func(a, b *engine.Finding) bool {
		switch col {
		case 0:
			return a.Tier < b.Tier
		case 1:
			return a.Type < b.Type
		case 2:
			return a.RuleID < b.RuleID
		case 3:
			return a.Confidence < b.Confidence
		case 4:
			return a.Count < b.Count
		case 5:
			return a.Value < b.Value
		case 6:
			return firstLocation(a) < firstLocation(b)
		}
		return false
	}
	sort.SliceStable(m.items, func(i, j int) bool {
		a, b := m.items[i], m.items[j]
		if order == sortDescending {
			// 降序交换比较方向；不得用 !less（相等元素双向为 true，
			// 违反严格弱序，B22）。
			return lessOf(b, a)
		}
		return lessOf(a, b)
	})
	return nil
}

func (m *resultModel) SetFindings(items []*engine.Finding) {
	m.items = items
}

// filterState 界面筛选条件（原 walk 控件状态的纯数据等价物）。
type filterState struct {
	tier    int // 0 全部 1 A 2 B 3 C
	conf    int // 0 全部 1 ≥60 2 ≥80 3 ≥90
	verdict int // 0 全部 1 待裁决 2 已确认 3 误报 4 忽略
	report  int // 0 全部 1 未入报告 2 ready 3 已提交 4 已接受 5 已拒绝 6 重复
	hideT   bool
	hideP   bool
	search  string
}

type appState struct {
	mu       sync.Mutex
	filter   filterState
	paths    string
	format   int
	showFull bool // 显示完整值开关（默认打码）
	settings guiSettings
	status   string
	progress int
	selected int
	model    *resultModel
	rep      *report.Report
	current  []*engine.Finding

	// 产品集成层运行时与当前扫描任务（真实任务状态/进度/取消/结果查询）。
	rt       *app.Runtime
	run      *app.Run
	taskID   domain.TaskID
	scanning bool
	note     string
	history  bool // 当前主列表展示的是历史任务落库视图（只读）

	// registry 当前任务关联的注册表行（双状态筛选/标记用，按规则+原始值匹配展示行）。
	registry []service.RegistryDTO
	// allRegistry 本机全库注册表行（概览统计卡用真实数据）。
	allRegistry []service.RegistryDTO
	// mcpRegistry MCP 独立库注册表行（只读合并展示，统计分来源计数）。
	mcpRegistry []service.RegistryDTO
	mcpStatus   mcpDBStatus
	// currentSource 当前结果来源：local / mcp（mcp 只读，禁标记/门禁）。
	currentSource string
	tasks         []taskEntry

	// notify 状态变化后推送给界面（WebView2 层注入；测试可为 nil）。
	notify func()
}

func newAppState(rt *app.Runtime) *appState {
	set := defaultSettings()
	if rt != nil {
		set = loadSettings(rt.DBPath())
	}
	return &appState{
		rt: rt, model: &resultModel{}, selected: -1,
		settings: set, showFull: set.ShowFull,
		filter:   filterState{hideT: set.HideTierC, hideP: set.HidePlacehold},
		status:   "请选择文件或目录，然后点击「开始扫描」。支持 HAR、文本、目录；目录默认纳入 .env（明文落库，可勾选排除），隐藏目录默认跳过。结果默认打码展示，打开「显示完整值」才看明文。",
		progress: 0,
	}
}

func (s *appState) push() {
	if s.notify != nil {
		s.notify()
	}
}

// activeFindings 返回当前报告源（完整原始结果集），过滤由 matchFilter 单独完成。
func (s *appState) activeFindings() []*engine.Finding {
	if s.rep != nil && s.rep.Findings != nil {
		return s.rep.Findings
	}
	return nil
}

func splitPaths(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ';' || r == '\n' || r == '\r' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.Trim(p, `"`))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// appendPath 把新路径并入分号分隔的路径串（按段精确判重，B24）。
func appendPath(old, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return old
	}
	old = strings.TrimSpace(old)
	if old == "" {
		return p
	}
	for _, seg := range strings.Split(old, ";") {
		if strings.TrimSpace(seg) == p {
			return old
		}
	}
	return old + "; " + p
}

// matchFilter 按置信度、级别、待确认/占位开关、双状态与搜索词判断单条
// Finding 是否保留。预览与导出共用同一判断条件。
func (s *appState) matchFilter(f *engine.Finding) bool {
	confIdx, tier := s.filter.conf, s.filter.tier
	if confIdx < 0 || confIdx > 3 {
		confIdx = 0
	}
	if tier < 0 || tier > 3 {
		tier = 0
	}
	confMin := []int{0, 60, 80, 90}[confIdx]
	if confMin > 0 && f.Confidence < confMin {
		return false
	}
	switch tier {
	case 1:
		if f.Tier != "A" {
			return false
		}
	case 2:
		if f.Tier != "B" {
			return false
		}
	case 3:
		if f.Tier != "C" {
			return false
		}
	}
	if s.filter.hideT && f.Tentative {
		return false
	}
	if s.filter.hideP && f.Placeholder {
		return false
	}
	if q := strings.TrimSpace(s.filter.search); q != "" {
		hay := f.Type + "\n" + f.RuleID + "\n" + f.Value + "\n" + firstLocation(f)
		if !strings.Contains(strings.ToLower(hay), strings.ToLower(q)) {
			return false
		}
	}
	// 双状态筛选：未登记注册表的行按 pending/none 处理（旧任务未回填时不消失）。
	entries := s.registryFor(f)
	if idx := s.filter.verdict; idx >= 1 && idx <= 4 {
		want := []domain.Verdict{domain.VerdictPending, domain.VerdictConfirmed,
			domain.VerdictFalsePositive, domain.VerdictIgnored}[idx-1]
		if !registryStateMatch(entries, want, "") {
			return false
		}
	}
	if idx := s.filter.report; idx >= 1 && idx <= 6 {
		want := []domain.ReportStatus{domain.ReportNone, domain.ReportReady, domain.ReportSubmitted,
			domain.ReportAccepted, domain.ReportRejected, domain.ReportDuplicate}[idx-1]
		if !registryStateMatch(entries, "", want) {
			return false
		}
	}
	return true
}

// registryFor 按规则+原始值匹配展示行关联的注册表行（同值多来源可多行）。
func (s *appState) registryFor(f *engine.Finding) []service.RegistryDTO {
	var out []service.RegistryDTO
	for _, r := range s.registry {
		if r.RuleID == f.RuleID && r.Value == f.Value {
			out = append(out, r)
		}
	}
	return out
}

func registryStateMatch(entries []service.RegistryDTO, verdict domain.Verdict, report domain.ReportStatus) bool {
	if len(entries) == 0 {
		return (verdict == "" || verdict == domain.VerdictPending) &&
			(report == "" || report == domain.ReportNone)
	}
	for _, r := range entries {
		if verdict != "" && r.Verdict != verdict {
			continue
		}
		if report != "" && r.ReportStatus != report {
			continue
		}
		return true
	}
	return false
}

// loadRegistry 载入当前任务关联的注册表行（扫描完成/历史载入/标记后调用）。
func (s *appState) loadRegistry() error {
	s.registry = nil
	if s.taskID == "" {
		return nil
	}
	if s.currentSource == taskSourceMCP {
		_, reg, err := loadMCPTaskReport(s.taskID)
		if err != nil {
			return err
		}
		s.registry = reg
		return nil
	}
	if s.rt == nil {
		return nil
	}
	list, err := s.rt.ListRegistry(context.Background(), domain.RegistryFilter{TaskID: s.taskID})
	if err != nil {
		return fmt.Errorf("载入双状态失败：%s", safeAuxDisplay(err.Error()))
	}
	s.registry = list
	return nil
}

// refreshOverview 载入概览页真实数据：本机注册表/任务与 MCP 独立库
// 只读合并的任务/注册表（刷新即可看到 MCP 新任务）。
func (s *appState) refreshOverview() {
	var local []present.SafeTaskSummaryDTO
	if s.rt != nil {
		if list, err := s.rt.ListRegistry(context.Background(), domain.RegistryFilter{}); err == nil {
			s.allRegistry = list
		}
		if list, err := s.rt.HistoryView(context.Background(), 20); err == nil {
			local = list
		}
	}
	mcpTasks, mcpReg, st := loadMCPView(20)
	s.mcpRegistry = mcpReg
	s.mcpStatus = st
	s.tasks = mergeTaskEntries(local, mcpTasks, 40)
}

// selectedRegistryKeys 取选中行关联的去重键；无选中/未登记时返回说明错误。
func (s *appState) selectedRegistryKeys() ([]domain.DedupKey, error) {
	if s.selected < 0 || s.selected >= len(s.current) {
		return nil, fmt.Errorf("请先选中一条结果。")
	}
	var keys []domain.DedupKey
	for _, r := range s.registryFor(s.current[s.selected]) {
		keys = append(keys, r.Key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("该条未登记注册表（旧任务请先用 CLI findings backfill 回填）。")
	}
	return keys, nil
}

// onMarkVerdict 人的真实性裁决（confirmed 无证据出处时服务层拒绝）。
func (s *appState) onMarkVerdict(v domain.Verdict) error {
	if err := checkMarkAllowed(s.currentSource); err != nil {
		return err
	}
	keys, err := s.selectedRegistryKeys()
	if err != nil || s.rt == nil {
		return err
	}
	if _, err := s.rt.MarkRegistryVerdict(context.Background(), keys, v, ""); err != nil {
		return fmt.Errorf("%s", safeAuxDisplay(err.Error()))
	}
	_ = s.loadRegistry()
	s.refreshOverview()
	s.applyFilter()
	return nil
}

// onMarkReport 报告进度流转（ready 不能手工设，界面不提供该按钮）。
func (s *appState) onMarkReport(st domain.ReportStatus) error {
	if err := checkMarkAllowed(s.currentSource); err != nil {
		return err
	}
	keys, err := s.selectedRegistryKeys()
	if err != nil || s.rt == nil {
		return err
	}
	if _, err := s.rt.MarkRegistryReport(context.Background(), keys, st, ""); err != nil {
		return fmt.Errorf("%s", safeAuxDisplay(err.Error()))
	}
	_ = s.loadRegistry()
	s.refreshOverview()
	s.applyFilter()
	return nil
}

// onReportGate 报告就绪门禁：填标题/摘要后跑确定性门禁，全过才写 ready；
// 打回逐项返回归属与修复文案。ready 仍不能手工设。
func (s *appState) onReportGate(title, summary string) (*service.GateResult, error) {
	if err := checkMarkAllowed(s.currentSource); err != nil {
		return nil, err
	}
	keys, err := s.selectedRegistryKeys()
	if err != nil || s.rt == nil {
		return nil, err
	}
	items := make([]service.ReportItem, 0, len(keys))
	for _, k := range keys {
		items = append(items, service.ReportItem{Key: k, Title: title, Summary: summary})
	}
	res, err := s.rt.Service().ApplyReportGate(context.Background(), items, service.GateOptions{})
	if err != nil {
		return nil, fmt.Errorf("门禁执行失败：%s", safeAuxDisplay(err.Error()))
	}
	if res.Pass {
		_ = s.loadRegistry()
		s.refreshOverview()
		s.applyFilter()
	}
	return res, nil
}

func (s *appState) filterFindings(base []*engine.Finding) []*engine.Finding {
	out := make([]*engine.Finding, 0, len(base))
	for _, f := range base {
		if s.matchFilter(f) {
			out = append(out, f)
		}
	}
	return out
}

func (s *appState) filtered() []*engine.Finding {
	return s.filterFindings(s.activeFindings())
}

func (s *appState) applyFilter() {
	s.current = s.filtered()
	if s.model != nil {
		s.model.SetFindings(s.current)
	}
	if s.selected >= len(s.current) {
		s.selected = -1
	}
	if s.rep != nil && !s.scanning {
		s.status = s.statusLineText()
	}
}

// statusLineText 构造主窗口状态栏展示文本（纯函数，不修改 s.taskID）。
// 仅在最终显示边界对外部来源的 s.taskID 复用 cellText 中和控制字符/
// bidi/换行，不掩码秘密值（Warnings 由 appendWarningsSummary 内部处理）。
func (s *appState) statusLineText() string {
	if s.rep == nil {
		return ""
	}
	var line string
	if s.history {
		srcLabel := "本机历史任务"
		if s.currentSource == taskSourceMCP {
			srcLabel = "MCP 历史任务（只读）"
		}
		line = fmt.Sprintf("%s %s（落库原始数据）：发现 %d 条 / 原始命中 %d 处 · 有效命中 %d 处；当前显示 %d 条（共 %d 类）",
			srcLabel, cellText(string(s.taskID)), len(s.activeFindings()), s.rep.Stats.RawHits, s.rep.Stats.EffectiveHits, len(s.current), distinctTypes(s.current))
	} else {
		task := ""
		if s.taskID != "" {
			task = fmt.Sprintf("任务 %s · ", cellText(string(s.taskID)))
		}
		line = fmt.Sprintf("%s扫描完成：%d 个来源 / %d 个片段，原始命中 %d 处 · 有效命中 %d 处；当前显示 %d / %d 条（共 %d 类）",
			task, s.rep.Stats.Sources, s.rep.Stats.Chunks, s.rep.Stats.RawHits, s.rep.Stats.EffectiveHits,
			len(s.current), len(s.activeFindings()), distinctTypes(s.current))
		if s.note != "" {
			line += "（" + s.note + "）"
		}
	}
	if s.rep.Stats.Truncated {
		total := s.rep.Stats.TotalFindings
		if total < s.rep.Stats.Findings {
			total = s.rep.Stats.Findings
		}
		line += fmt.Sprintf("；警告：会话快照已截断，仅展示 %d/%d 条（丢弃 %d 条，可见有效命中 %d 处）",
			s.rep.Stats.Findings, total, s.rep.Stats.DroppedFindingCount, s.rep.Stats.VisibleEffectiveHits)
	}
	if s.rep.Stats.StatsIncomplete {
		line += fmt.Sprintf("；警告：历史数据不完整，%d 条旧记录命中统计未知", s.rep.Stats.UnknownFindingCount)
	}
	line = appendWarningsSummary(line, s.rep.Warnings)
	return line
}

// appendWarningsSummary 把原始告警摘要追加到状态栏文本（仅做控制字符中和）。
func appendWarningsSummary(line string, warnings []string) string {
	if len(warnings) == 0 {
		return line
	}
	first := cellText(warnings[0])
	line += fmt.Sprintf("；解析告警 %d 条：%s", len(warnings), first)
	if len(warnings) > 1 {
		line += " 等"
	}
	return line
}

func distinctTypes(fs []*engine.Finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.Type] = true
	}
	return len(seen)
}

// safeDetail 中和文本中的控制字符/双向文本控制符，保留换行作为多行展示格式。
func safeDetail(s string) string {
	return strings.ReplaceAll(report.SanitizeDisplay(s), "\n", "\r\n")
}

func (s *appState) selectedFinding() *engine.Finding {
	if s.selected < 0 || s.selected >= len(s.current) {
		return nil
	}
	return s.current[s.selected]
}

// detailTextFor 构造单条 Finding 的完整详情文本（仅做展示层控制字符中和，不做二次掩码）。
func detailTextFor(f *engine.Finding) string {
	return detailTextForCore(f)
}

func detailTextForCore(f *engine.Finding) string {
	var b strings.Builder
	countText := fmt.Sprintf("%d", f.Count)
	if f.CountUnknown {
		countText = "未知（历史数据缺少完整命中统计）"
	}
	fmt.Fprintf(&b, "%s  (%s)\r\n分级：%s 类    置信度：%d    出现：%s 处    指纹：%s\r\n",
		cellText(f.Type), cellText(f.RuleID), cellText(f.Tier), f.Confidence, countText, cellText(f.Fingerprint))
	if f.Description != "" {
		fmt.Fprintf(&b, "说明：%s\r\n", cellText(f.Description))
	}
	if len(f.Meta) > 0 {
		b.WriteString("校验：")
		for k, v := range f.Meta {
			fmt.Fprintf(&b, "%s=%s  ", cellText(k), cellText(v))
		}
		b.WriteString("\r\n")
	}
	if f.Tentative || f.Placeholder || f.CountUnknown || f.LocationsTruncatedUnknown {
		flags := []string{}
		if f.Tentative {
			flags = append(flags, "待确认（启发式线索，需人工核实）")
		}
		if f.Placeholder {
			flags = append(flags, "占位示例（通常不是真实泄漏）")
		}
		if f.CountUnknown {
			flags = append(flags, "命中次数未知（旧库历史数据不完整）")
		}
		if f.LocationsTruncatedUnknown {
			flags = append(flags, "位置截断状态未知（旧库历史数据不完整）")
		}
		fmt.Fprintf(&b, "标记：%s\r\n", strings.Join(flags, "；"))
	}
	fmt.Fprintf(&b, "值：%s\r\n\r\n出处：\r\n", cellText(f.Value))
	for i, loc := range f.Locations {
		where := cellText(loc.Source)
		if loc.Path != "" {
			where += " · " + cellText(loc.Path)
		}
		if loc.JSONPath != "" {
			where += " · " + cellText(loc.JSONPath)
		}
		if loc.Line > 0 {
			where += fmt.Sprintf(" 第%d行第%d列", loc.Line, loc.Column)
		}
		if loc.Part != "" && loc.Part != "text" {
			where += " · " + cellText(loc.Part)
		}
		if http := httpSummaryText(loc); http != "" {
			where += " · " + http
		}
		if loc.ByteOffset != nil {
			where += fmt.Sprintf(" · 字节偏移 %d", *loc.ByteOffset)
		}
		fmt.Fprintf(&b, "%d. %s\r\n", i+1, where)
		if loc.Context != "" {
			ctxDisplay := safeDetail(loc.Context)
			fmt.Fprintf(&b, "   %s\r\n", ctxDisplay)
		}
	}
	if !f.CountUnknown && !f.LocationsTruncatedUnknown {
		if extra := f.Count - len(f.Locations); extra > 0 {
			fmt.Fprintf(&b, "… 另有 %d 处相同值已折叠（位置仅保存前 %d 处，Count=%d 为完整有效命中数）\r\n", extra, len(f.Locations), f.Count)
		}
	} else if f.CountUnknown {
		b.WriteString("… 历史数据缺少完整命中统计，无法还原真实命中次数/位置截断状态\r\n")
	}
	return b.String()
}

func (s *appState) ensureRuntime() (*app.Runtime, error) {
	if s.rt != nil {
		return s.rt, nil
	}
	rt, err := app.Open(app.Options{})
	if err != nil {
		return nil, err
	}
	s.rt = rt
	return rt, nil
}

func (s *appState) finishScan() {
	s.scanning = false
	s.progress = 100
}

// safeAuxDisplay 是 GUI 状态栏、进度事件与弹窗共用的辅助文本入口（仅中和控制字符）。
func safeAuxDisplay(s string) string {
	return report.SanitizeDisplay(s)
}

// cancelFailureStatusText 构造取消失败状态栏文本（仅中和控制字符/bidi，不掩码秘密值）。
func cancelFailureStatusText(err error) string {
	return "取消失败：" + safeAuxDisplay(err.Error())
}

// progressStatusText 构造进度/终态状态栏文本（FailReason 原样展示，仅做控制字符中和）。
func progressStatusText(ev service.Event, fallbackTaskID string) string {
	task := string(ev.TaskID)
	if task == "" {
		task = fallbackTaskID
	}
	if ev.Type == service.EventStatus && ev.Status.IsTerminal() {
		status := string(ev.Status)
		if ev.FailReason != "" {
			status += "（" + safeAuxDisplay(ev.FailReason) + "）"
		}
		return fmt.Sprintf("任务 %s 状态：%s", task, status)
	}
	return fmt.Sprintf("任务 %s 运行中：已处理 %d/%d，发现 %d 条，原始命中 %d 处",
		task, ev.Processed, ev.TotalInputs, ev.Findings, ev.RawHits)
}

func (s *appState) updateProgress(ev service.Event) {
	if !s.scanning {
		return
	}
	s.status = progressStatusText(ev, string(s.taskID))
	if ev.TotalInputs > 0 {
		v := ev.Processed * 100 / ev.TotalInputs
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		s.progress = v
	}
}

// clearResults 开始新扫描前清空上一次的结果展示，避免新任务失败/取消时
// 状态栏显示新任务、表格却残留旧任务结果的状态错位。
func (s *appState) clearResults() {
	s.rep = nil
	s.current = nil
	s.registry = nil
	s.taskID = ""
	s.currentSource = ""
	s.history = false
	s.note = ""
	s.selected = -1
	if s.model != nil {
		s.model.SetFindings(nil)
	}
}

// onScan 通过 Service 创建并启动真实扫描任务：显示任务状态/进度，支持取消与结果查询。
// 结果默认打码展示（showFull 开启才明文）。错误经 onError 回调交给界面弹窗。
func (s *appState) onScan(paths []string, excludeEnv, includeHidden bool, onError func(string)) {
	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		return
	}
	if len(paths) == 0 {
		s.mu.Unlock()
		onError("请先选择或输入至少一个文件 / 目录 / HAR 路径。")
		return
	}
	rt, err := s.ensureRuntime()
	if err != nil {
		s.status = "初始化扫描服务失败：" + safeAuxDisplay(err.Error())
		s.mu.Unlock()
		s.push()
		onError(safeAuxDisplay(err.Error()))
		return
	}
	oldRun := s.run
	s.scanning = true
	s.run = nil
	s.note = ""
	s.clearResults()
	s.progress = 0
	s.status = fmt.Sprintf("正在创建扫描任务（%d 个路径）…", len(paths))
	s.mu.Unlock()
	s.push()

	go func() {
		// 释放上一次任务会话，限制内存中会话数据生命周期。
		if oldRun != nil {
			_ = rt.Service().ReleaseSession(context.Background(), oldRun.TaskID, oldRun.SessionID)
		}
		run, serr := rt.Start(context.Background(), app.ScanRequest{
			Name: "gui-scan", InputPaths: paths,
			ExcludeEnv: excludeEnv, IncludeHidden: includeHidden,
		})
		if serr != nil {
			s.mu.Lock()
			s.finishScan()
			msg := safeAuxDisplay(serr.Error())
			s.status = "扫描失败：" + msg
			s.mu.Unlock()
			s.push()
			onError(msg)
			return
		}
		s.mu.Lock()
		s.run = run
		s.taskID = run.TaskID
		s.status = fmt.Sprintf("任务 %s 运行中…", run.TaskID)
		s.mu.Unlock()
		s.push()
		// 订阅 Service 事件，把真实进度同步到界面。
		evCh, unsub := rt.Service().Subscribe(run.TaskID)
		evDone := make(chan struct{})
		go func() {
			defer close(evDone)
			for ev := range evCh {
				s.mu.Lock()
				s.updateProgress(ev)
				s.mu.Unlock()
				s.push()
			}
		}()

		werr := run.Wait(context.Background())
		unsub()
		<-evDone

		var res *app.Result
		var rerr error
		if werr == nil {
			res, rerr = run.Result(context.Background())
		}

		s.mu.Lock()
		defer func() { s.mu.Unlock(); s.push() }()
		s.finishScan()
		if werr != nil {
			msg := safeAuxDisplay(werr.Error())
			s.status = "扫描失败：" + msg
			go onError(msg)
			return
		}
		if res != nil && res.Detail != nil {
			s.taskID = res.Detail.ID
			if res.Detail.Status == domain.TaskStatusCancelled {
				reason := safeAuxDisplay(res.Detail.FailReason)
				if reason == "" {
					reason = "已取消"
				}
				s.status = fmt.Sprintf("任务 %s 已取消（%s）", res.Detail.ID, reason)
				s.refreshOverview()
				return
			}
			if res.Detail.Status != domain.TaskStatusCompleted {
				reason := safeAuxDisplay(res.Detail.FailReason)
				if reason == "" {
					reason = safeAuxDisplay(string(res.Detail.Status))
				}
				s.status = "扫描失败：" + reason
				go onError(reason)
				return
			}
		}
		if rerr != nil || res == nil || res.Report == nil {
			msg := "未返回结果"
			if rerr != nil {
				msg = safeAuxDisplay(rerr.Error())
			}
			s.status = "读取结果失败：" + msg
			go onError(msg)
			return
		}
		s.rep = res.Report
		s.note = ""
		s.currentSource = taskSourceLocal
		_ = s.loadRegistry()
		s.refreshOverview()
		s.applyFilter()
	}()
}

// onCancel 取消当前运行中的扫描任务（经 Service.Cancel 的统一终态线性化路径）。
func (s *appState) onCancel() {
	s.mu.Lock()
	run := s.run
	if !s.scanning || run == nil {
		s.mu.Unlock()
		return
	}
	s.status = fmt.Sprintf("正在取消任务 %s…", run.TaskID)
	s.mu.Unlock()
	s.push()
	go func() {
		cerr := run.Cancel(context.Background(), "user")
		if cerr != nil {
			s.mu.Lock()
			s.status = cancelFailureStatusText(cerr)
			s.mu.Unlock()
			s.push()
		}
	}()
}

// historyListItems 构造历史列表展示行（只做控制字符中和，不做掩码）。
func historyListItems(list []present.SafeTaskSummaryDTO) []string {
	items := make([]string, 0, len(list))
	for _, t := range list {
		status := cellText(string(t.Status))
		if t.FailReason != "" {
			status += "（" + cellText(t.FailReason) + "）"
		}
		items = append(items, fmt.Sprintf("%s  %s  发现 %d / 命中 %d / 告警 %d  %s  %s",
			cellText(string(t.ID)), status, t.TotalFindings, t.TotalRawHits, len(t.Warnings),
			t.CreatedAt.Local().Format("2006-01-02 15:04:05"), cellText(t.InputPath)))
	}
	return items
}

// onHistory 载入指定历史任务的落库结果到主列表（只读视图）。
// MCP 任务经 OpenReadOnly 短暂打开载入，绝不写入 MCP 独立库。
func (s *appState) onHistory(task taskEntry) error {
	if s.scanning {
		return fmt.Errorf("当前有扫描任务正在运行，请等待完成或取消后再查看历史结果。")
	}
	if task.Source == taskSourceMCP {
		rep, reg, rerr := loadMCPTaskReport(task.ID)
		if rerr != nil {
			return rerr
		}
		if s.run != nil && s.rt != nil {
			_ = s.rt.Service().ReleaseSession(context.Background(), s.run.TaskID, s.run.SessionID)
		}
		s.run = nil
		s.clearResults()
		s.taskID = task.ID
		s.currentSource = taskSourceMCP
		s.rep = rep
		s.note = ""
		s.history = true
		s.registry = reg
		s.applyFilter()
		return nil
	}
	rt, err := s.ensureRuntime()
	if err != nil {
		return fmt.Errorf("打开历史记录失败：%s", safeAuxDisplay(err.Error()))
	}
	rep, rerr := rt.TaskReport(context.Background(), task.ID)
	if rerr != nil {
		return fmt.Errorf("读取历史任务失败：%s", safeAuxDisplay(rerr.Error()))
	}
	// 载入历史视图前释放当前任务会话。
	if s.run != nil {
		_ = rt.Service().ReleaseSession(context.Background(), s.run.TaskID, s.run.SessionID)
	}
	s.run = nil
	s.clearResults()
	s.taskID = task.ID
	s.currentSource = taskSourceLocal
	s.rep = rep
	s.note = ""
	s.history = true
	_ = s.loadRegistry()
	s.applyFilter()
	return nil
}

// filterNoteText 描述当前界面过滤条件（供导出报告标注）。
func (s *appState) filterNoteText() string {
	var parts []string
	switch s.filter.tier {
	case 1:
		parts = append(parts, "级别=A")
	case 2:
		parts = append(parts, "级别=B")
	case 3:
		parts = append(parts, "级别=C")
	}
	if s.filter.conf >= 1 && s.filter.conf <= 3 {
		parts = append(parts, fmt.Sprintf("置信度≥%d", []int{0, 60, 80, 90}[s.filter.conf]))
	}
	if s.filter.hideT {
		parts = append(parts, "隐藏待确认")
	}
	if s.filter.hideP {
		parts = append(parts, "隐藏占位示例")
	}
	if len(parts) == 0 {
		return "无过滤"
	}
	return strings.Join(parts, "、")
}

// onExport 导出当前过滤条件下的报告到目录（默认打码；显示完整值开启时明文，确认由界面层先行完成）。
func (s *appState) onExport(dir string, format int) (string, error) {
	srcFindings := s.filterFindings(s.activeFindings())
	if len(srcFindings) == 0 {
		return "", fmt.Errorf("当前没有可导出的结果。")
	}
	path, err := ExportDir(dir, format, srcFindings)
	if err != nil {
		return "", fmt.Errorf("%s", safeAuxDisplay(err.Error()))
	}
	// B23：按导出集（过滤后）重算统计并标注过滤条件，生成时间为导出时刻，
	// 不得复制未过滤 Stats 造成条数与明细不一致。
	rawRep := report.FilteredReport(s.rep, srcFindings, s.filterNoteText())
	if !s.showFull {
		rawRep = report.Masked(rawRep)
	}
	rawRep.Version = app.Version
	if err = writeReportFile(path, format, rawRep); err != nil {
		return "", fmt.Errorf("%s", safeAuxDisplay(err.Error()))
	}
	return path, nil
}

// writeReportFile 先完整渲染到内存，再经 atomicfile 原子替换目标文件
// （临时文件以 O_EXCL + 0600 创建；渲染/写入/替换失败不破坏已有文件）。
// 所有格式直接输出原始数据，保留各自的转义/CSP/公式注入防护。
func writeReportFile(path string, format int, rep *report.Report) error {
	var buf bytes.Buffer
	var err error
	switch format {
	case 0:
		err = report.RenderCSV(&buf, rep)
	case 1:
		err = report.RenderJSON(&buf, rep)
	case 2:
		err = report.RenderMarkdown(&buf, rep)
	case 3:
		err = report.RenderHTML(&buf, rep)
	default:
		return fmt.Errorf("未知导出格式: %d", format)
	}
	if err != nil {
		return err
	}
	return atomicfile.WriteFileWithOpen(path, func(tmpPath string) (*os.File, error) {
		return os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}, func(w io.Writer) error {
		_, werr := w.Write(buf.Bytes())
		return werr
	})
}

// applySetting 改一项设置、立即生效并持久化；未知键返回 false。
func (s *appState) applySetting(key string, v bool) bool {
	switch key {
	case "showFull":
		s.settings.ShowFull, s.showFull = v, v
	case "hideTierC":
		s.settings.HideTierC, s.filter.hideT = v, v
		s.applyFilter()
	case "hidePlacehold":
		s.settings.HidePlacehold, s.filter.hideP = v, v
		s.applyFilter()
	case "excludeEnv":
		s.settings.ExcludeEnv = v
	case "includeHidden":
		s.settings.IncludeHidden = v
	default:
		return false
	}
	if s.rt != nil {
		_ = s.settings.save(s.rt.DBPath())
	}
	return true
}
