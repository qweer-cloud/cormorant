package mcp

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// 多目标分区：一个 MCP 库按 target 分字段，同目标多对话合并（session_id
// 区分来源），不同目标互不串。绑定存服务端连接（Backend 实例）上，
// 不靠 agent 上下文记忆：配置 --target 预绑 > set_target/analyze 显式
// 声明 > 自动推断（HAR host/工作区目录名）只校验拦截与未声明时推断绑定。
// 推断不出写 unassigned 暂存并在 context 头警告，set_target 后认领迁移，
// 结果不丢。子域名归一到主域名（edu.cn 等二级后缀特殊处理）。

const unassignedTarget = "unassigned"

// secondLevelSuffixes 常见二级公共后缀：目标取三段（example.edu.cn 而非 edu.cn）。
var secondLevelSuffixes = map[string]bool{
	"edu.cn": true, "com.cn": true, "net.cn": true, "org.cn": true,
	"gov.cn": true, "ac.cn": true, "mil.cn": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"co.jp": true, "co.kr": true, "com.au": true, "net.au": true,
	"com.tw": true, "edu.tw": true, "com.hk": true, "edu.hk": true,
	"com.sg": true, "co.nz": true, "com.br": true, "com.mx": true,
}

// normalizeTarget 把 host/URL/域名归一到主域名。非法返回 ""。
func normalizeTarget(in string) string {
	s := strings.ToLower(strings.TrimSpace(in))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	// 去端口（不用 net 包：静态安全边界禁止网络导入）。
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i >= 0 {
			s = s[1:i]
		}
	} else if i := strings.LastIndex(s, ":"); i > 0 && strings.Count(s, ":") == 1 {
		port := s[i+1:]
		digits := port != ""
		for _, c := range port {
			if c < '0' || c > '9' {
				digits = false
			}
		}
		if digits {
			s = s[:i]
		}
	}
	s = strings.Trim(s, "[] .")
	if s == "" || strings.ContainsAny(s, " \t_") {
		return ""
	}
	if isIPLiteral(s) {
		return s
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return ""
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	if len(labels) <= 2 {
		return s
	}
	suffix2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if secondLevelSuffixes[suffix2] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

var domainInPathRe = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9-]*\.)+(edu\.cn|com\.cn|net\.cn|org\.cn|gov\.cn|ac\.cn|cn|com|net|org|io|xyz|top|site|online|info|me|cc|tv|gov|edu)`)
var harHostRe = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?::\d+)?[/"\\ ]`)

// inferTarget 从路径目录名（如 <domain>_SRC挖洞）与内联 HAR host 推断目标。
// 恰好一个 distinct 主域名才返回，多个/没有返回 ""（不明确不猜）。
func inferTarget(paths []string, inputs []InlineInput) string {
	found := map[string]bool{}
	for _, p := range paths {
		for _, comp := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
			if m := domainInPathRe.FindString(comp); m != "" {
				if t := normalizeTarget(m); t != "" {
					found[t] = true
				}
			}
		}
	}
	for _, in := range inputs {
		text := in.Text
		if len(text) > 1<<20 {
			text = text[:1<<20]
		}
		for _, m := range harHostRe.FindAllStringSubmatch(text, 64) {
			if t := normalizeTarget(m[1]); t != "" {
				found[t] = true
			}
		}
		if m := domainInPathRe.FindString(in.Path); m != "" {
			if t := normalizeTarget(m); t != "" {
				found[t] = true
			}
		}
	}
	if len(found) != 1 {
		return ""
	}
	for t := range found {
		return t
	}
	return ""
}

// binding 当前连接绑定（target 为空表示未绑定）。
func (b *Backend) binding() (target, source string) {
	b.targetMu.Lock()
	defer b.targetMu.Unlock()
	return b.boundTarget, b.boundSource
}

func (b *Backend) bindTarget(target, source string) {
	b.targetMu.Lock()
	b.boundTarget, b.boundSource = target, source
	b.targetMu.Unlock()
}

// resolveScanTarget 决定本次 analyze 的归属。返回 target 与来源；
// 与已绑定目标冲突（显式声明或推断出别的目标）时拦截报错，不落错分区。
func (b *Backend) resolveScanTarget(explicit string, paths []string, inputs []InlineInput) (string, string, *toolError) {
	bound, boundSource := b.binding()
	inferred := inferTarget(paths, inputs)
	if explicit != "" {
		t := normalizeTarget(explicit)
		if t == "" {
			return "", "", newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "target", "reason": "invalid_target",
				"next": "target 传主域名或子域名如 jwgl.example.edu.cn，服务端归一到 example.edu.cn",
			}, nil)
		}
		if bound != "" && bound != t {
			return "", "", targetMismatchError(bound, t, "显式声明与当前连接绑定不一致")
		}
		if bound == "" {
			b.bindTarget(t, "declared")
		}
		return t, "declared", nil
	}
	if bound != "" {
		if inferred != "" && inferred != bound {
			return "", "", targetMismatchError(bound, inferred, "自动识别到别的目标，疑似串目标，已拦截未落库")
		}
		return bound, boundSource, nil
	}
	if inferred != "" {
		b.bindTarget(inferred, "inferred")
		return inferred, "inferred", nil
	}
	return unassignedTarget, "unassigned", nil
}

func targetMismatchError(bound, other, what string) *toolError {
	return newToolError("INVALID_ARGUMENT", map[string]any{
		"field": "target", "reason": "target_mismatch",
		"current_target": bound, "detected_target": other,
		"what_happened": what, "stored": "未创建任务、未落库",
		"next": "确认目标后新开对话 set_target，或检查 paths/inputs 是否拿错目标的工作区",
	}, nil)
}

// effectiveQueryTarget 查询默认作用域：显式 target 优先（"*"=全部），
// 其次连接绑定，未绑定为全部（""）。
func (b *Backend) effectiveQueryTarget(explicit *string) string {
	if explicit != nil {
		v := strings.TrimSpace(*explicit)
		if v == "*" {
			return ""
		}
		if v == unassignedTarget {
			return unassignedTarget
		}
		return normalizeTarget(v)
	}
	bound, _ := b.binding()
	return bound
}

// contextHeader 每次响应带的上下文头：agent 看到就知道当前目标与下一步。
type contextHeader struct {
	CurrentTarget   string `json:"current_target"`
	BindingSource   string `json:"binding_source"`
	SessionID       string `json:"session_id"`
	UnassignedTasks int    `json:"unassigned_tasks"`
	NextHint        string `json:"next_hint"`
}

func (b *Backend) contextHeader(ctx context.Context) contextHeader {
	bound, source := b.binding()
	h := contextHeader{CurrentTarget: bound, BindingSource: source, SessionID: b.sessionID}
	if h.CurrentTarget == "" {
		h.CurrentTarget = unassignedTarget
		h.BindingSource = "none"
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if rows, err := b.cfg.Service.ListTasks(qctx, domain.TaskFilter{Target: unassignedTarget, Limit: 1000}); err == nil {
		h.UnassignedTasks = len(rows)
	}
	switch {
	case bound == "":
		h.NextHint = "尚未绑定目标：先调 set_target 声明目标再 analyze；未声明扫描会进 unassigned 暂存，set_target 后自动认领"
	case h.UnassignedTasks > 0:
		h.NextHint = "有 unassigned 暂存任务：调 set_target（默认认领）或 list_targets 查看；当前目标进度调 get_context"
	default:
		h.NextHint = "当前目标进度/待处理/未测端点调 get_context；全部目标调 list_targets"
	}
	return h
}

// ---- set_target / list_targets / get_context ----

type SetTargetInput struct {
	Target          string  `json:"target"`
	Note            *string `json:"note,omitempty"`
	ClaimUnassigned *bool   `json:"claim_unassigned,omitempty"`
}

type SetTargetOutput struct {
	Target        string         `json:"target"`
	BindingSource string         `json:"binding_source"`
	ClaimedTasks  int            `json:"claimed_tasks"`
	NoteSaved     bool           `json:"note_saved"`
	NextHint      string         `json:"next_hint"`
	Context       *contextHeader `json:"context,omitempty"`
}

func (b *Backend) SetTarget(ctx context.Context, in SetTargetInput) (*SetTargetOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameSetTarget); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	ts, ok := b.cfg.Service.(targetServiceAPI)
	if !ok {
		return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, nil)
	}
	t := normalizeTarget(in.Target)
	if t == "" || t == unassignedTarget {
		return nil, newToolError("INVALID_ARGUMENT", map[string]any{
			"field": "target", "reason": "invalid_target",
			"next": "target 传主域名或子域名如 jwgl.example.edu.cn，服务端归一到 example.edu.cn",
		}, nil)
	}
	bound, source := b.binding()
	if bound != "" && bound != t && source == "config" {
		return nil, targetMismatchError(bound, t, "配置 --target 预绑不可被 set_target 改绑")
	}
	if in.Note != nil && runeLen(*in.Note) > 4000 {
		return nil, invalidArg("note", "too_long")
	}
	b.bindTarget(t, "declared")
	claimed := 0
	claim := in.ClaimUnassigned == nil || *in.ClaimUnassigned
	qctx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	if claim {
		n, err := ts.ClaimUnassigned(qctx, t)
		if err != nil {
			return nil, mapQueryStoreError(qctx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		claimed = n
	}
	noteSaved := false
	if in.Note != nil {
		if err := ts.SetTargetNote(qctx, t, *in.Note); err != nil {
			return nil, mapQueryStoreError(qctx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		noteSaved = true
	}
	return &SetTargetOutput{
		Target: t, BindingSource: "declared", ClaimedTasks: claimed, NoteSaved: noteSaved,
		NextHint: "已绑定，后续 analyze 自动归入该目标；进度备注用 set_target 的 note 更新，恢复上下文调 get_context",
	}, nil
}

type ListTargetsInput struct{}

type TargetItem struct {
	Target       string   `json:"target"`
	TaskCount    int      `json:"task_count"`
	FindingCount int      `json:"finding_count"`
	PendingCount int      `json:"pending_count"`
	LastTaskID   string   `json:"last_task_id"`
	LastTaskAt   string   `json:"last_task_at"`
	Note         string   `json:"note"`
	Sessions     []string `json:"sessions"`
	Current      bool     `json:"current"`
}

type ListTargetsOutput struct {
	Items    []TargetItem   `json:"items"`
	Returned int            `json:"returned"`
	Context  *contextHeader `json:"context,omitempty"`
}

func (b *Backend) ListTargets(ctx context.Context, _ ListTargetsInput) (*ListTargetsOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameListTargets); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	ts, ok := b.cfg.Service.(targetServiceAPI)
	if !ok {
		return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, nil)
	}
	qctx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	sums, err := ts.ListTargetSummaries(qctx)
	if err != nil {
		return nil, mapQueryStoreError(qctx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	bound, _ := b.binding()
	out := &ListTargetsOutput{Items: []TargetItem{}}
	for _, s := range sums {
		sessions := s.Sessions
		if sessions == nil {
			sessions = []string{}
		}
		out.Items = append(out.Items, TargetItem{
			Target: s.Name, TaskCount: s.TaskCount, FindingCount: s.FindingCount,
			PendingCount: s.PendingCount, LastTaskID: s.LastTaskID,
			LastTaskAt: formatTime(s.LastTaskAt), Note: s.Note,
			Sessions: sessions, Current: s.Name == bound,
		})
	}
	out.Returned = len(out.Items)
	return out, nil
}

type GetContextInput struct {
	Target *string `json:"target,omitempty"`
}

type GetContextOutput struct {
	Target            string         `json:"target"`
	BindingSource     string         `json:"binding_source"`
	Note              string         `json:"note"`
	TaskCount         int            `json:"task_count"`
	FindingCount      int            `json:"finding_count"`
	StatusCounts      map[string]int `json:"status_counts"`
	UntestedEndpoints []string       `json:"untested_endpoints"`
	RecentTaskIDs     []string       `json:"recent_task_ids"`
	NextHint          string         `json:"next_hint"`
	Context           *contextHeader `json:"context,omitempty"`
}

func (b *Backend) GetContext(ctx context.Context, in GetContextInput) (*GetContextOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameGetContext); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	target := b.effectiveQueryTarget(in.Target)
	bound, source := b.binding()
	if target == "" {
		return nil, newToolError("INVALID_ARGUMENT", map[string]any{
			"field": "target", "reason": "no_target_bound",
			"what_happened": "当前连接未绑定目标，也未传 target",
			"stored":        "未写入任何数据",
			"next":          "先调 list_targets 看已有目标，再 set_target 声明，或给 get_context 传 target",
		}, nil)
	}
	ts, ok := b.cfg.Service.(targetServiceAPI)
	if !ok {
		return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, nil)
	}
	qctx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	sums, err := ts.ListTargetSummaries(qctx)
	if err != nil {
		return nil, mapQueryStoreError(qctx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	out := &GetContextOutput{
		Target: target, BindingSource: source,
		StatusCounts: map[string]int{}, UntestedEndpoints: []string{}, RecentTaskIDs: []string{},
	}
	if target != bound {
		out.BindingSource = "explicit"
	}
	for _, s := range sums {
		if s.Name == target {
			out.Note = s.Note
			out.TaskCount = s.TaskCount
			out.FindingCount = s.FindingCount
			break
		}
	}
	for _, v := range []domain.Verdict{domain.VerdictPending, domain.VerdictConfirmed, domain.VerdictFalsePositive, domain.VerdictIgnored} {
		rows, err := b.cfg.Service.ListRegistry(qctx, domain.RegistryFilter{
			Target: target, Verdicts: []domain.Verdict{v}, Limit: 5000,
		})
		if err == nil {
			out.StatusCounts[string(v)] = len(rows)
		}
	}
	// 未测端点：该目标 js_api_endpoint 中注册表仍 pending 的（近似口径，
	// 离线工具无法证明测没测过，以双状态为准）。
	endpoints, err := b.cfg.Service.ListFindings(qctx, domain.FindingFilter{
		Target: target, RuleIDs: []string{"js_api_endpoint"}, Limit: 500,
	})
	if err == nil {
		seen := map[string]bool{}
		for _, f := range endpoints {
			if isReferenceFinding(f) || seen[f.Value] {
				continue
			}
			seen[f.Value] = true
			out.UntestedEndpoints = append(out.UntestedEndpoints, f.Value)
			if len(out.UntestedEndpoints) >= 50 {
				break
			}
		}
		sort.Strings(out.UntestedEndpoints)
	}
	tasks, err := b.cfg.Service.ListTasks(qctx, domain.TaskFilter{Target: target, Limit: 10})
	if err == nil {
		for _, t := range tasks {
			out.RecentTaskIDs = append(out.RecentTaskIDs, string(t.ID))
		}
	}
	out.NextHint = "继续：list_findings（默认当前目标）看发现，list_finding_status 看双状态；做到哪了用 set_target note 存进度"
	return out, nil
}

// isReferenceFinding 引用类端点（script src/裸字符串/location/配置 URL），
// 默认不进接口列表，include_references=true 才返回。
func isReferenceFinding(f service.FindingDTO) bool {
	if f.RuleID != "js_api_endpoint" {
		return false
	}
	kind := f.Meta["source_kind"]
	if kind == "" {
		kind = f.Meta["endpoint_kind"]
	}
	switch kind {
	case "bare_url_reference", "location_reference", "configured_url", "url_reference":
		return true
	}
	switch f.Meta["match_type"] {
	case "scriptSrc", "stringLiteral", "location.assign", "location.replace",
		"locationAssignment", "configObject", "strictLiteral":
		return true
	}
	return false
}

var (
	inputSchemaSetTarget    = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["target"],"properties":{"target":{"type":"string","maxLength":253,"description":"目标域名（子域名自动归一到主域名，edu.cn 等二级后缀特殊处理）"},"note":{"type":"string","maxLength":4000,"description":"可选进度备注（做到哪/卡在哪/下一步），重连后 get_context 回显"},"claim_unassigned":{"type":"boolean","description":"是否认领 unassigned 暂存任务到该目标，默认 true"}}}`)
	outputSchemaSetTarget   = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["target","binding_source","claimed_tasks","note_saved","next_hint"],"properties":{"target":{"type":"string"},"binding_source":{"type":"string"},"claimed_tasks":{"type":"integer"},"note_saved":{"type":"boolean"},"next_hint":{"type":"string"}}}`)
	inputSchemaListTargets  = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)
	outputSchemaListTargets = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["items","returned"],"properties":{"items":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["target","task_count","finding_count","pending_count","last_task_id","last_task_at","note","sessions","current"],"properties":{"target":{"type":"string"},"task_count":{"type":"integer"},"finding_count":{"type":"integer"},"pending_count":{"type":"integer"},"last_task_id":{"type":"string"},"last_task_at":{"type":"string"},"note":{"type":"string"},"sessions":{"type":"array","items":{"type":"string"}},"current":{"type":"boolean"}}}},"returned":{"type":"integer"}}}`)
	inputSchemaGetContext   = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string","maxLength":253,"description":"可选，默认当前绑定目标"}}}`)
	outputSchemaGetContext  = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["target","binding_source","note","task_count","finding_count","status_counts","untested_endpoints","recent_task_ids","next_hint"],"properties":{"target":{"type":"string"},"binding_source":{"type":"string"},"note":{"type":"string"},"task_count":{"type":"integer"},"finding_count":{"type":"integer"},"status_counts":{"type":"object","additionalProperties":{"type":"integer"}},"untested_endpoints":{"type":"array","items":{"type":"string"}},"recent_task_ids":{"type":"array","items":{"type":"string"}},"next_hint":{"type":"string"}}}`)
)

// isIPLiteral 手工判定 IPv4/IPv6 字面量（避免导入 net）。
func isIPLiteral(s string) bool {
	if strings.Contains(s, ":") {
		for _, c := range s {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == ':' || c == '.') {
				return false
			}
		}
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// setContextHeader 各输出类型统一注入 context 头（不用 reflect）。
func (o *AnalyzeOutput) setContextHeader(h *contextHeader)           { o.Context = h }
func (o *GetTaskStatusOutput) setContextHeader(h *contextHeader)     { o.Context = h }
func (o *CancelTaskOutput) setContextHeader(h *contextHeader)        { o.Context = h }
func (o *ListTasksOutput) setContextHeader(h *contextHeader)         { o.Context = h }
func (o *ListFindingsOutput) setContextHeader(h *contextHeader)      { o.Context = h }
func (o *GetFindingOutput) setContextHeader(h *contextHeader)        { o.Context = h }
func (o *GetEvidenceOutput) setContextHeader(h *contextHeader)       { o.ContextHeader = h }
func (o *ListRulesOutput) setContextHeader(h *contextHeader)         { o.Context = h }
func (o *SetTargetOutput) setContextHeader(h *contextHeader)         { o.Context = h }
func (o *ListTargetsOutput) setContextHeader(h *contextHeader)       { o.Context = h }
func (o *GetContextOutput) setContextHeader(h *contextHeader)        { o.Context = h }
func (o *ListFindingStatusOutput) setContextHeader(h *contextHeader) { o.Context = h }
func (o *ReportGateOutput) setContextHeader(h *contextHeader)        { o.Context = h }
func (o *MarkFindingStatusOutput) setContextHeader(h *contextHeader) { o.Context = h }
