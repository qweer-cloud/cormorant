package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// 双状态与报告门禁工具（批次 3/4 接线）。三个工具只暴露注册表元数据
// （去重键/规则/严重度/双状态/次数），不返回原始值、来源路径与备注，
// 因此不依赖 raw scope；原始值仍走 list_findings/get_evidence 的既有
// 权限。check_report_gate 只检查不写状态（read）；mark_finding_status
// 写状态（write），真实性标记记为 AI（actor=ai，不覆盖人的裁决），
// report_status=ready 不能手工设，只能带标题摘要走门禁、全过才写入。

type ListFindingStatusInput struct {
	Target         *string  `json:"target,omitempty"`
	Verdicts       []string `json:"verdicts,omitempty"`
	ReportStatuses []string `json:"report_statuses,omitempty"`
	RuleIDs        []string `json:"rule_ids,omitempty"`
	Limit          *int     `json:"limit,omitempty"`
}

type FindingStatusItem struct {
	DedupKey        string `json:"dedup_key"`
	FindingID       string `json:"finding_id"`
	RuleID          string `json:"rule_id"`
	Category        string `json:"category"`
	Severity        string `json:"severity"`
	Verdict         string `json:"verdict"`
	AIVerdict       string `json:"ai_verdict"`
	HumanVerdict    string `json:"human_verdict,omitempty"`
	ReportStatus    string `json:"report_status"`
	SeenCount       int    `json:"seen_count"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	EvidencePresent bool   `json:"evidence_present"`
	// SourceCount 同一发现的来源数（等价类大小）：>1 时 dedup_key 为
	// 代表键，组内任意来源键传给 mark/gate 效果相同。
	SourceCount int `json:"source_count"`
}

type ListFindingStatusOutput struct {
	Items    []FindingStatusItem `json:"items"`
	Returned int                 `json:"returned"`
	Context  *contextHeader      `json:"context,omitempty"`
}

type ReportGateItemInput struct {
	DedupKey string `json:"dedup_key"`
	Title    string `json:"title"`
	Summary  string `json:"summary"`
}

type CheckReportGateInput struct {
	Items         []ReportGateItemInput `json:"items"`
	MinSeverity   *string               `json:"min_severity,omitempty"`
	Round         *int                  `json:"round,omitempty"`
	PrevFailures  *int                  `json:"prev_failures,omitempty"`
	PrevFailedIDs []string              `json:"prev_failed_ids,omitempty"`
	Override      *bool                 `json:"override,omitempty"`
}

type GateCheckItem struct {
	DedupKey string `json:"dedup_key"`
	Check    string `json:"check"`
	Pass     bool   `json:"pass"`
	Owner    string `json:"owner"`
	Fix      string `json:"fix"`
}

type GateItemStateItem struct {
	DedupKey     string `json:"dedup_key"`
	RuleID       string `json:"rule_id"`
	Severity     string `json:"severity"`
	Verdict      string `json:"verdict"`
	ReportStatus string `json:"report_status"`
}

type ReportGateOutput struct {
	Pass        bool                `json:"pass"`
	Applied     bool                `json:"applied"`
	Round       int                 `json:"round"`
	Failed      int                 `json:"failed"`
	FailedIDs   []string            `json:"failed_ids"`
	Stop        bool                `json:"stop"`
	StopReason  string              `json:"stop_reason"`
	Override    bool                `json:"override"`
	MinSeverity string              `json:"min_severity"`
	Items       []GateItemStateItem `json:"items"`
	Checks      []GateCheckItem     `json:"checks"`
	Context     *contextHeader      `json:"context,omitempty"`
}

type MarkFindingStatusInput struct {
	DedupKeys     []string              `json:"dedup_keys"`
	Verdict       *string               `json:"verdict,omitempty"`
	ReportStatus  *string               `json:"report_status,omitempty"`
	Note          *string               `json:"note,omitempty"`
	Items         []ReportGateItemInput `json:"items,omitempty"`
	MinSeverity   *string               `json:"min_severity,omitempty"`
	Round         *int                  `json:"round,omitempty"`
	PrevFailures  *int                  `json:"prev_failures,omitempty"`
	PrevFailedIDs []string              `json:"prev_failed_ids,omitempty"`
	Override      *bool                 `json:"override,omitempty"`
}

type MarkFindingStatusOutput struct {
	Items   []FindingStatusItem `json:"items"`
	Gate    *ReportGateOutput   `json:"gate"`
	Context *contextHeader      `json:"context,omitempty"`
}

var gateItemSchema = `{"type":"object","additionalProperties":false,"required":["dedup_key","title","summary"],"properties":{"dedup_key":{"type":"string","pattern":"^[0-9a-f]{32}$","description":"去重键（多来源键等价，任意一个均可）"},"title":{"type":"string","maxLength":500,"description":"报告标题：写清受影响对象与影响，裸规则名会被门禁打回"},"summary":{"type":"string","maxLength":4000,"description":"报告摘要：写清证据位置、泄露内容与可造成的影响"}}}`

var gateRoundProps = `"min_severity":{"type":"string","enum":["critical","high","medium","low","info"],"description":"严重度门槛，默认 medium（中危以下不进可交集合）；调低须人显式确认"},"round":{"type":"integer","minimum":1,"description":"当前改报告轮次，从 1 起，默认 1"},"prev_failures":{"type":"integer","minimum":0,"description":"上一轮门禁失败项数（failed），用于判断失败是否严格减少"},"prev_failed_ids":{"type":"array","maxItems":500,"items":{"type":"string","maxLength":128},"description":"上一轮失败项标识 failed_ids 原样回传，用于识别同问题重复"},"override":{"type":"boolean","description":"人显式要求继续改时传 true：解除 stop 并记录在输出，不绕过门禁、不能直接写 ready"}`

var inputSchemaListFindingStatus = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"properties":{"target":{"type":"string","maxLength":253,"description":"可选目标分区，默认当前绑定目标，* 为全部"},"verdicts":{"type":"array","maxItems":4,"items":{"type":"string","enum":["pending","confirmed","false_positive","ignored"]},"description":"按生效真实性过滤（人的裁决优先于 AI 标记）"},"report_statuses":{"type":"array","maxItems":6,"items":{"type":"string","enum":["none","ready","submitted","accepted","rejected","duplicate"]},"description":"按报告进度过滤（none 未进报告集合，ready 已过门禁待交）"},"rule_ids":{"type":"array","maxItems":32,"items":{"type":"string","maxLength":64},"description":"按规则 ID 过滤（取值见 list_rules 的 rule_id）"},"limit":{"type":"integer","minimum":1,"maximum":200,"description":"返回条数上限，默认 20"}}}`)

var findingStatusItemSchema = `{"type":"object","additionalProperties":false,"required":["dedup_key","finding_id","rule_id","category","severity","verdict","ai_verdict","report_status","seen_count","first_seen","last_seen","evidence_present"],"properties":{"dedup_key":{"type":"string"},"finding_id":{"type":"string","description":"最近关联 finding_id，与 list_findings 的 dedup_keys 互查"},"rule_id":{"type":"string"},"category":{"type":"string"},"severity":{"type":"string"},"verdict":{"type":"string","description":"生效真实性（人优先）"},"ai_verdict":{"type":"string"},"human_verdict":{"type":"string","description":"空串表示人尚未裁决"},"report_status":{"type":"string"},"seen_count":{"type":"integer"},"first_seen":{"type":"string"},"last_seen":{"type":"string"},"evidence_present":{"type":"boolean","description":"是否有关联证据出处（标 confirmed 的前提）"},"source_count":{"type":"integer","description":"来源数，>1 时任意来源键等价"}}}`

var outputSchemaListFindingStatus = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":["items","returned"],"properties":{"items":{"type":"array","items":` + findingStatusItemSchema + `},"returned":{"type":"integer"}}}`)

var inputSchemaCheckReportGate = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":["items"],"properties":{"items":{"type":"array","minItems":1,"maxItems":100,"items":` + gateItemSchema + `,"description":"拟提交报告的 finding 集合：每项 dedup_key（list_finding_status 返回）+ 标题 + 摘要"},` + gateRoundProps + `}}`)

var reportGateOutputSchema = `{"type":"object","additionalProperties":false,"required":["pass","applied","round","failed","failed_ids","stop","stop_reason","override","min_severity","items","checks"],"properties":{"pass":{"type":"boolean"},"applied":{"type":"boolean","description":"是否已写入 ready（check_report_gate 恒为 false）"},"round":{"type":"integer"},"failed":{"type":"integer"},"failed_ids":{"type":"array","items":{"type":"string"}},"stop":{"type":"boolean","description":"轮次协议要求停下交人"},"stop_reason":{"type":"string"},"override":{"type":"boolean"},"min_severity":{"type":"string"},"items":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["dedup_key","rule_id","severity","verdict","report_status"],"properties":{"dedup_key":{"type":"string"},"rule_id":{"type":"string"},"severity":{"type":"string"},"verdict":{"type":"string"},"report_status":{"type":"string"}}}},"checks":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["dedup_key","check","pass","owner","fix"],"properties":{"dedup_key":{"type":"string"},"check":{"type":"string"},"pass":{"type":"boolean"},"owner":{"type":"string","description":"失败归属：text 改文本/集合能解决，operator 得人补证据或复核"},"fix":{"type":"string","description":"具体修复文案"}}}}}}`

var outputSchemaCheckReportGate = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema",` + reportGateOutputSchema[1:])

var inputSchemaMarkFindingStatus = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":["dedup_keys"],"properties":{"dedup_keys":{"type":"array","minItems":1,"maxItems":100,"items":{"type":"string","pattern":"^[0-9a-f]{32}$"},"description":"去重键列表（多来源键等价，任意一个整组生效）"},"verdict":{"type":"string","enum":["pending","confirmed","false_positive","ignored"],"description":"真实性标记，记为 AI 标记（不覆盖人的裁决）；confirmed 要求有关联证据出处"},"report_status":{"type":"string","enum":["none","ready","submitted","accepted","rejected","duplicate"],"description":"报告进度流转；ready 不能手工设，须同时给 items 走门禁全过才写入"},"note":{"type":"string","maxLength":500,"description":"可选标记备注（不回显在双状态只读结果中）"},"items":{"type":"array","minItems":1,"maxItems":100,"items":` + gateItemSchema + `,"description":"report_status=ready 时必填：待交集合及标题摘要，门禁全过才写 ready"},` + gateRoundProps + `}}`)

var outputSchemaMarkFindingStatus = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":["items","gate"],"properties":{"items":{"type":"array","items":` + findingStatusItemSchema + `},"gate":{"anyOf":[` + reportGateOutputSchema + `,{"type":"null"}],"description":"走门禁写 ready 时的门禁结果；其他标记为 null。gate.pass=false 时未写 ready"}}}`)

func statusItem(r service.RegistryDTO) FindingStatusItem {
	return FindingStatusItem{
		DedupKey: string(r.Key), FindingID: string(r.LastFindingID),
		RuleID: r.RuleID, Category: r.Category,
		Severity: string(r.Severity), Verdict: string(r.Verdict),
		AIVerdict: string(r.AIVerdict), HumanVerdict: string(r.HumanVerdict),
		ReportStatus: string(r.ReportStatus), SeenCount: r.SeenCount,
		FirstSeen: formatTime(r.FirstSeen), LastSeen: formatTime(r.LastSeen),
		EvidencePresent: r.EvidenceRef != "",
		SourceCount:     max(r.SourceCount, 1),
	}
}

// collapseStatusItems 把等价类多来源行折叠为一条：同一发现只出现
// 一次，dedup_key 用代表键（组内最小），seen_count 求和、时间取
// 跨度、证据任一有即有。双状态已是服务层合并值，各行一致。
func collapseStatusItems(list []service.RegistryDTO) []FindingStatusItem {
	var order []domain.DedupKey
	byGroup := map[domain.DedupKey]*FindingStatusItem{}
	latest := map[domain.DedupKey]service.RegistryDTO{}
	earliest := map[domain.DedupKey]service.RegistryDTO{}
	for _, r := range list {
		gk := r.GroupKey
		if gk == "" {
			gk = r.Key
		}
		it, ok := byGroup[gk]
		if !ok {
			item := statusItem(r)
			item.DedupKey = string(gk)
			byGroup[gk] = &item
			latest[gk] = r
			earliest[gk] = r
			order = append(order, gk)
			continue
		}
		it.SeenCount += r.SeenCount
		if r.FirstSeen.Before(earliest[gk].FirstSeen) {
			earliest[gk] = r
			it.FirstSeen = formatTime(r.FirstSeen)
		}
		if r.LastSeen.After(latest[gk].LastSeen) {
			latest[gk] = r
			it.LastSeen = formatTime(r.LastSeen)
			it.FindingID = string(r.LastFindingID)
		}
		if r.EvidenceRef != "" {
			it.EvidencePresent = true
		}
		if r.SourceCount > it.SourceCount {
			it.SourceCount = r.SourceCount
		}
	}
	out := make([]FindingStatusItem, 0, len(order))
	for _, gk := range order {
		out = append(out, *byGroup[gk])
	}
	return out
}

func gateOutput(res *service.GateResult) *ReportGateOutput {
	out := &ReportGateOutput{
		Pass: res.Pass, Applied: res.Applied, Round: res.Round,
		Failed: res.Failed, FailedIDs: res.FailedIDs, Stop: res.Stop,
		StopReason: res.StopReason, Override: res.Override,
		MinSeverity: string(res.MinSeverity),
		Items:       []GateItemStateItem{}, Checks: []GateCheckItem{},
	}
	if out.FailedIDs == nil {
		out.FailedIDs = []string{}
	}
	for _, it := range res.Items {
		out.Items = append(out.Items, GateItemStateItem{
			DedupKey: string(it.Key), RuleID: it.RuleID, Severity: string(it.Severity),
			Verdict: string(it.Verdict), ReportStatus: string(it.ReportStatus),
		})
	}
	for _, c := range res.Checks {
		out.Checks = append(out.Checks, GateCheckItem{
			DedupKey: string(c.Key), Check: c.Check, Pass: c.Pass, Owner: c.Owner, Fix: c.Fix,
		})
	}
	return out
}

func invalidArg(field, reason string) *toolError {
	return newToolError("INVALID_ARGUMENT", map[string]any{"field": field, "reason": reason}, nil)
}

// mapMarkError 把服务层双状态规则拒绝映射为固定错误信封（不透传原文）。
func mapMarkError(err error) *toolError {
	switch {
	case errors.Is(err, service.ErrReportReadyGateOnly):
		return invalidArg("report_status", "ready_gate_only")
	case errors.Is(err, service.ErrConfirmedNeedsEvidence):
		return invalidArg("verdict", "confirmed_needs_evidence")
	case errors.Is(err, domain.ErrNotFound):
		return invalidArg("dedup_keys", "not_found")
	case errors.Is(err, domain.ErrInvalidTransition):
		return invalidArg("report_status", "invalid_transition")
	case errors.Is(err, domain.ErrInvalidArgument):
		return invalidArg("dedup_keys", "invalid_value")
	default:
		return nil
	}
}

func parseGateItems(in []ReportGateItemInput) ([]service.ReportItem, *toolError) {
	if len(in) == 0 || len(in) > 100 {
		return nil, invalidArg("items", "out_of_range")
	}
	items := make([]service.ReportItem, 0, len(in))
	for _, it := range in {
		k := domain.DedupKey(strings.ToLower(strings.TrimSpace(it.DedupKey)))
		if !k.Valid() {
			return nil, invalidArg("items", "invalid_dedup_key")
		}
		// Backend 层复检 schema 长度上限（不依赖 SDK 校验，D-23）；
		// 否则直调超长只会被服务层以 dedup_keys 字段误报。
		if runeLen(it.Title) > 500 {
			return nil, invalidArg("items", "title_too_long")
		}
		if runeLen(it.Summary) > 4000 {
			return nil, invalidArg("items", "summary_too_long")
		}
		items = append(items, service.ReportItem{Key: k, Title: it.Title, Summary: it.Summary})
	}
	return items, nil
}

func gateOpts(minSev *string, round, prevFailures *int, prevIDs []string, override *bool) (service.GateOptions, *toolError) {
	// Backend 层复检 schema 上限（prev_failed_ids maxItems 500/项 128）。
	if len(prevIDs) > 500 {
		return service.GateOptions{}, invalidArg("prev_failed_ids", "out_of_range")
	}
	for _, id := range prevIDs {
		if len(id) > 128 {
			return service.GateOptions{}, invalidArg("prev_failed_ids", "out_of_range")
		}
	}
	opts := service.GateOptions{PrevFailedIDs: prevIDs}
	if minSev != nil {
		sev := domain.Severity(*minSev)
		if !sev.Valid() {
			return opts, invalidArg("min_severity", "invalid_value")
		}
		opts.MinSeverity = sev
	}
	if round != nil {
		if *round < 1 {
			return opts, invalidArg("round", "out_of_range")
		}
		opts.Round = *round
	}
	if prevFailures != nil {
		if *prevFailures < 0 {
			return opts, invalidArg("prev_failures", "out_of_range")
		}
		opts.PrevFailures = prevFailures
	}
	if override != nil {
		opts.Override = *override
	}
	return opts, nil
}

func (b *Backend) ListFindingStatus(ctx context.Context, in ListFindingStatusInput) (*ListFindingStatusOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameListFindingStatus); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	// Backend 层复检 schema 数量上限（verdicts 4/report_statuses 6/
	// rule_ids 32），直调不得绕过 SDK 校验灌入无界过滤列表。
	if len(in.Verdicts) > 4 {
		return nil, invalidArg("verdicts", "out_of_range")
	}
	if len(in.ReportStatuses) > 6 {
		return nil, invalidArg("report_statuses", "out_of_range")
	}
	if len(in.RuleIDs) > 32 {
		return nil, invalidArg("rule_ids", "out_of_range")
	}
	limit := 20
	filter := domain.RegistryFilter{Target: b.effectiveQueryTarget(in.Target)}
	for _, v := range in.Verdicts {
		if !domain.Verdict(v).Valid() {
			return nil, invalidArg("verdicts", "invalid_value")
		}
		filter.Verdicts = append(filter.Verdicts, domain.Verdict(v))
	}
	for _, s := range in.ReportStatuses {
		if !domain.ReportStatus(s).Valid() {
			return nil, invalidArg("report_statuses", "invalid_value")
		}
		filter.ReportStatuses = append(filter.ReportStatuses, domain.ReportStatus(s))
	}
	// 未知 rule_id 与 list_findings 一致报 INVALID_ARGUMENT 并附可用
	// 列表，绝不返回假空列表让 agent 误判无此状态行。
	for _, id := range in.RuleIDs {
		if id == "" || len(id) > 64 {
			return nil, invalidArg("rule_ids", "out_of_range")
		}
		if !b.ruleIDs[id] {
			return nil, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "rule_ids", "reason": "range", "allowed_values": b.sortedRuleIDs,
			}, nil)
		}
	}
	filter.RuleIDs = in.RuleIDs
	if in.Limit != nil {
		if *in.Limit < 1 || *in.Limit > 200 {
			return nil, invalidArg("limit", "out_of_range")
		}
		limit = *in.Limit
	}
	// 多取行再按等价类折叠，避免同组多来源行挤占 limit 名额。
	filter.Limit = limit * 8
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	list, err := b.cfg.Service.ListRegistry(queryCtx, filter)
	if err != nil {
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	out := &ListFindingStatusOutput{Items: collapseStatusItems(list)}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
	}
	out.Returned = len(out.Items)
	return out, nil
}

func (b *Backend) CheckReportGate(ctx context.Context, in CheckReportGateInput) (*ReportGateOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameCheckReportGate); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	items, te := parseGateItems(in.Items)
	if te != nil {
		return nil, te
	}
	opts, te := gateOpts(in.MinSeverity, in.Round, in.PrevFailures, in.PrevFailedIDs, in.Override)
	if te != nil {
		return nil, te
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	res, err := b.cfg.Service.CheckReportGate(queryCtx, items, opts)
	if err != nil {
		if te := mapMarkError(err); te != nil {
			return nil, te
		}
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	return gateOutput(res), nil
}

func (b *Backend) MarkFindingStatus(ctx context.Context, in MarkFindingStatusInput) (*MarkFindingStatusOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameMarkFindingStatus); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	// --read-only 不注册写任务工具；状态标记同属写操作，一并拒绝。
	if !b.scopeAllowed(scopeTaskOps) {
		return nil, b.permissionErrorCtx(ctx, toolNameMarkFindingStatus, scopeTaskOps, "")
	}
	if len(in.DedupKeys) == 0 || len(in.DedupKeys) > 100 {
		return nil, invalidArg("dedup_keys", "out_of_range")
	}
	var keys []domain.DedupKey
	for _, s := range in.DedupKeys {
		k := domain.DedupKey(strings.ToLower(strings.TrimSpace(s)))
		if !k.Valid() {
			return nil, invalidArg("dedup_keys", "invalid_dedup_key")
		}
		keys = append(keys, k)
	}
	if in.Verdict == nil && in.ReportStatus == nil {
		return nil, invalidArg("verdict", "verdict_or_report_status_required")
	}
	note := ""
	if in.Note != nil {
		// Backend 层复检 schema 上限（note maxLength 500）。
		if runeLen(*in.Note) > 500 {
			return nil, invalidArg("note", "out_of_range")
		}
		note = *in.Note
	}
	// 全部入参校验与状态预检必须在任何写入之前完成：verdict 与
	// report_status 是两次独立服务调用，若先写 verdict 再发现
	// report_status 非法/流转不合法，调用方收到 INVALID_ARGUMENT
	// 却已改了状态（部分写）。
	var verdict domain.Verdict
	if in.Verdict != nil {
		verdict = domain.Verdict(*in.Verdict)
		if !verdict.Valid() {
			return nil, invalidArg("verdict", "invalid_value")
		}
	}
	var status domain.ReportStatus
	var gateItems []service.ReportItem
	var gateOptions service.GateOptions
	if in.ReportStatus != nil {
		status = domain.ReportStatus(*in.ReportStatus)
		if !status.Valid() {
			return nil, invalidArg("report_status", "invalid_value")
		}
		if status == domain.ReportReady {
			items, te := parseGateItems(in.Items)
			if te != nil {
				return nil, te
			}
			opts, te := gateOpts(in.MinSeverity, in.Round, in.PrevFailures, in.PrevFailedIDs, in.Override)
			if te != nil {
				return nil, te
			}
			gateItems, gateOptions = items, opts
		}
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()
	// 预检存在性/confirmed 证据/流转合法性，与服务层规则对齐；
	// 仅 ready 且无 verdict 时不存在键保留门禁 exists 检查语义
	// （gate.pass=false 而非工具错误），不在此拦截。
	seenKeys := map[domain.DedupKey]bool{}
	for _, k := range keys {
		if seenKeys[k] {
			continue
		}
		seenKeys[k] = true
		dto, err := b.cfg.Service.GetRegistry(queryCtx, k)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				if in.Verdict == nil && status == domain.ReportReady {
					continue
				}
				return nil, invalidArg("dedup_keys", "not_found")
			}
			return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		if verdict == domain.VerdictConfirmed && dto.EvidenceRef == "" {
			return nil, invalidArg("verdict", "confirmed_needs_evidence")
		}
		if in.ReportStatus != nil && dto.ReportStatus != status {
			if status == domain.ReportReady {
				if dto.ReportStatus != domain.ReportNone {
					return nil, invalidArg("report_status", "invalid_transition")
				}
			} else if !domain.CanTransitionReport(dto.ReportStatus, status) {
				return nil, invalidArg("report_status", "invalid_transition")
			}
		}
	}

	// 门禁待交集合须与 dedup_keys 同组：等价类内任意来源键互认，
	// 按代表键（group_key）比集合，不要求字面键相同。
	if status == domain.ReportReady {
		groupSet := func(ks []domain.DedupKey) (map[domain.DedupKey]bool, *toolError) {
			set := map[domain.DedupKey]bool{}
			for _, k := range ks {
				dto, err := b.cfg.Service.GetRegistry(queryCtx, k)
				if err != nil {
					if errors.Is(err, domain.ErrNotFound) {
						set[k] = true // 不存在键保留门禁 exists 语义
						continue
					}
					return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
				}
				gk := dto.GroupKey
				if gk == "" {
					gk = dto.Key
				}
				set[gk] = true
			}
			return set, nil
		}
		keyGroups, te := groupSet(keys)
		if te != nil {
			return nil, te
		}
		itemKeys := make([]domain.DedupKey, 0, len(gateItems))
		for _, it := range gateItems {
			itemKeys = append(itemKeys, it.Key)
		}
		itemGroups, te := groupSet(itemKeys)
		if te != nil {
			return nil, te
		}
		if len(keyGroups) != len(itemGroups) {
			return nil, invalidArg("items", "dedup_keys_mismatch")
		}
		for gk := range keyGroups {
			if !itemGroups[gk] {
				return nil, invalidArg("items", "dedup_keys_mismatch")
			}
		}
	}

	out := &MarkFindingStatusOutput{Items: []FindingStatusItem{}}
	var updated []service.RegistryDTO
	if in.Verdict != nil {
		// actor 固定 AI：MCP 调用方是 agent，标记不覆盖人的裁决。
		dtos, err := b.cfg.Service.MarkVerdict(queryCtx, keys, verdict, service.MarkActorAI, note)
		if err != nil {
			if te := mapMarkError(err); te != nil {
				return nil, te
			}
			return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		updated = dtos
	}
	if in.ReportStatus != nil {
		if status == domain.ReportReady {
			items, opts := gateItems, gateOptions
			res, err := b.cfg.Service.ApplyReportGate(queryCtx, items, opts)
			if res != nil {
				out.Gate = gateOutput(res)
			}
			if err != nil {
				if te := mapMarkError(err); te != nil {
					return nil, te
				}
				return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
			}
			// 门禁打回不是工具错误：gate.pass=false 且未写 ready，
			// agent 按 checks/轮次协议改文本或停下交人。
			if res.Pass {
				updated = nil
				for _, k := range keys {
					dto, err := b.cfg.Service.GetRegistry(queryCtx, k)
					if err != nil {
						return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
					}
					updated = append(updated, *dto)
				}
			}
		} else {
			dtos, err := b.cfg.Service.MarkReportStatus(queryCtx, keys, status, note)
			if err != nil {
				if te := mapMarkError(err); te != nil {
					return nil, te
				}
				return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
			}
			updated = dtos
		}
	}
	// 与 list_finding_status 同视图：等价组折叠为一条、source_count
	// 为组内来源数。dedup_key 保留调用方传入的那个键（组内任意键
	// 等价），方便调用方把返回项与入参对上号，不必认代表键。
	byKey := map[domain.DedupKey]service.RegistryDTO{}
	for _, r := range updated {
		byKey[r.Key] = r
	}
	groupInput := map[domain.DedupKey]domain.DedupKey{}
	for _, k := range keys {
		r, ok := byKey[k]
		if !ok {
			continue
		}
		gk := r.GroupKey
		if gk == "" {
			gk = r.Key
		}
		if _, ok := groupInput[gk]; !ok {
			groupInput[gk] = k
		}
	}
	out.Items = collapseStatusItems(updated)
	for i := range out.Items {
		if k, ok := groupInput[domain.DedupKey(out.Items[i].DedupKey)]; ok {
			out.Items[i].DedupKey = string(k)
		}
	}
	return out, nil
}
