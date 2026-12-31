package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
)

// 报告就绪门禁（批次 3）+ AI 改报告轮次协议（批次 4）。
//
// 门禁是确定性检查器（纯代码，不用 AI）：输入待交报告的 finding 集合
// （去重键 + 人/AI 写的标题摘要），以注册表记录与关联证据为准逐项
// pass/fail。全部通过才允许经 MarkReportReady 写 ready；任一失败不写。
// 失败项带归属：text 表示改报告文本/集合构成能解决，operator 表示
// 得人补证据或复核真实性，改文本解决不了。
//
// 轮次协议只约束改报告的 agent，不产生准确性：默认最多改 3 轮；
// 每轮失败项严格减少且剩余含 text 项时可延长到 5 轮；同一问题重复、
// 失败项不减、或剩余全是 operator 问题时立即 stop，把清单交人。
// 人可显式 override 继续改，但 override 只解除 stop，不绕过门禁，
// 更不能直接写 ready。协议状态由调用方在每轮回传（round 与上一轮
// 失败数/失败项），服务端不保存轮次。

// GateOwnerText / GateOwnerOperator 失败项归属。
const (
	GateOwnerText     = "text"
	GateOwnerOperator = "operator"
)

// gateMinConfidence confirmed 进报告的置信下限。与宽松规则封顶
// （rule.LooseConfidenceCap=59）对齐：低于 60 的命中不算高置信。
const gateMinConfidence = 60

const (
	gateDefaultRounds = 3
	gateMaxRounds     = 5
)

// ReportItem 待交报告的一条 finding：去重键定位注册表记录，
// Title/Summary 是报告文本（门禁只查文本质量，不改写）。
type ReportItem struct {
	Key     domain.DedupKey `json:"dedup_key"`
	Title   string          `json:"title"`
	Summary string          `json:"summary"`
}

// GateOptions 门禁与轮次协议参数。
type GateOptions struct {
	// MinSeverity 严重度门槛，空 = medium（中危以下不进可交集合，
	// mei 的报告标准写死为默认；调低必须显式传参）。
	MinSeverity domain.Severity
	// Round 当前轮次（从 1 起；<=0 按 1）。
	Round int
	// PrevFailures 上一轮失败项数；nil 表示无上一轮记录。
	// 给了 PrevFailedIDs 时可省略，由其长度推导。
	PrevFailures *int
	// PrevFailedIDs 上一轮失败项标识（"去重键:检查项"，见 GateResult.FailedIDs）。
	PrevFailedIDs []string
	// Override 人显式要求继续改（解除 stop，记录在结果里；不绕过门禁）。
	Override bool
}

// GateCheck 单项检查结果。Pass 时 Owner/Fix 为空。
type GateCheck struct {
	Key   domain.DedupKey `json:"dedup_key"`
	Check string          `json:"check"`
	Pass  bool            `json:"pass"`
	Owner string          `json:"owner,omitempty"`
	Fix   string          `json:"fix,omitempty"`
}

// GateItemState 待交条目的当前双状态快照（只读暴露，不含原始值/来源路径）。
type GateItemState struct {
	Key          domain.DedupKey     `json:"dedup_key"`
	RuleID       string              `json:"rule_id,omitempty"`
	Severity     domain.Severity     `json:"severity,omitempty"`
	Verdict      domain.Verdict      `json:"verdict,omitempty"`
	ReportStatus domain.ReportStatus `json:"report_status,omitempty"`
}

// GateResult 门禁输出（JSON 供 agent 读）。
type GateResult struct {
	Pass        bool            `json:"pass"`
	Applied     bool            `json:"applied"` // 已写入 ready（仅 ApplyReportGate 通过时）
	Round       int             `json:"round"`
	Failed      int             `json:"failed"`
	FailedIDs   []string        `json:"failed_ids"`
	Stop        bool            `json:"stop"`
	StopReason  string          `json:"stop_reason,omitempty"`
	Override    bool            `json:"override"`
	MinSeverity domain.Severity `json:"min_severity"`
	Items       []GateItemState `json:"items"`
	Checks      []GateCheck     `json:"checks"`
}

// CheckReportGate 只检查不写状态（MCP read 工具与 --dry-run 用）。
func (s *Service) CheckReportGate(ctx context.Context, items []ReportItem, opts GateOptions) (*GateResult, error) {
	return s.runReportGate(ctx, items, opts, false)
}

// ApplyReportGate 检查且全过时写 ready；任一失败不写任何状态。
func (s *Service) ApplyReportGate(ctx context.Context, items []ReportItem, opts GateOptions) (*GateResult, error) {
	return s.runReportGate(ctx, items, opts, true)
}

func (s *Service) runReportGate(ctx context.Context, items []ReportItem, opts GateOptions, apply bool) (*GateResult, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: 待交集合不能为空", domain.ErrInvalidArgument)
	}
	minSev := opts.MinSeverity
	if minSev == "" {
		minSev = domain.SeverityMedium
	}
	if !minSev.Valid() {
		return nil, fmt.Errorf("%w: 未知 min_severity %q", domain.ErrInvalidArgument, opts.MinSeverity)
	}
	for _, it := range items {
		if !it.Key.Valid() {
			return nil, fmt.Errorf("%w: dedup_key 格式不合法 %q", domain.ErrInvalidArgument, it.Key)
		}
		if utf8.RuneCountInString(it.Title) > 500 || utf8.RuneCountInString(it.Summary) > 4000 {
			return nil, fmt.Errorf("%w: title/summary 过长（dedup_key=%s）", domain.ErrInvalidArgument, it.Key)
		}
	}

	looseRules := map[string]bool{}
	ruleNames := map[string]string{}
	for _, r := range rule.All() {
		looseRules[r.ID] = r.Loose
		ruleNames[r.ID] = r.Name
	}

	res := &GateResult{MinSeverity: minSev, Override: opts.Override, FailedIDs: []string{}}
	seen := map[domain.DedupKey]bool{}
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		for _, it := range items {
			// 同等价类的两个来源键是同一条发现，待交集合里算重复。
			group, gerr := expandKeyGroup(ctx, uow, []domain.DedupKey{it.Key})
			if gerr != nil {
				return gerr
			}
			rep := it.Key
			if len(group) > 0 {
				rep = group[0]
			}
			dup := seen[rep]
			seen[rep] = true
			state, checks, err := gateItem(ctx, uow, it, dup, minSev, looseRules, ruleNames)
			if err != nil {
				return err
			}
			res.Items = append(res.Items, state)
			res.Checks = append(res.Checks, checks...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// 重复 dedup_key 的 items 仍逐项打回（duplicate 检查失败、checks 保留
	// 每条），但 failed_ids 按「键:检查项」去重，failed 计数与去重后一致，
	// 轮次协议的 prev 比较不被重复项放大。
	seenFailed := map[string]bool{}
	for _, c := range res.Checks {
		if c.Pass {
			continue
		}
		id := string(c.Key) + ":" + c.Check
		if seenFailed[id] {
			continue
		}
		seenFailed[id] = true
		res.FailedIDs = append(res.FailedIDs, id)
	}
	res.Failed = len(res.FailedIDs)
	res.Pass = res.Failed == 0
	res.Round = opts.Round
	if res.Round <= 0 {
		res.Round = 1
	}
	res.Stop, res.StopReason = gateStop(res, opts)

	if apply && res.Pass {
		keys := make([]domain.DedupKey, 0, len(items))
		for _, it := range items {
			keys = append(keys, it.Key)
		}
		if _, err := s.MarkReportReady(ctx, keys, fmt.Sprintf("report gate passed round %d", res.Round)); err != nil {
			return res, err
		}
		res.Applied = true
		for i := range res.Items {
			res.Items[i].ReportStatus = domain.ReportReady
		}
	}
	return res, nil
}

// gateStop 按轮次协议决定是否 stop。pass 或人 override 时不 stop。
func gateStop(res *GateResult, opts GateOptions) (bool, string) {
	if res.Pass || opts.Override {
		return false, ""
	}
	allOperator := true
	for _, c := range res.Checks {
		if !c.Pass && c.Owner != GateOwnerOperator {
			allOperator = false
			break
		}
	}
	if allOperator {
		// 改文本解决不了，第一轮就交人，别烧轮次。
		return true, "operator_only"
	}
	// 上一轮回传的 failed_ids 可能含重复（旧客户端/手工拼装）：先去重再计数比较。
	prevIDs := dedupeStrings(opts.PrevFailedIDs)
	prev, prevKnown := 0, false
	if opts.PrevFailures != nil {
		prev, prevKnown = *opts.PrevFailures, true
	} else if len(prevIDs) > 0 {
		prev, prevKnown = len(prevIDs), true
	}
	if prevKnown && len(prevIDs) > 0 && sameStringSet(prevIDs, res.FailedIDs) {
		return true, "repeated_problem"
	}
	if prevKnown && res.Failed >= prev {
		return true, "failures_not_decreasing"
	}
	if res.Round >= gateMaxRounds {
		return true, "max_rounds"
	}
	// 第 3 轮起只在失败严格减少时延长（到 5 轮）；无上一轮记录
	// 无法证明在进步，按默认上限停。
	if res.Round >= gateDefaultRounds && !(prevKnown && res.Failed < prev) {
		return true, "round_limit"
	}
	return false, ""
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]bool, len(a))
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if !set[s] {
			return false
		}
	}
	return true
}

// gateItem 检查一条待交 finding。注册表行不存在时只报 exists 与
// 文本类检查，不伪造其余结论。
func gateItem(ctx context.Context, uow domain.UnitOfWork, it ReportItem, dup bool,
	minSev domain.Severity, looseRules map[string]bool, ruleNames map[string]string) (GateItemState, []GateCheck, error) {
	var checks []GateCheck
	add := func(check string, pass bool, owner, fix string) {
		c := GateCheck{Key: it.Key, Check: check, Pass: pass}
		if !pass {
			c.Owner, c.Fix = owner, fix
		}
		checks = append(checks, c)
	}

	rec, err := uow.Registry().Get(ctx, it.Key)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return GateItemState{}, nil, err
	}
	if rec == nil {
		add("exists", false, GateOwnerOperator, "注册表无此去重键：核对键是否抄错，或先扫描/回填登记后再交")
		add("duplicate", !dup, GateOwnerText, "同去重键在待交集合中重复，只保留一条")
		gateTextChecks(add, it, "", "", "")
		return GateItemState{Key: it.Key}, checks, nil
	}

	// 双状态按等价类合并读：传组内任意来源键结论一致，旧库组内
	// 状态冲突时按 mergeGroupState 确定性合并，不因选键不同翻结论。
	_, grecs, gerr := groupRecords(ctx, uow, []domain.DedupKey{it.Key})
	if gerr != nil {
		return GateItemState{}, nil, gerr
	}
	aiV, humanV, mergedReport := mergeGroupState(grecs)
	mergedVerdict := aiV
	if humanV != "" {
		mergedVerdict = humanV
	}
	state := GateItemState{
		Key: rec.Key, RuleID: rec.RuleID, Severity: rec.Severity,
		Verdict: mergedVerdict, ReportStatus: mergedReport,
	}
	// 证据出处组内任一来源有即可（与 MarkVerdict confirmed 口径一致）。
	if rec.EvidenceRef == "" {
		for _, gr := range grecs {
			if gr.EvidenceRef != "" {
				rec.EvidenceRef = gr.EvidenceRef
				break
			}
		}
	}

	// 关联 finding 提供置信/降级标记；缺失时相关检查按无法核验打回，
	// 不默认放行（任务删除后注册表行保留但证据已清，正属此类）。
	var finding *domain.FindingRecord
	var evidences []*domain.Evidence
	if rec.LastFindingID != "" {
		if f, ferr := uow.Findings().Get(ctx, rec.LastFindingID); ferr == nil {
			r := f.Record()
			finding = &r
			evidences, err = uow.Evidence().ListByFinding(ctx, rec.LastFindingID)
			if err != nil {
				return GateItemState{}, nil, err
			}
		} else if !errors.Is(ferr, domain.ErrNotFound) {
			return GateItemState{}, nil, ferr
		}
	}

	if rec.Severity.AtLeast(minSev) {
		add("severity", true, "", "")
	} else if !rec.Severity.Valid() {
		add("severity", false, GateOwnerOperator, "严重度未定级：人工复核定级后再交")
	} else {
		add("severity", false, GateOwnerText,
			fmt.Sprintf("严重度 %s 低于门槛 %s：移出可交集合（中危以下不进报告），或由人显式调低门槛", rec.Severity, minSev))
	}

	switch state.Verdict {
	case domain.VerdictConfirmed:
		add("verdict", true, "", "")
	case domain.VerdictPending:
		add("verdict", false, GateOwnerOperator, "真实性待裁决：复核证据确认真实后再交（AI 标记不覆盖人的裁决）")
	default:
		add("verdict", false, GateOwnerOperator,
			fmt.Sprintf("真实性为 %s：移出可交集合，或由人推翻裁决后再交", state.Verdict))
	}

	addEvidenceCheck(add, rec, finding, evidences)

	if finding == nil {
		add("confidence", false, GateOwnerOperator, "无关联 finding，无法核验置信度：重新扫描或回填后再交")
		add("demoted", false, GateOwnerOperator, "无关联 finding，无法核验占位/表达式/宽松降级标记：重新扫描或回填后再交")
	} else {
		if state.Verdict != domain.VerdictConfirmed || finding.MatchConfidence >= gateMinConfidence {
			add("confidence", true, "", "")
		} else {
			add("confidence", false, GateOwnerOperator,
				fmt.Sprintf("置信度 %d 低于 %d，不得以 confirmed 进报告：人工复核证据，或取消 confirmed 移出集合",
					finding.MatchConfidence, gateMinConfidence))
		}
		addDemotedCheck(add, rec, finding, looseRules)
	}

	add("duplicate", !dup, GateOwnerText, "同去重键在待交集合中重复，只保留一条")

	category, description := rec.Category, ""
	if finding != nil {
		category, description = finding.Category, finding.Description
	}
	gateTextChecks(add, it, rec.RuleID, firstNonEmpty(ruleNames[rec.RuleID], category), description)

	if state.ReportStatus == domain.ReportNone || state.ReportStatus == domain.ReportReady {
		add("report_status", true, "", "")
	} else {
		add("report_status", false, GateOwnerOperator,
			fmt.Sprintf("报告进度已是 %s，不能再走就绪门禁：核对是否重复提交，或先重置为 none", state.ReportStatus))
	}
	return state, checks, nil
}

// addEvidenceCheck 证据出处齐全：来源、位置、原始值三者缺一打回。
func addEvidenceCheck(add func(string, bool, string, string), rec *domain.RegistryRecord,
	finding *domain.FindingRecord, evidences []*domain.Evidence) {
	var missing []string
	if rec.SourceID == "" || strings.HasPrefix(rec.SourceID, "unknown:") || rec.EvidenceRef == "" {
		missing = append(missing, "来源")
	}
	if rec.Value == "" || (finding != nil && finding.Value == "") {
		missing = append(missing, "原始值")
	}
	hasPosition := false
	for _, ev := range evidences {
		r := ev.Record()
		if r.Line > 0 || r.Column > 0 || r.ByteOffset != nil || r.EntryIndex != nil ||
			r.JSONPath != "" || r.Path != "" {
			hasPosition = true
			break
		}
	}
	if finding == nil || !hasPosition {
		missing = append(missing, "位置定位")
	}
	if len(missing) == 0 {
		add("evidence", true, "", "")
		return
	}
	add("evidence", false, GateOwnerOperator,
		"证据出处不齐（缺"+strings.Join(missing, "、")+"）：补齐可复核的来源/位置/原始值后再交，不要编造出处")
}

// addDemotedCheck 占位/表达式降级项与宽松线索不得作真实秘密进报告。
// loose 以 Meta 标记为准，旧数据无标记时按规则定义推断（批次 5 接线点）。
func addDemotedCheck(add func(string, bool, string, string), rec *domain.RegistryRecord,
	finding *domain.FindingRecord, looseRules map[string]bool) {
	switch {
	case finding.Placeholder || finding.Meta["placeholder"] == "1":
		add("demoted", false, GateOwnerOperator, "占位值不是真实秘密：移出可交集合，或人工核实为真实值后再交")
	case finding.Meta["possible_expression"] == "1":
		add("demoted", false, GateOwnerOperator, "表达式降级项（疑似变量引用而非字面秘密）：移出可交集合，或人工核实后再交")
	case finding.Meta["loose"] == "1" || looseRules[rec.RuleID]:
		add("demoted", false, GateOwnerOperator, "宽松规则线索只作待确认分区，不得作真实秘密进报告：移出可交集合")
	default:
		add("demoted", true, "", "")
	}
}

// gateTextChecks 标题/摘要与内部占位符残留。裸规则名判定：标题等于
// 规则 ID/规则名/规则说明，或短到说不清影响，一律打回改文本。
func gateTextChecks(add func(string, bool, string, string), it ReportItem, ruleID, ruleName, description string) {
	title := strings.TrimSpace(it.Title)
	summary := strings.TrimSpace(it.Summary)
	bare := map[string]bool{}
	for _, s := range []string{ruleID, ruleName, description} {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			bare[s] = true
		}
	}
	switch {
	case title == "":
		add("title", false, GateOwnerText, "标题为空：写清受影响对象与影响（如某系统某接口泄露了什么）")
	case bare[strings.ToLower(title)]:
		add("title", false, GateOwnerText, "标题是裸规则名：改写为受影响对象+影响，不要只写规则名")
	case utf8.RuneCountInString(title) < 10:
		add("title", false, GateOwnerText, "标题过短说不清影响：写清受影响对象与影响（至少 10 字）")
	default:
		add("title", true, "", "")
	}
	switch {
	case summary == "":
		add("summary", false, GateOwnerText, "摘要为空：写清证据位置、泄露内容与可造成的影响")
	case summary == title || (description != "" && summary == strings.TrimSpace(description)):
		add("summary", false, GateOwnerText, "摘要照抄标题/规则说明：写清证据位置、泄露内容与可造成的影响")
	case utf8.RuneCountInString(summary) < 20:
		add("summary", false, GateOwnerText, "摘要过短说不清影响：写清证据位置、泄露内容与可造成的影响（至少 20 字）")
	default:
		add("summary", true, "", "")
	}

	text := strings.ToLower(title + "\n" + summary)
	for _, marker := range []string{"[not provided]", "todo", "tbd", "{{", "}}", "<placeholder>", "待补充", "待填写", "lorem ipsum", "xxx"} {
		if strings.Contains(text, marker) {
			add("placeholder_text", false, GateOwnerText, "标题/摘要含内部占位符残留（"+marker+"）：填实或删去后再交")
			return
		}
	}
	add("placeholder_text", true, "", "")
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
