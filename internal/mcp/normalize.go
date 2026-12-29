package mcp

import (
	"strings"
)

// 本文件实现设计 §4.0 参数显式归一化契约：所有可选数值/布尔/字符串参数的
// nil（省略或 null）与显式传值严格区分，不依赖 JSON Schema default 注解。

type normalizedAnalyze struct {
	Paths             []string
	Inputs            []InlineInput
	Name              string
	Wait              bool
	WaitTimeoutMS     int
	ClientRequestID   string
	IncludeFailReason bool
}

type normalizedGetTaskStatus struct {
	TaskID            string
	IncludeFailReason bool
}

type normalizedCancelTask struct {
	TaskID            string
	Reason            string
	WaitTimeoutMS     int
	IncludeFailReason bool
}

type normalizedListTasks struct {
	Statuses          []string
	Limit             int
	Cursor            string
	IncludeFailReason bool
}

type normalizedListFindings struct {
	TaskID        string
	TaskIDs       []string
	RuleIDs       []string
	Categories    []string
	Tiers         []string
	Severities    []string
	Statuses      []string
	MinConfidence int
	Q             string
	Limit         int
	Cursor        string
	IncludeValues bool
}

type normalizedGetFinding struct {
	FindingID     string
	TaskID        string
	IncludeValues bool
	EvidenceLimit int
}

type normalizedGetEvidence struct {
	EvidenceID        string
	TaskID            string
	ExpectedFindingID string
	Offset            int
	ReqURLOffset      int
	MaxChars          int
}

var (
	allowedTaskStatuses    = []string{"pending", "running", "completed", "failed", "cancelled"}
	allowedTiers           = []string{"A", "B", "C"}
	allowedSeverities      = []string{"critical", "high", "medium", "low", "info"}
	allowedFindingStatuses = []string{"open", "confirmed", "false_positive", "resolved"}
)

func invalidArgRange(field string) *toolError {
	return newToolError("INVALID_ARGUMENT", map[string]any{"field": field, "reason": "range"}, nil)
}

func invalidArgRangeBounds(field string, minV, maxV int) *toolError {
	return newToolError("INVALID_ARGUMENT", map[string]any{
		"field": field, "reason": "range", "limit_min": minV, "limit_max": maxV,
	}, nil)
}

func invalidArgEnum(field string, allowed []string) *toolError {
	return newToolError("INVALID_ARGUMENT", map[string]any{
		"field": field, "reason": "range", "allowed_values": append([]string(nil), allowed...),
	}, nil)
}

func runeLen(s string) int {
	return len([]rune(s))
}

// validClientRequestID 校验 ^[A-Za-z0-9._:-]+$ 且长度 1–128（逐字节检查，无正则开销）。
func validClientRequestID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == ':' || b == '-' {
			continue
		}
		return false
	}
	return true
}

// validInlineLabel 内联标签形态校验（D-23）：逻辑标签不得伪装成本地绝对路径。
func validInlineLabel(p string) bool {
	if p == "" || len(p) > 256 {
		return false
	}
	if strings.ContainsAny(p, ":*<>|\"") || strings.HasPrefix(p, "\\") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return false
		}
	}
	return true
}

func normalizeAnalyzeInput(in AnalyzeInput) (normalizedAnalyze, *toolError) {
	// D-23：Backend 层复检数量/长度上限，不依赖 SDK Schema 纵深防御。
	if len(in.Paths) > 64 {
		return normalizedAnalyze{}, invalidArgRangeBounds("paths", 0, 64)
	}
	if len(in.Inputs) > 64 {
		return normalizedAnalyze{}, invalidArgRangeBounds("inputs", 0, 64)
	}
	for _, p := range in.Paths {
		if strings.TrimSpace(p) == "" || len(p) > 4096 {
			return normalizedAnalyze{}, invalidArgRange("paths")
		}
	}
	for _, item := range in.Inputs {
		// 空/纯空白 text 合法：按 completed 0 findings + warning 处理。
		if !validInlineLabel(item.Path) {
			return normalizedAnalyze{}, invalidArgRange("inputs")
		}
	}
	if len(in.Paths) == 0 && len(in.Inputs) == 0 {
		return normalizedAnalyze{}, invalidArgRange("paths")
	}
	name := ""
	if in.Name != nil {
		if runeLen(*in.Name) > 200 {
			return normalizedAnalyze{}, invalidArgRangeBounds("name", 0, 200)
		}
		if strings.TrimSpace(*in.Name) != "" {
			name = *in.Name
		}
	}
	waitTimeoutMS := 10000
	if in.WaitTimeoutMs != nil {
		if *in.WaitTimeoutMs < 100 || *in.WaitTimeoutMs > 60000 {
			return normalizedAnalyze{}, invalidArgRangeBounds("wait_timeout_ms", 100, 60000)
		}
		waitTimeoutMS = *in.WaitTimeoutMs
	}
	clientRequestID := ""
	if in.ClientRequestID != nil && *in.ClientRequestID != "" {
		if !validClientRequestID(*in.ClientRequestID) {
			return normalizedAnalyze{}, invalidArgRange("client_request_id")
		}
		clientRequestID = *in.ClientRequestID
	}
	return normalizedAnalyze{
		Paths:             in.Paths,
		Inputs:            in.Inputs,
		Name:              name,
		Wait:              in.Wait != nil && *in.Wait,
		WaitTimeoutMS:     waitTimeoutMS,
		ClientRequestID:   clientRequestID,
		IncludeFailReason: in.IncludeFailReason != nil && *in.IncludeFailReason,
	}, nil
}

func normalizeGetTaskStatusInput(in GetTaskStatusInput) (normalizedGetTaskStatus, *toolError) {
	if len(in.TaskID) < 1 || len(in.TaskID) > 128 {
		return normalizedGetTaskStatus{}, invalidArgRange("task_id")
	}
	return normalizedGetTaskStatus{
		TaskID:            in.TaskID,
		IncludeFailReason: in.IncludeFailReason != nil && *in.IncludeFailReason,
	}, nil
}

func normalizeCancelTaskInput(in CancelTaskInput) (normalizedCancelTask, *toolError) {
	if len(in.TaskID) < 1 || len(in.TaskID) > 128 {
		return normalizedCancelTask{}, invalidArgRange("task_id")
	}
	reason := "cancelled via MCP"
	if in.Reason != nil {
		if strings.TrimSpace(*in.Reason) == "" {
			return normalizedCancelTask{}, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "reason", "reason": "empty_reason",
			}, nil)
		}
		if runeLen(*in.Reason) < 1 || runeLen(*in.Reason) > 512 {
			return normalizedCancelTask{}, invalidArgRangeBounds("reason", 1, 512)
		}
		reason = *in.Reason
	}
	waitTimeoutMS := 2000
	if in.WaitTimeoutMs != nil {
		if *in.WaitTimeoutMs < 0 || *in.WaitTimeoutMs > 15000 {
			return normalizedCancelTask{}, invalidArgRangeBounds("wait_timeout_ms", 0, 15000)
		}
		waitTimeoutMS = *in.WaitTimeoutMs
	}
	return normalizedCancelTask{
		TaskID:            in.TaskID,
		Reason:            reason,
		WaitTimeoutMS:     waitTimeoutMS,
		IncludeFailReason: in.IncludeFailReason != nil && *in.IncludeFailReason,
	}, nil
}

// normalizeStatusList 校验非 nil 切片长度范围、枚举合法性与无重复；nil 输入返回 nil。
func normalizeStatusList(in []string, minLen, maxLen int, allowed []string, field string) ([]string, *toolError) {
	if in == nil {
		return nil, nil
	}
	if len(in) < minLen || len(in) > maxLen {
		return nil, invalidArgEnum(field, allowed)
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		allowedSet[a] = true
	}
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !allowedSet[s] || seen[s] {
			return nil, invalidArgEnum(field, allowed)
		}
		seen[s] = true
	}
	out := make([]string, len(in))
	copy(out, in)
	return out, nil
}

func normalizeCursor(in *string) (string, *toolError) {
	if in == nil {
		return "", nil
	}
	if *in == "" || len(*in) > 1024 {
		return "", invalidArgRangeBounds("cursor", 1, 1024)
	}
	return *in, nil
}

func normalizeLimit(in *int, defVal, minV, maxV int) (int, *toolError) {
	if in == nil {
		return defVal, nil
	}
	if *in < minV || *in > maxV {
		return 0, invalidArgRangeBounds("limit", minV, maxV)
	}
	return *in, nil
}

func normalizeListTasksInput(in ListTasksInput) (normalizedListTasks, *toolError) {
	statuses, terr := normalizeStatusList(in.Statuses, 1, 5, allowedTaskStatuses, "statuses")
	if terr != nil {
		return normalizedListTasks{}, terr
	}
	limit, terr := normalizeLimit(in.Limit, 20, 1, 200)
	if terr != nil {
		return normalizedListTasks{}, terr
	}
	cursor, terr := normalizeCursor(in.Cursor)
	if terr != nil {
		return normalizedListTasks{}, terr
	}
	return normalizedListTasks{
		Statuses:          statuses,
		Limit:             limit,
		Cursor:            cursor,
		IncludeFailReason: in.IncludeFailReason != nil && *in.IncludeFailReason,
	}, nil
}

// normalizeStringList 校验非空列表长度范围、元素非空长度上限与无重复。
func normalizeStringList(in []string, maxLen, maxItemLen int, field string) ([]string, *toolError) {
	if len(in) == 0 {
		if in == nil {
			return nil, nil
		}
		return make([]string, 0), nil
	}
	if len(in) > maxLen {
		return nil, invalidArgRange(field)
	}
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if s == "" || len(s) > maxItemLen || seen[s] {
			return nil, invalidArgRange(field)
		}
		seen[s] = true
	}
	out := make([]string, len(in))
	copy(out, in)
	return out, nil
}

func normalizeListFindingsInput(in ListFindingsInput) (normalizedListFindings, *toolError) {
	taskID := ""
	if in.TaskID != nil {
		if len(*in.TaskID) < 1 || len(*in.TaskID) > 128 {
			return normalizedListFindings{}, invalidArgRange("task_id")
		}
		taskID = *in.TaskID
	}
	taskIDs, terr := normalizeStringList(in.TaskIDs, 32, 128, "task_ids")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	if taskID != "" && len(taskIDs) > 0 {
		return normalizedListFindings{}, newToolError("INVALID_ARGUMENT", map[string]any{
			"field": "task_id", "reason": "mutex",
		}, nil)
	}
	ruleIDs, terr := normalizeStringList(in.RuleIDs, 50, 64, "rule_ids")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	categories, terr := normalizeStringList(in.Categories, 50, 64, "categories")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	tiers, terr := normalizeStatusList(in.Tiers, 1, 3, allowedTiers, "tiers")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	severities, terr := normalizeStatusList(in.Severities, 1, 5, allowedSeverities, "severities")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	statuses, terr := normalizeStatusList(in.Statuses, 1, 4, allowedFindingStatuses, "statuses")
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	minConfidence := 0
	if in.MinConfidence != nil {
		if *in.MinConfidence < 0 || *in.MinConfidence > 100 {
			return normalizedListFindings{}, invalidArgRangeBounds("min_confidence", 0, 100)
		}
		minConfidence = *in.MinConfidence
	}
	q := ""
	if in.Q != nil {
		q = strings.TrimSpace(*in.Q)
		if len(q) < 1 || len(q) > 128 {
			return normalizedListFindings{}, invalidArgRange("q")
		}
	}
	limit, terr := normalizeLimit(in.Limit, 20, 1, 200)
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	cursor, terr := normalizeCursor(in.Cursor)
	if terr != nil {
		return normalizedListFindings{}, terr
	}
	return normalizedListFindings{
		TaskID:        taskID,
		TaskIDs:       taskIDs,
		RuleIDs:       ruleIDs,
		Categories:    categories,
		Tiers:         tiers,
		Severities:    severities,
		Statuses:      statuses,
		MinConfidence: minConfidence,
		Q:             q,
		Limit:         limit,
		Cursor:        cursor,
		IncludeValues: in.IncludeValues != nil && *in.IncludeValues,
	}, nil
}

func normalizeGetFindingInput(in GetFindingInput) (normalizedGetFinding, *toolError) {
	if len(in.FindingID) < 1 || len(in.FindingID) > 128 {
		return normalizedGetFinding{}, invalidArgRange("finding_id")
	}
	taskID := ""
	if in.TaskID != nil {
		if len(*in.TaskID) < 1 || len(*in.TaskID) > 128 {
			return normalizedGetFinding{}, invalidArgRange("task_id")
		}
		taskID = *in.TaskID
	}
	evidenceLimit := 20
	if in.EvidenceLimit != nil {
		if *in.EvidenceLimit < 1 || *in.EvidenceLimit > 50 {
			return normalizedGetFinding{}, invalidArgRangeBounds("evidence_limit", 1, 50)
		}
		evidenceLimit = *in.EvidenceLimit
	}
	return normalizedGetFinding{
		FindingID:     in.FindingID,
		TaskID:        taskID,
		IncludeValues: in.IncludeValues != nil && *in.IncludeValues,
		EvidenceLimit: evidenceLimit,
	}, nil
}

func normalizeGetEvidenceInput(in GetEvidenceInput) (normalizedGetEvidence, *toolError) {
	if len(in.EvidenceID) < 1 || len(in.EvidenceID) > 128 {
		return normalizedGetEvidence{}, invalidArgRange("evidence_id")
	}
	taskID := ""
	if in.TaskID != nil {
		if len(*in.TaskID) < 1 || len(*in.TaskID) > 128 {
			return normalizedGetEvidence{}, invalidArgRange("task_id")
		}
		taskID = *in.TaskID
	}
	expectedFindingID := ""
	if in.ExpectedFindingID != nil {
		if len(*in.ExpectedFindingID) < 1 || len(*in.ExpectedFindingID) > 128 {
			return normalizedGetEvidence{}, invalidArgRange("expected_finding_id")
		}
		expectedFindingID = *in.ExpectedFindingID
	}
	offset := 0
	if in.Offset != nil {
		if *in.Offset < 0 {
			return normalizedGetEvidence{}, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "offset", "reason": "out_of_range",
			}, nil)
		}
		offset = *in.Offset
	}
	reqURLOffset := 0
	if in.ReqURLOffset != nil {
		if *in.ReqURLOffset < 0 {
			return normalizedGetEvidence{}, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "req_url_offset", "reason": "out_of_range",
			}, nil)
		}
		reqURLOffset = *in.ReqURLOffset
	}
	maxChars := 2000
	if in.MaxChars != nil {
		if *in.MaxChars < 1 || *in.MaxChars > 16000 {
			return normalizedGetEvidence{}, invalidArgRangeBounds("max_chars", 1, 16000)
		}
		maxChars = *in.MaxChars
	}
	return normalizedGetEvidence{
		EvidenceID:        in.EvidenceID,
		TaskID:            taskID,
		ExpectedFindingID: expectedFindingID,
		Offset:            offset,
		ReqURLOffset:      reqURLOffset,
		MaxChars:          maxChars,
	}, nil
}
