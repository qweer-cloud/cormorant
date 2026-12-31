// Code generated from sealed docs/mcp-design.md JSON Schemas (structs aligned with Schema types). DO NOT EDIT.
package mcp

// 编译期接口断言辅助：确保关键可空字段类型符合 JSON Schema nullable 约束。

// InlineInput nested array item
type InlineInput struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// AnalyzeInput 工具 analyze 的输入参数（可选参数指针类型区分省略与显式 0/false）
type AnalyzeInput struct {
	Target            *string       `json:"target,omitempty"`
	Paths             []string      `json:"paths,omitempty"`
	Inputs            []InlineInput `json:"inputs,omitempty"`
	Name              *string       `json:"name,omitempty"`
	Wait              *bool         `json:"wait,omitempty"`
	WaitTimeoutMs     *int          `json:"wait_timeout_ms,omitempty"`
	ClientRequestID   *string       `json:"client_request_id,omitempty"`
	IncludeFailReason *bool         `json:"include_fail_reason,omitempty"`
}

// GetTaskStatusInput 工具 get_task_status 的输入参数（可选参数指针类型区分省略与显式 0/false）
type GetTaskStatusInput struct {
	TaskID            string `json:"task_id"`
	IncludeFailReason *bool  `json:"include_fail_reason,omitempty"`
}

// CancelTaskInput 工具 cancel_task 的输入参数（可选参数指针类型区分省略与显式 0/false）
type CancelTaskInput struct {
	TaskID            string  `json:"task_id"`
	Reason            *string `json:"reason,omitempty"`
	WaitTimeoutMs     *int    `json:"wait_timeout_ms,omitempty"`
	IncludeFailReason *bool   `json:"include_fail_reason,omitempty"`
}

// ListTasksInput 工具 list_tasks 的输入参数（可选参数指针类型区分省略与显式 0/false）
type ListTasksInput struct {
	Target            *string  `json:"target,omitempty"`
	Statuses          []string `json:"statuses,omitempty"`
	Limit             *int     `json:"limit,omitempty"`
	Cursor            *string  `json:"cursor,omitempty"`
	IncludeFailReason *bool    `json:"include_fail_reason,omitempty"`
}

// ListFindingsInput 工具 list_findings 的输入参数（可选参数指针类型区分省略与显式 0/false）
type ListFindingsInput struct {
	Target            *string  `json:"target,omitempty"`
	IncludeReferences *bool    `json:"include_references,omitempty"`
	TaskID            *string  `json:"task_id,omitempty"`
	TaskIDs           []string `json:"task_ids,omitempty"`
	RuleIDs           []string `json:"rule_ids,omitempty"`
	Categories        []string `json:"categories,omitempty"`
	Tiers             []string `json:"tiers,omitempty"`
	Severities        []string `json:"severities,omitempty"`
	Statuses          []string `json:"statuses,omitempty"`
	MinConfidence     *int     `json:"min_confidence,omitempty"`
	Q                 *string  `json:"q,omitempty"`
	Limit             *int     `json:"limit,omitempty"`
	Cursor            *string  `json:"cursor,omitempty"`
	IncludeValues     *bool    `json:"include_values,omitempty"`
}

// GetFindingInput 工具 get_finding 的输入参数（可选参数指针类型区分省略与显式 0/false）
type GetFindingInput struct {
	FindingID     string  `json:"finding_id"`
	TaskID        *string `json:"task_id,omitempty"`
	IncludeValues *bool   `json:"include_values,omitempty"`
	EvidenceLimit *int    `json:"evidence_limit,omitempty"`
}

// GetEvidenceInput 工具 get_evidence 的输入参数（可选参数指针类型区分省略与显式 0/false）
type GetEvidenceInput struct {
	EvidenceID        string  `json:"evidence_id"`
	TaskID            *string `json:"task_id,omitempty"`
	ExpectedFindingID *string `json:"expected_finding_id,omitempty"`
	Offset            *int    `json:"offset,omitempty"`
	ReqURLOffset      *int    `json:"req_url_offset,omitempty"`
	MaxChars          *int    `json:"max_chars,omitempty"`
}

// ListRulesInput 工具 list_rules 的输入参数（可选参数指针类型区分省略与显式 0/false）
type ListRulesInput struct {
}

// ProgressItem nested object
type ProgressItem struct {
	TotalInputs int    `json:"total_inputs"`
	Processed   int    `json:"processed"`
	Status      string `json:"status"`
	Findings    int    `json:"findings"`
	RawHits     int    `json:"raw_hits"`
}

// TaskSummaryItem 任务列表元素输出结构
type TaskSummaryItem struct {
	TaskID             string   `json:"task_id"`
	Name               string   `json:"name"`
	Target             string   `json:"target"`
	SessionID          string   `json:"session_id"`
	Status             string   `json:"status"`
	IsTerminal         bool     `json:"is_terminal"`
	InputType          string   `json:"input_type"`
	InputPath          string   `json:"input_path"`
	CreatedAt          string   `json:"created_at"`
	StartedAt          *string  `json:"started_at"`
	FinishedAt         *string  `json:"finished_at"`
	TotalFindings      int      `json:"total_findings"`
	TotalRawHits       int      `json:"total_raw_hits"`
	TotalFiles         int      `json:"total_files"`
	ScannedFiles       int      `json:"scanned_files"`
	EngineVersion      string   `json:"engine_version"`
	RuleSetVersion     string   `json:"rule_set_version"`
	FailReason         *string  `json:"fail_reason"`
	FailReasonCategory *string  `json:"fail_reason_category"`
	FailReasonIncluded bool     `json:"fail_reason_included"`
	Warnings           []string `json:"warnings"`
}

// FindingItem Finding 列表元素输出结构
type FindingItem struct {
	FindingID                 string         `json:"finding_id"`
	TaskID                    string         `json:"task_id"`
	FingerprintID             string         `json:"fingerprint_id"`
	RuleID                    string         `json:"rule_id"`
	Category                  string         `json:"category"`
	Tier                      string         `json:"tier"`
	MatchConfidence           int            `json:"match_confidence"`
	Severity                  string         `json:"severity"`
	ValidationStatus          string         `json:"validation_status"`
	ExposureContext           string         `json:"exposure_context"`
	Status                    string         `json:"status"`
	Placeholder               bool           `json:"placeholder"`
	Tentative                 bool           `json:"tentative"`
	HitCount                  int            `json:"hit_count"`
	LocationsTruncated        bool           `json:"locations_truncated"`
	CountUnknown              bool           `json:"count_unknown"`
	LocationsTruncatedUnknown bool           `json:"locations_truncated_unknown"`
	FoundAt                   string         `json:"found_at"`
	Value                     *string        `json:"value"`
	Meta                      map[string]any `json:"meta"`
	DedupKeys                 []string       `json:"dedup_keys"`
}

// FindingDetailItem nested object
type FindingDetailItem struct {
	FindingID                 string         `json:"finding_id"`
	TaskID                    string         `json:"task_id"`
	FingerprintID             string         `json:"fingerprint_id"`
	RuleID                    string         `json:"rule_id"`
	Category                  string         `json:"category"`
	Tier                      string         `json:"tier"`
	MatchConfidence           int            `json:"match_confidence"`
	Severity                  string         `json:"severity"`
	ValidationStatus          string         `json:"validation_status"`
	ExposureContext           string         `json:"exposure_context"`
	Status                    string         `json:"status"`
	Placeholder               bool           `json:"placeholder"`
	Tentative                 bool           `json:"tentative"`
	HitCount                  int            `json:"hit_count"`
	LocationsTruncated        bool           `json:"locations_truncated"`
	CountUnknown              bool           `json:"count_unknown"`
	LocationsTruncatedUnknown bool           `json:"locations_truncated_unknown"`
	FoundAt                   string         `json:"found_at"`
	Value                     *string        `json:"value"`
	Meta                      map[string]any `json:"meta"`
	DedupKeys                 []string       `json:"dedup_keys"`
}

// EvidenceRefItem 证据轻量定位引用输出结构
type EvidenceRefItem struct {
	EvidenceID string `json:"evidence_id"`
	FindingID  string `json:"finding_id"`
	TaskID     string `json:"task_id"`
	InputID    string `json:"input_id"`
	Part       string `json:"part"`
	ReqMethod  string `json:"req_method"`
	RespStatus int    `json:"resp_status"`
	MimeType   string `json:"mime_type"`
	JSONPath   string `json:"json_path"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	ByteOffset *int   `json:"byte_offset"`
	EntryIndex *int   `json:"entry_index"`
	FoundAt    string `json:"found_at"`
}

// RuleItem nested array item
type RuleItem struct {
	RuleID      string `json:"rule_id"`
	Name        string `json:"name"`
	Tier        string `json:"tier"`
	Description string `json:"description"`
	Sensitive   bool   `json:"sensitive"`
	Priority    int    `json:"priority"`
}

// AnalyzeOutput 工具 analyze 的成功输出结构
type AnalyzeOutput struct {
	TaskID             string         `json:"task_id"`
	Name               string         `json:"name"`
	Status             string         `json:"status"`
	InputType          string         `json:"input_type"`
	CreatedAt          string         `json:"created_at"`
	StartedAt          *string        `json:"started_at"`
	FinishedAt         *string        `json:"finished_at"`
	IsTerminal         bool           `json:"is_terminal"`
	ResultsFinal       bool           `json:"results_final"`
	TotalFiles         int            `json:"total_files"`
	ScannedFiles       int            `json:"scanned_files"`
	TotalFindings      int            `json:"total_findings"`
	InputsRegistered   int            `json:"inputs_registered"`
	Deduplicated       bool           `json:"deduplicated"`
	WaitTimedOut       bool           `json:"wait_timed_out"`
	FailReason         *string        `json:"fail_reason"`
	FailReasonCategory *string        `json:"fail_reason_category"`
	FailReasonIncluded bool           `json:"fail_reason_included"`
	Warnings           []string       `json:"warnings"`
	ScopeLevel         string         `json:"scope_level"`
	Target             string         `json:"target"`
	BindingSource      string         `json:"binding_source"`
	Context            *contextHeader `json:"context,omitempty"`
}

// GetTaskStatusOutput 工具 get_task_status 的成功输出结构
type GetTaskStatusOutput struct {
	TaskID             string         `json:"task_id"`
	Name               string         `json:"name"`
	Status             string         `json:"status"`
	IsTerminal         bool           `json:"is_terminal"`
	ResultsFinal       bool           `json:"results_final"`
	InputType          string         `json:"input_type"`
	InputPath          string         `json:"input_path"`
	CreatedAt          string         `json:"created_at"`
	StartedAt          *string        `json:"started_at"`
	FinishedAt         *string        `json:"finished_at"`
	TotalFindings      int            `json:"total_findings"`
	TotalRawHits       int            `json:"total_raw_hits"`
	TotalFiles         int            `json:"total_files"`
	ScannedFiles       int            `json:"scanned_files"`
	EngineVersion      string         `json:"engine_version"`
	RuleSetVersion     string         `json:"rule_set_version"`
	FailReason         *string        `json:"fail_reason"`
	FailReasonCategory *string        `json:"fail_reason_category"`
	FailReasonIncluded bool           `json:"fail_reason_included"`
	Warnings           []string       `json:"warnings"`
	Progress           ProgressItem   `json:"progress"`
	ConfigSnapshot     string         `json:"config_snapshot"`
	SchemaVersion      int            `json:"schema_version"`
	Context            *contextHeader `json:"context,omitempty"`
}

// CancelTaskOutput 工具 cancel_task 的成功输出结构
type CancelTaskOutput struct {
	TaskID             string         `json:"task_id"`
	PreviousStatus     string         `json:"previous_status"`
	Status             string         `json:"status"`
	IsTerminal         bool           `json:"is_terminal"`
	CancelAccepted     bool           `json:"cancel_accepted"`
	AlreadyCancelled   bool           `json:"already_cancelled"`
	WorkerFinished     bool           `json:"worker_finished"`
	FailReason         *string        `json:"fail_reason"`
	FailReasonCategory *string        `json:"fail_reason_category"`
	FailReasonIncluded bool           `json:"fail_reason_included"`
	FinishedAt         *string        `json:"finished_at"`
	Context            *contextHeader `json:"context,omitempty"`
}

// ListTasksOutput 工具 list_tasks 的成功输出结构
type ListTasksOutput struct {
	Items              []TaskSummaryItem `json:"items"`
	FailReasonIncluded bool              `json:"fail_reason_included"`
	Returned           int               `json:"returned"`
	TotalMatching      int               `json:"total_matching"`
	TotalMatchingExact bool              `json:"total_matching_exact"`
	HasMore            bool              `json:"has_more"`
	NextCursor         *string           `json:"next_cursor"`
	Context            *contextHeader    `json:"context,omitempty"`
}

// ListFindingsOutput 工具 list_findings 的成功输出结构
type ListFindingsOutput struct {
	Items               []FindingItem  `json:"items"`
	Returned            int            `json:"returned"`
	TotalMatching       int            `json:"total_matching"`
	TotalMatchingExact  bool           `json:"total_matching_exact"`
	HasMore             bool           `json:"has_more"`
	NextCursor          *string        `json:"next_cursor"`
	ValueFieldsIncluded bool           `json:"value_fields_included"`
	ReferencesHidden    int            `json:"references_hidden"`
	Context             *contextHeader `json:"context,omitempty"`
}

// GetFindingOutput 工具 get_finding 的成功输出结构
type GetFindingOutput struct {
	Finding             FindingDetailItem `json:"finding"`
	EvidenceRefs        []EvidenceRefItem `json:"evidence_refs"`
	EvidenceReturned    int               `json:"evidence_returned"`
	EvidenceTruncated   bool              `json:"evidence_truncated"`
	ValueFieldsIncluded bool              `json:"value_fields_included"`
	Context             *contextHeader    `json:"context,omitempty"`
}

// GetEvidenceOutput 工具 get_evidence 的成功输出结构
type GetEvidenceOutput struct {
	EvidenceID           string         `json:"evidence_id"`
	FindingID            string         `json:"finding_id"`
	TaskID               string         `json:"task_id"`
	InputID              string         `json:"input_id"`
	InputPath            string         `json:"input_path"`
	SourceSHA256         string         `json:"source_sha256"`
	Part                 string         `json:"part"`
	EntryIndex           *int           `json:"entry_index"`
	ReqMethod            string         `json:"req_method"`
	ReqURL               string         `json:"req_url"`
	ReqURLOffset         int            `json:"req_url_offset"`
	ReqURLHasMore        bool           `json:"req_url_has_more"`
	ReqURLNextOffset     *int           `json:"req_url_next_offset"`
	ReqURLTotalChars     int            `json:"req_url_total_chars"`
	ReqURLReturnedChars  int            `json:"req_url_returned_chars"`
	ReqURLTruncated      bool           `json:"req_url_truncated"`
	RespStatus           int            `json:"resp_status"`
	MimeType             string         `json:"mime_type"`
	JSONPath             string         `json:"json_path"`
	Line                 int            `json:"line"`
	Column               int            `json:"column"`
	ByteOffset           *int           `json:"byte_offset"`
	RuleID               string         `json:"rule_id"`
	FoundAt              string         `json:"found_at"`
	Context              string         `json:"context"`
	ContextTotalChars    int            `json:"context_total_chars"`
	ContextOffset        int            `json:"context_offset"`
	ContextReturnedChars int            `json:"context_returned_chars"`
	ContextTruncated     bool           `json:"context_truncated"`
	HasMore              bool           `json:"has_more"`
	NextOffset           *int           `json:"next_offset"`
	ContentScopeNote     string         `json:"content_scope_note"`
	ContextHeader        *contextHeader `json:"context_header,omitempty"`
}

// ListRulesOutput 工具 list_rules 的成功输出结构
type ListRulesOutput struct {
	Rules          []RuleItem     `json:"rules"`
	Count          int            `json:"count"`
	RuleSetVersion string         `json:"rule_set_version"`
	ScopeNotes     []string       `json:"scope_notes"`
	Context        *contextHeader `json:"context,omitempty"`
}
