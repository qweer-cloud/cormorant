// Code generated from sealed docs/mcp-design.md section 6.3 error table. DO NOT EDIT.
package mcp

var errorFixedMessages = map[string]string{
	"INVALID_ARGUMENT":          "请求参数不合法，请按 details 指示的字段检查取值。",
	"INVALID_CURSOR":            "分页游标无效或与当前过滤条件不匹配，请不带 cursor 重新查询第一页。",
	"PERMISSION_DENIED":         "当前 MCP Server 未开启该操作所需的权限范围，需要用户在服务端启动配置中开启。",
	"PATH_FORBIDDEN":            "目标路径不在允许访问的根目录内，或包含不允许的路径形态/链接组件。",
	"INPUT_NOT_FOUND":           "指定下标的输入路径不存在，或不是可扫描的普通文件/目录。",
	"INPUT_TOO_LARGE":           "输入文本超过大小上限。",
	"INVALID_INPUT_CONTENT":     "输入内容无法作为可扫描数据分析（解析失败或无有效内容）。",
	"TASK_NOT_FOUND":            "指定的一个或多个任务 ID 不存在。",
	"FINDING_NOT_FOUND":         "指定的 Finding 不存在或不属于指定任务。",
	"EVIDENCE_NOT_FOUND":        "指定的证据不存在或不属于指定任务。",
	"EVIDENCE_FINDING_MISMATCH": "指定证据与预期的关联 Finding 不一致。",
	"TASK_ALREADY_RUNNING":      "该任务已在运行中，请查询其当前状态。",
	"TASK_NOT_CANCELLABLE":      "任务当前状态不允许取消（可能已完成、已失败或正在写入终态）。",
	"IDEMPOTENCY_CONFLICT":      "幂等请求键已被用于不同的请求参数。",
	"TOO_MANY_RUNNING_TASKS":    "当前运行中的任务数已达服务端上限，请等待部分任务完成后再提交。",
	"RESULT_SET_TOO_LARGE":      "符合条件的记录数超过单次查询可处理的安全预算上限，请增加过滤条件缩小范围。",
	"QUERY_TIMEOUT":             "数据库查询在限定时间内未完成（可能正等待其他写事务释放锁），请稍后重试或缩小查询范围。",
	"NO_INPUTS_TO_SCAN":         "扫描器未找到可分析的有效输入内容。",
	"UNSUPPORTED_INPUT_TYPE":    "该输入类型不支持自动扫描。",
	"AUDIT_UNAVAILABLE":         "安全审计日志写入或持久化失败，已按安全策略阻止返回敏感原文。",
	"SERVICE_UNAVAILABLE":       "后端存储暂时不可用（可能正忙或超时），请稍后重试。",
	"INTERNAL_ERROR":            "服务端内部处理失败，请通过 request_id 查看服务端诊断日志。",
}

var errorRetryable = map[string]bool{
	"INVALID_ARGUMENT":          false,
	"INVALID_CURSOR":            false,
	"PERMISSION_DENIED":         false,
	"PATH_FORBIDDEN":            false,
	"INPUT_NOT_FOUND":           false,
	"INPUT_TOO_LARGE":           false,
	"INVALID_INPUT_CONTENT":     false,
	"TASK_NOT_FOUND":            false,
	"FINDING_NOT_FOUND":         false,
	"EVIDENCE_NOT_FOUND":        false,
	"EVIDENCE_FINDING_MISMATCH": false,
	"TASK_ALREADY_RUNNING":      true,
	"TASK_NOT_CANCELLABLE":      false,
	"IDEMPOTENCY_CONFLICT":      false,
	"TOO_MANY_RUNNING_TASKS":    true,
	"RESULT_SET_TOO_LARGE":      false,
	"QUERY_TIMEOUT":             true,
	"NO_INPUTS_TO_SCAN":         false,
	"UNSUPPORTED_INPUT_TYPE":    false,
	"AUDIT_UNAVAILABLE":         true,
	"SERVICE_UNAVAILABLE":       true,
	"INTERNAL_ERROR":            true,
}

var errorDetailsWhitelist = map[string]map[string]bool{
	"INVALID_ARGUMENT":          {"field": true, "reason": true, "limit_min": true, "limit_max": true, "allowed_values": true, "invalid_categories": true, "task_id": true, "current_target": true, "detected_target": true, "what_happened": true, "stored": true, "next": true},
	"INVALID_CURSOR":            {"reason": true},
	"PERMISSION_DENIED":         {"required_scope": true, "how_to_enable": true},
	"PATH_FORBIDDEN":            {"path_index": true, "reason": true, "allowed_roots": true, "how_to_enable": true},
	"INPUT_NOT_FOUND":           {"path_index": true},
	"INPUT_TOO_LARGE":           {"input_index": true, "spec_index": true, "limit_bytes": true, "actual_bytes": true},
	"INVALID_INPUT_CONTENT":     {"input_index": true, "reason_code": true, "task_id": true},
	"TASK_NOT_FOUND":            {"task_id": true, "missing_task_ids": true},
	"FINDING_NOT_FOUND":         {"finding_id": true},
	"EVIDENCE_NOT_FOUND":        {"evidence_id": true},
	"EVIDENCE_FINDING_MISMATCH": {"evidence_id": true, "actual_finding_id": true},
	"TASK_ALREADY_RUNNING":      {"task_id": true},
	"TASK_NOT_CANCELLABLE":      {"task_id": true, "previous_status": true, "current_status": true, "is_terminal": true},
	"IDEMPOTENCY_CONFLICT":      {"client_request_id": true, "original_task_id": true},
	"TOO_MANY_RUNNING_TASKS":    {"max_running": true, "current_running": true},
	"RESULT_SET_TOO_LARGE":      {"max_query_rows": true, "scope_hint": true},
	"QUERY_TIMEOUT":             {"timeout_ms": true, "request_id": true, "task_id": true},
	"NO_INPUTS_TO_SCAN":         {"reason_code": true},
	"UNSUPPORTED_INPUT_TYPE":    {"input_type": true},
	"AUDIT_UNAVAILABLE":         {"stage": true, "task_id": true},
	"SERVICE_UNAVAILABLE":       {"retry_after_ms": true, "request_id": true, "task_id": true},
	"INTERNAL_ERROR":            {"request_id": true},
}

const errCodeInvalidArgument = "INVALID_ARGUMENT"
const errCodeInvalidCursor = "INVALID_CURSOR"
const errCodePermissionDenied = "PERMISSION_DENIED"
const errCodePathForbidden = "PATH_FORBIDDEN"
const errCodeInputNotFound = "INPUT_NOT_FOUND"
const errCodeInputTooLarge = "INPUT_TOO_LARGE"
const errCodeInvalidInputContent = "INVALID_INPUT_CONTENT"
const errCodeTaskNotFound = "TASK_NOT_FOUND"
const errCodeFindingNotFound = "FINDING_NOT_FOUND"
const errCodeEvidenceNotFound = "EVIDENCE_NOT_FOUND"
const errCodeEvidenceFindingMismatch = "EVIDENCE_FINDING_MISMATCH"
const errCodeTaskAlreadyRunning = "TASK_ALREADY_RUNNING"
const errCodeTaskNotCancellable = "TASK_NOT_CANCELLABLE"
const errCodeIdempotencyConflict = "IDEMPOTENCY_CONFLICT"
const errCodeTooManyRunningTasks = "TOO_MANY_RUNNING_TASKS"
const errCodeResultSetTooLarge = "RESULT_SET_TOO_LARGE"
const errCodeQueryTimeout = "QUERY_TIMEOUT"
const errCodeNoInputsToScan = "NO_INPUTS_TO_SCAN"
const errCodeUnsupportedInputType = "UNSUPPORTED_INPUT_TYPE"
const errCodeAuditUnavailable = "AUDIT_UNAVAILABLE"
const errCodeServiceUnavailable = "SERVICE_UNAVAILABLE"
const errCodeInternalError = "INTERNAL_ERROR"
