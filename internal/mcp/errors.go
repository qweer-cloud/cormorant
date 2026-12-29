package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	mcpgo "github.com/modelcontextprotocol/go-sdk/mcp"

	"cormorant/internal/domain"
	"cormorant/internal/report"
)

// toolError 是 MCP 工具级业务错误（isError=true + JSON 信封），message 严格取自固定文案表。
type toolError struct {
	Code      string
	Message   string
	Retryable bool
	Details   map[string]any
	cause     error
	reqID     string
}

func (e *toolError) Error() string {
	if e == nil {
		return ""
	}
	return e.Code + ": " + e.Message
}

func (e *toolError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// auditError 是审计器内部返回的阶段错误载体（Stage 为 11 个受控短码之一），Err 仅用于 stderr 诊断。
type auditError struct {
	Stage string
	Err   error
}

func (e *auditError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return "audit stage " + e.Stage + ": " + e.Err.Error()
	}
	return "audit stage " + e.Stage
}

func (e *auditError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

var validAuditStages = map[string]bool{
	"lock": true, "open": true, "seek": true, "write": true, "sync": true, "close": true,
	"tail": true, "acl": true, "rotate_rename": true, "rotate_create": true, "rotate_reopen": true,
}

func newAuditError(stage string, err error) *auditError {
	if !validAuditStages[stage] {
		stage = "write"
	}
	return &auditError{Stage: stage, Err: err}
}

// sanitizeDetailValue 只放行安全标量/字符串数组，并清除 C0/DEL 控制字符防止 ESC 注入。
func sanitizeDetailValue(v any) (any, bool) {
	cleanStr := func(s string) (string, bool) {
		// D-21：清除 C0/DEL、Unicode 双向控制与零宽字符（终端欺骗/日志注入）；
		// 超长截断而非整字段静默丢弃。
		cleaned := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			switch r {
			case '\u200b', '\u200c', '\u200d', '\ufeff',
				'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
				'\u2066', '\u2067', '\u2068', '\u2069':
				return -1
			}
			return r
		}, s)
		if len(cleaned) > 512 {
			cleaned = cleaned[:512]
			for len(cleaned) > 0 && !utf8.ValidString(cleaned) {
				cleaned = cleaned[:len(cleaned)-1]
			}
		}
		return cleaned, true
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case int:
		return x, true
	case int64:
		return x, true
	case string:
		return cleanStr(x)
	case []string:
		if len(x) == 0 || len(x) > 64 {
			return nil, false
		}
		out := make([]string, 0, len(x))
		for _, s := range x {
			cs, ok := cleanStr(s)
			if !ok {
				return nil, false
			}
			out = append(out, cs)
		}
		return out, true
	default:
		return nil, false
	}
}

// newToolError 使用 §6.3 固定文案表与 details 白名单构造业务错误（绝不透传动态 err.Error() 到 message）。
func newToolError(code string, details map[string]any, cause error) *toolError {
	msg, ok := errorFixedMessages[code]
	if !ok {
		code = errCodeInternalError
		msg = errorFixedMessages[code]
	}
	outDetails := make(map[string]any)
	wl := errorDetailsWhitelist[code]
	for k, v := range details {
		if !wl[k] {
			continue
		}
		if cv, ok := sanitizeDetailValue(v); ok {
			outDetails[k] = cv
		}
	}
	return &toolError{
		Code:      code,
		Message:   msg,
		Retryable: errorRetryable[code],
		Details:   outDetails,
		cause:     cause,
		reqID:     newRequestID(),
	}
}

// newAuditToolError 将审计阶段错误转换为 AUDIT_UNAVAILABLE（details.stage 精确对应失败阶段）。
func newAuditToolErrorWithTask(err error, taskID string) *toolError {
	te := newAuditToolError(err)
	if taskID != "" {
		if te.Details == nil {
			te.Details = map[string]any{}
		}
		te.Details["task_id"] = taskID
	}
	return te
}

func newAuditToolError(err error) *toolError {
	stage := "write"
	var ae *auditError
	if errors.As(err, &ae) && ae != nil && validAuditStages[ae.Stage] {
		stage = ae.Stage
	}
	return newToolError(errCodeAuditUnavailable, map[string]any{"stage": stage}, err)
}

// toolErrorResult 按 §5.0/§6.2 包装为 isError=true + TextContent JSON 信封，structuredContent 留空。
func toolErrorResult(te *toolError) *mcpgo.CallToolResult {
	if te == nil {
		te = newToolError(errCodeInternalError, nil, nil)
	}
	env := struct {
		Error struct {
			Code      string         `json:"code"`
			Message   string         `json:"message"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}{}
	env.Error.Code = te.Code
	env.Error.Message = te.Message
	env.Error.Retryable = te.Retryable
	if te.Details == nil {
		env.Error.Details = map[string]any{}
	} else {
		env.Error.Details = te.Details
	}
	b, err := json.Marshal(env)
	if err != nil {
		// 只包含受控基本类型的 map 不会失败；兜底用最简安全信封。
		b = []byte(`{"error":{"code":"INTERNAL_ERROR","message":"服务端内部处理失败，请通过 request_id 查看服务端诊断日志。","retryable":true,"details":{}}}`)
	}
	return &mcpgo.CallToolResult{
		IsError: true,
		Content: []mcpgo.Content{&mcpgo.TextContent{Text: string(b)}},
	}
}

func newRequestID() string {
	return domain.NewULID()
}

// writeStderrDiag 将完整底层错误经 report.SanitizeDisplay 中和后只写 stderr（不进 MCP 响应/审计明细）。
func writeStderrDiag(w io.Writer, requestID string, err error) {
	if w == nil {
		w = os.Stderr
	}
	msg := ""
	if err != nil {
		msg = report.SanitizeDisplay(err.Error())
	}
	fmt.Fprintf(w, "mcp-diag request_id=%s error=%s\n", report.SanitizeDisplay(requestID), msg)
}

// isContextTimeout 判断错误是否为上下文超时（包括 DB 事务排队或 SQL 超时链路）。
func isContextTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	return false
}

// mapQueryStoreError 将统一 queryCtx 数据库访问错误映射为受控业务错误（QUERY_TIMEOUT / SERVICE_UNAVAILABLE）。
func mapQueryStoreError(ctx context.Context, queryTimeoutMS int, err error) *toolError {
	if err == nil {
		return nil
	}
	if isContextTimeout(ctx, err) {
		return newToolError(errCodeQueryTimeout, map[string]any{"timeout_ms": queryTimeoutMS}, err)
	}
	if errors.Is(err, domain.ErrInvalidArgument) {
		return newToolError(errCodeInvalidArgument, map[string]any{"reason": "range"}, err)
	}
	return newToolError(errCodeServiceUnavailable, map[string]any{"retry_after_ms": 1000}, err)
}
