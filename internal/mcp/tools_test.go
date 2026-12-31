package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mcpgo "github.com/modelcontextprotocol/go-sdk/mcp"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

// ---------- 线程安全的 stderr 捕获与审计 sink 测试替身 ----------

type mcpTestSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *mcpTestSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *mcpTestSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mcpTestAuditSink struct {
	mu    sync.Mutex
	lines [][]byte
	err   error
	stage string
}

func (s *mcpTestAuditSink) AppendAndSync(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		stage := s.stage
		if stage == "" {
			stage = "sync"
		}
		return newAuditError(stage, s.err)
	}
	cp := append([]byte(nil), line...)
	s.lines = append(s.lines, cp)
	return nil
}

func (s *mcpTestAuditSink) Lines() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.lines))
	for i, l := range s.lines {
		out[i] = append([]byte(nil), l...)
	}
	return out
}

func (s *mcpTestAuditSink) SetFail(stage string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stage = stage
	s.err = err
}

// ---------- MCP 测试环境（真实 SQLite + Service + NewServer + InMemoryTransport + SDK Client） ----------

type mcpTestEnvOpts struct {
	Scopes          ScopeConfig
	MaxQueryRows    int
	QueryTimeout    time.Duration
	MaxRunning      int
	Roots           []string
	StartCWD        string
	Audit           auditSink
	SvcOverride     serviceAPI
	ProtocolVersion string
	EngineCtxWidth  int
}

type mcpTestEnv struct {
	t      *testing.T
	st     *sqlite.Store
	svc    *service.Service
	be     *Backend
	ss     *mcpgo.ServerSession
	cs     *mcpgo.ClientSession
	audit  *mcpTestAuditSink
	stderr *mcpTestSyncBuffer
	cancel context.CancelFunc
}

func mcpTestFP(t *testing.T) *fingerprint.Service {
	t.Helper()
	key := make([]byte, fingerprint.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func newMCPTestEnv(t *testing.T, opt mcpTestEnvOpts) *mcpTestEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "mcp.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	// 先注册 DB Close，使其在 LIFO 中最后执行（会话关闭后再关 DB）。
	t.Cleanup(func() { _ = st.Close() })

	ctxWidth := opt.EngineCtxWidth
	if ctxWidth <= 0 {
		ctxWidth = 90
	}
	svc, err := service.New(st, mcpTestFP(t), service.Config{
		Actor:          domain.ActorMCP,
		Rules:          rule.All(),
		EngineVersion:  service.DefaultEngineVersion,
		RuleSetVersion: service.DefaultRuleSetVersion,
		EngineOptions:  engine.Options{ContextWidth: ctxWidth},
	})
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}

	cwd := opt.StartCWD
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	pc, err := newPathChecker(opt.Roots, cwd)
	if err != nil {
		t.Fatalf("newPathChecker: %v", err)
	}

	auditSink := opt.Audit
	var recAudit *mcpTestAuditSink
	if auditSink == nil {
		recAudit = &mcpTestAuditSink{}
		auditSink = recAudit
	}
	var svcAPI serviceAPI = svc
	if opt.SvcOverride != nil {
		svcAPI = opt.SvcOverride
	}

	qTimeout := opt.QueryTimeout
	if qTimeout <= 0 {
		qTimeout = 5 * time.Second
	}
	stderrBuf := &mcpTestSyncBuffer{}
	be, err := NewBackend(BackendConfig{
		Service:        svcAPI,
		Audit:          auditSink,
		Scopes:         opt.Scopes,
		PathChecker:    pc,
		Rules:          rule.All(),
		RuleSetVersion: service.DefaultRuleSetVersion,
		MaxQueryRows:   opt.MaxQueryRows,
		QueryTimeout:   qTimeout,
		MaxRunning:     opt.MaxRunning,
		Stderr:         stderrBuf,
	})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := NewServer(be)

	sTr, cTr := mcpgo.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, sTr, nil)
	if err != nil {
		cancel()
		t.Fatalf("server Connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	cli := mcpgo.NewClient(&mcpgo.Implementation{Name: "mcp-test-client", Version: "1.0.0"}, nil)
	csOpts := &mcpgo.ClientSessionOptions{ProtocolVersion: opt.ProtocolVersion}
	cs, err := cli.Connect(ctx, cTr, csOpts)
	if err != nil {
		cancel()
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	return &mcpTestEnv{
		t: t, st: st, svc: svc, be: be, ss: ss, cs: cs,
		audit: recAudit, stderr: stderrBuf, cancel: cancel,
	}
}

func (e *mcpTestEnv) callRaw(name string, args any) (*mcpgo.CallToolResult, error) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return e.cs.CallTool(ctx, &mcpgo.CallToolParams{Name: name, Arguments: args})
}

func resultToMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal structuredContent: %v", err)
	}
	if string(b) == "null" {
		return nil
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal structuredContent map: %v (raw=%s)", err, string(b))
	}
	return m
}

func (e *mcpTestEnv) callOK(name string, args any) map[string]any {
	e.t.Helper()
	res, err := e.callRaw(name, args)
	if err != nil {
		e.t.Fatalf("CallTool %s 协议层报错（如 -32603）: %v", name, err)
	}
	if res == nil {
		e.t.Fatalf("CallTool %s 返回 nil result", name)
	}
	if res.IsError {
		s := e.stderr.String()
		if len(s) > 1500 {
			s = s[len(s)-1500:]
		}
		e.t.Fatalf("CallTool %s 预期成功却 isError=true: %s\nstderr tail: %s", name, contentText(res), s)
	}
	m := resultToMap(e.t, res.StructuredContent)
	if m == nil {
		e.t.Fatalf("CallTool %s structuredContent 为空", name)
	}
	return m
}

func contentText(res *mcpgo.CallToolResult) string {
	if res == nil {
		return ""
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcpgo.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

type mcpErrEnvelope struct {
	Code      string
	Message   string
	Retryable bool
	Details   map[string]any
	RawText   string
}

func (e *mcpTestEnv) callErr(name string, args any) mcpErrEnvelope {
	e.t.Helper()
	res, err := e.callRaw(name, args)
	if err != nil {
		e.t.Fatalf("CallTool %s 返回了 Go error（应为 isError 工具结果）: %v", name, err)
	}
	if !res.IsError {
		e.t.Fatalf("CallTool %s 预期 isError=true 却成功: %s", name, contentText(res))
	}
	txt := contentText(res)
	var parsed struct {
		Error *struct {
			Code      string         `json:"code"`
			Message   string         `json:"message"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(txt), &parsed); err != nil || parsed.Error == nil {
		e.t.Fatalf("CallTool %s 错误文本不是标准 JSON error 信封: %s", name, txt)
	}
	if parsed.Error.Details == nil {
		parsed.Error.Details = map[string]any{}
	}
	return mcpErrEnvelope{
		Code:      parsed.Error.Code,
		Message:   parsed.Error.Message,
		Retryable: parsed.Error.Retryable,
		Details:   parsed.Error.Details,
		RawText:   txt,
	}
}

func (e *mcpTestEnv) mustErrCode(name string, args any, wantCode string) mcpErrEnvelope {
	e.t.Helper()
	env := e.callErr(name, args)
	if env.Code != wantCode {
		e.t.Fatalf("CallTool %s 错误码 = %s，期望 %s（raw=%s）", name, env.Code, wantCode, env.RawText)
	}
	if env.Message != errorFixedMessages[wantCode] {
		e.t.Fatalf("错误 message 非固定文案: got=%q want=%q", env.Message, errorFixedMessages[wantCode])
	}
	if env.Retryable != errorRetryable[wantCode] {
		e.t.Fatalf("错误 retryable = %v，期望 %v", env.Retryable, errorRetryable[wantCode])
	}
	for bad := range env.Details {
		if !errorDetailsWhitelist[wantCode][bad] {
			e.t.Fatalf("错误 details 含白名单外字段 %q: %s", bad, env.RawText)
		}
	}
	return env
}

func toStr(v any) string {
	s, _ := v.(string)
	return s
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	}
	return 0
}

func toBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func assertHasKeys(t *testing.T, m map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			t.Fatalf("响应缺少 required 键 %q（keys=%v）", k, mapKeys(m))
		}
	}
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------- 1. tools/list、Schema、annotations、工具描述 ----------

func TestMCPToolsListSchemasAndAnnotations(t *testing.T) {
	for _, proto := range []string{"", "2025-11-25"} {
		name := "default-proto"
		if proto != "" {
			name = proto
		}
		t.Run(name, func(t *testing.T) {
			e := newMCPTestEnv(t, mcpTestEnvOpts{ProtocolVersion: proto})
			res, err := e.cs.ListTools(context.Background(), nil)
			if err != nil {
				t.Fatalf("ListTools: %v", err)
			}
			wantSet := []string{"analyze", "get_task_status", "cancel_task", "list_tasks", "list_findings", "get_finding", "get_evidence", "list_rules", "list_finding_status", "check_report_gate", "mark_finding_status", "set_target", "list_targets", "get_context"}
			wantOrder := append([]string(nil), wantSet...)
			sort.Strings(wantOrder) // SDK tools/list 按名称字典序确定性返回（§11.3 明确允许）
			if len(res.Tools) != len(wantOrder) {
				t.Fatalf("tools/list 数量 = %d，期望 %d", len(res.Tools), len(wantOrder))
			}
			annSeen := map[string]*mcpgo.ToolAnnotations{}
			for i, tool := range res.Tools {
				if tool.Name != wantOrder[i] {
					t.Fatalf("工具确定性顺序第 %d 位 = %s，期望字典序 %s", i, tool.Name, wantOrder[i])
				}
				if tool.InputSchema == nil || tool.OutputSchema == nil {
					t.Fatalf("工具 %s Schema 缺失", tool.Name)
				}
				inB, _ := json.Marshal(tool.InputSchema)
				outB, _ := json.Marshal(tool.OutputSchema)
				inS := string(inB)
				if strings.Contains(inS, "show_secret") {
					t.Fatalf("工具 %s 不应存在 show_secret", tool.Name)
				}
				if len(outB) == 0 {
					t.Fatalf("工具 %s outputSchema 为空", tool.Name)
				}
				inSchema := map[string]any{}
				_ = json.Unmarshal(inB, &inSchema)
				props, _ := inSchema["properties"].(map[string]any)
				annSeen[tool.Name] = tool.Annotations
				switch tool.Name {
				case "list_findings", "get_finding":
					iv, ok := props["include_values"].(map[string]any)
					if !ok || iv["default"] != false {
						t.Fatalf("%s include_values.default 应为 false: %v", tool.Name, props["include_values"])
					}
				}
				if tool.Name == "analyze" || tool.Name == "get_task_status" || tool.Name == "cancel_task" || tool.Name == "list_tasks" {
					if !strings.Contains(tool.Description, "Raw-First") || !strings.Contains(tool.Description, "`warnings`") {
						t.Fatalf("%s description 缺少 fail_reason/warnings 知情文案", tool.Name)
					}
					if !strings.Contains(tool.Description, diagPointer) {
						t.Fatalf("%s description 未包含诊断原文短指针（全文在 server instructions）", tool.Name)
					}
				}
				if tool.Name == "get_evidence" && (!strings.Contains(tool.Description, "has_more") || !strings.Contains(tool.Description, "req_url_has_more")) {
					t.Fatalf("get_evidence description 缺少 has_more/req_url_has_more 续读规则")
				}
				if strings.Contains(tool.Description, "SQL Keyset") == false && (tool.Name == "list_tasks" || tool.Name == "list_findings") {
					t.Fatalf("%s description 未说明非 SQL Keyset 分页", tool.Name)
				}
			}
			// §3.1 精确注解断言
			a := annSeen["analyze"]
			if a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint || a.IdempotentHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
				t.Fatalf("analyze annotations 不符: %+v", a)
			}
			c := annSeen["cancel_task"]
			if c == nil || c.ReadOnlyHint || c.DestructiveHint == nil || !*c.DestructiveHint || !c.IdempotentHint || c.OpenWorldHint == nil || *c.OpenWorldHint {
				t.Fatalf("cancel_task annotations 不符: %+v", c)
			}
			// D-16：可披露 raw 且写审计的工具非只读/非幂等；list_rules 保持只读。
			for _, rn := range []string{"get_task_status", "list_tasks", "list_findings", "get_finding", "get_evidence"} {
				ra := annSeen[rn]
				if ra == nil || ra.ReadOnlyHint || ra.IdempotentHint || ra.OpenWorldHint == nil || *ra.OpenWorldHint {
					t.Fatalf("%s raw annotations 不符: %+v", rn, ra)
				}
			}
			if ra := annSeen["list_rules"]; ra == nil || !ra.ReadOnlyHint || !ra.IdempotentHint {
				t.Fatalf("list_rules readOnly annotations 不符: %+v", ra)
			}
		})
	}

	// --read-only 不注册写工具（analyze/cancel_task/mark_finding_status）
	eRO := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{ReadOnly: true}})
	resRO, err := eRO.cs.ListTools(context.Background(), nil)
	if err != nil || len(resRO.Tools) != 10 {
		t.Fatalf("--read-only tools/list 应为 10 个: n=%d err=%v", len(resRO.Tools), err)
	}
	wantRO := []string{"get_task_status", "list_tasks", "list_findings", "get_finding", "get_evidence", "list_rules", "list_finding_status", "check_report_gate", "list_targets", "get_context"}
	sort.Strings(wantRO)
	for i, tool := range resRO.Tools {
		if tool.Name != wantRO[i] {
			t.Fatalf("--read-only 第 %d 个工具 = %s，期望 %s", i, tool.Name, wantRO[i])
		}
	}
	// 即便绕过工具列表直接调用 Backend 写方法，仍按 task:ops 拒绝。
	if _, te := eRO.be.Analyze(context.Background(), AnalyzeInput{Inputs: []InlineInput{{Path: "a.js", Text: "var x=1;"}}}); te == nil || te.Code != "PERMISSION_DENIED" {
		t.Fatalf("--read-only 直接调 Backend.Analyze 应返回 PERMISSION_DENIED: %+v", te)
	} else if te.Details["required_scope"] != scopeTaskOps {
		t.Fatalf("required_scope 应为 task:ops: %+v", te.Details)
	}
	if _, te := eRO.be.CancelTask(context.Background(), CancelTaskInput{TaskID: "01JANYTASKID000000000000"}); te == nil || te.Code != "PERMISSION_DENIED" {
		t.Fatalf("--read-only 直接调 Backend.CancelTask 应返回 PERMISSION_DENIED: %+v", te)
	}
}

// ---------- 2. 空数组/非 nil/可空键不丢键/防 -32603 七场景 ----------

func TestMCPEmptyArraysNullsAndNoMinus32603(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{AllowRawEvidence: true}})

	// 场景 1：空库 list_tasks → items=[]、next_cursor=null、fail_reason 键（列表项内）。
	lt := e.callOK("list_tasks", map[string]any{})
	assertHasKeys(t, lt, "items", "fail_reason_included", "returned", "total_matching", "total_matching_exact", "has_more", "next_cursor")
	items, ok := lt["items"].([]any)
	if !ok || items == nil || len(items) != 0 || lt["next_cursor"] != nil || lt["total_matching"] != float64(0) {
		t.Fatalf("空 list_tasks 契约不符: %+v", lt)
	}

	// 场景 2：空库 list_findings → items=[]、value_fields_included=false、next_cursor=null。
	lf := e.callOK("list_findings", map[string]any{})
	lfItems, ok := lf["items"].([]any)
	if !ok || lfItems == nil || len(lfItems) != 0 || lf["next_cursor"] != nil || lf["value_fields_included"] != false {
		t.Fatalf("空 list_findings 契约不符: %+v", lf)
	}

	// 场景 3：空库 list_rules → 20 条去重规则、scope_notes 非空非 null。
	lr := e.callOK("list_rules", map[string]any{})
	rulesArr, ok := lr["rules"].([]any)
	if !ok || len(rulesArr) != 20 || toInt(lr["count"]) != 20 {
		t.Fatalf("list_rules 应有 20 条去重规则: %+v", lr["count"])
	}
	notes, ok := lr["scope_notes"].([]any)
	if !ok || len(notes) < 3 || lr["rule_set_version"] != service.DefaultRuleSetVersion {
		t.Fatalf("list_rules scope_notes/rule_set_version 不符: %+v", lr)
	}
	seenRuleIDs := map[string]bool{}
	for _, r := range rulesArr {
		rm := r.(map[string]any)
		rid := toStr(rm["rule_id"])
		if seenRuleIDs[rid] {
			t.Fatalf("list_rules 出现重复 rule_id: %s", rid)
		}
		seenRuleIDs[rid] = true
		if toStr(rm["name"]) == "" || toStr(rm["tier"]) == "" {
			t.Fatalf("list_rules 字段缺失: %+v", rm)
		}
	}

	// 制造一条真实任务与 Finding/Evidence。
	secVal := "McpUniqueSecretVal2026!"
	an := e.callOK("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "app.js", "text": "var password = \"" + secVal + "\";\nvar password = \"" + secVal + "\";"}},
		"wait":   true,
		"name":   "fixed-task-name",
	})
	tid := toStr(an["task_id"])
	if tid == "" {
		t.Fatalf("analyze 返回空 task_id: %+v", an)
	}
	assertHasKeys(t, an, "task_id", "name", "status", "input_type", "created_at", "started_at", "finished_at",
		"is_terminal", "results_final", "total_files", "scanned_files", "total_findings", "inputs_registered",
		"deduplicated", "wait_timed_out", "fail_reason", "warnings", "scope_level", "fail_reason_included")
	if an["fail_reason"] != nil || an["fail_reason_included"] != false {
		t.Fatalf("默认 analyze fail_reason 应为 null 且 fail_reason_included=false: %+v", an)
	}
	anW, ok := an["warnings"].([]any)
	if !ok || anW == nil {
		t.Fatalf("analyze warnings 必须是 JSON 数组非 null: %+v", an["warnings"])
	}

	// 场景 4：get_task_status 可空键全存在、warnings 非 nil 数组、progress 完整。
	gs := e.callOK("get_task_status", map[string]any{"task_id": tid})
	assertHasKeys(t, gs, "task_id", "name", "status", "is_terminal", "results_final", "input_type", "input_path",
		"created_at", "started_at", "finished_at", "total_findings", "total_raw_hits", "total_files", "scanned_files",
		"engine_version", "rule_set_version", "fail_reason", "warnings", "progress", "config_snapshot", "schema_version", "fail_reason_included")
	if gs["fail_reason"] != nil {
		t.Fatalf("默认 get_task_status fail_reason 应为 null")
	}
	if _, ok := gs["warnings"].([]any); !ok {
		t.Fatalf("get_task_status warnings 非数组")
	}
	prog, ok := gs["progress"].(map[string]any)
	if !ok {
		t.Fatalf("progress 不是对象")
	}
	assertHasKeys(t, prog, "total_inputs", "processed", "status", "findings", "raw_hits")

	// 场景 5：list_findings 默认 L0 下 value/meta 为 JSON null 且键存在。
	lf2 := e.callOK("list_findings", map[string]any{"task_id": tid})
	fItems := lf2["items"].([]any)
	if len(fItems) == 0 {
		t.Fatalf("预期扫描出 Finding，却返回空")
	}
	for _, fi := range fItems {
		fm := fi.(map[string]any)
		assertHasKeys(t, fm, "value", "meta", "found_at", "fingerprint_id")
		if fm["value"] != nil || fm["meta"] != nil {
			t.Fatalf("L0 下 value/meta 必须为 null: %+v", fm)
		}
		if strings.Contains(fmt.Sprint(fm), secVal) {
			t.Fatalf("L0 list_findings 泄露了秘密 value")
		}
	}

	// 场景 6：get_finding 默认 value/meta 为 null，evidence_refs 为数组且元素不含 context/req_url。
	fid := toStr(fItems[0].(map[string]any)["finding_id"])
	gf := e.callOK("get_finding", map[string]any{"finding_id": fid})
	assertHasKeys(t, gf, "finding", "evidence_refs", "evidence_returned", "evidence_truncated", "value_fields_included")
	gfObj := gf["finding"].(map[string]any)
	if gfObj["value"] != nil || gfObj["meta"] != nil {
		t.Fatalf("get_finding 默认 value/meta 应为 null")
	}
	refs, ok := gf["evidence_refs"].([]any)
	if !ok || refs == nil {
		t.Fatalf("evidence_refs 必须是非 nil 数组")
	}
	if len(refs) == 0 {
		t.Fatalf("预期存在 evidence_refs")
	}
	ref0 := refs[0].(map[string]any)
	assertHasKeys(t, ref0, "evidence_id", "finding_id", "task_id", "input_id", "part", "req_method", "resp_status", "mime_type", "json_path", "line", "column", "byte_offset", "entry_index", "found_at")
	if _, exists := ref0["context"]; exists {
		t.Fatalf("evidence_refs 不得包含 context 原文")
	}
	if _, exists := ref0["req_url"]; exists {
		t.Fatalf("evidence_refs 不得包含 req_url 原文")
	}

	// 场景 7：get_evidence 空窗口（offset==total）与分页字段可空键不丢。
	evID := toStr(ref0["evidence_id"])
	evFull := e.callOK("get_evidence", map[string]any{"evidence_id": evID, "max_chars": 16000})
	ctxTotal := toInt(evFull["context_total_chars"])
	evEmpty := e.callOK("get_evidence", map[string]any{"evidence_id": evID, "offset": ctxTotal, "max_chars": 100})
	assertHasKeys(t, evEmpty, "req_url", "req_url_offset", "req_url_has_more", "req_url_next_offset", "req_url_total_chars",
		"req_url_returned_chars", "req_url_truncated", "context", "context_total_chars", "context_offset", "context_returned_chars",
		"context_truncated", "has_more", "next_offset", "content_scope_note", "byte_offset", "entry_index")
	if evEmpty["context"] != "" || evEmpty["context_returned_chars"] != float64(0) || evEmpty["has_more"] != false || evEmpty["next_offset"] != nil {
		t.Fatalf("offset==total 应返回合法空窗口且 next_offset=null: %+v", evEmpty)
	}
}

// ---------- 3. 权限 Scope 矩阵与 fail_reason 授权 ----------

func TestMCPPermissionMatrixScopes(t *testing.T) {
	// 先跑出一个含秘密 Finding/Evidence 的任务供各 Scope 环境复用查询逻辑（各环境独立库内自造）。
	runWithScopes := func(t *testing.T, sc ScopeConfig) *mcpTestEnv {
		e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: sc})
		sec := "RawScopeSecretPwd999!"
		args := map[string]any{
			"inputs": []map[string]any{{"path": "s.js", "text": "password = \"" + sec + "\"\n"}},
			"wait":   true,
		}
		an := e.callOK("analyze", args)
		lf := e.callOK("list_findings", map[string]any{"task_id": an["task_id"]})
		items := lf["items"].([]any)
		if len(items) == 0 {
			t.Fatal("权限测试夹具应产生 Finding")
		}
		return e
	}
	findFID := func(e *mcpTestEnv) (string, string) {
		lf := e.callOK("list_findings", map[string]any{"limit": 1})
		m := lf["items"].([]any)[0].(map[string]any)
		return toStr(m["finding_id"]), toStr(m["task_id"])
	}
	findEVID := func(e *mcpTestEnv, fid string) string {
		gf := e.callOK("get_finding", map[string]any{"finding_id": fid})
		return toStr(gf["evidence_refs"].([]any)[0].(map[string]any)["evidence_id"])
	}

	t.Run("L0_default_deny_all_raw", func(t *testing.T) {
		e := runWithScopes(t, ScopeConfig{})
		fid, _ := findFID(e)
		evid := findEVID(e, fid)
		before := len(e.audit.Lines())

		env1 := e.mustErrCode("list_findings", map[string]any{"include_values": true}, "PERMISSION_DENIED")
		if env1.Details["required_scope"] != "raw:findings" || env1.Details["how_to_enable"] != "--allow-raw-values" {
			t.Fatalf("PERMISSION_DENIED details 不符: %+v", env1.Details)
		}
		e.mustErrCode("get_finding", map[string]any{"finding_id": fid, "include_values": true}, "PERMISSION_DENIED")
		envEv := e.mustErrCode("get_evidence", map[string]any{"evidence_id": evid}, "PERMISSION_DENIED")
		if envEv.Details["required_scope"] != "raw:evidence" || envEv.Details["how_to_enable"] != "--allow-raw-evidence" {
			t.Fatalf("get_evidence PERMISSION_DENIED details 不符: %+v", envEv.Details)
		}
		// D-08：权限拒绝写 deny 审计（3 次），不写 allow。
		if after := len(e.audit.Lines()); after != before+3 {
			t.Fatalf("PERMISSION_DENIED 应写 deny 审计行: before=%d after=%d", before, after)
		}
	})

	t.Run("L1_only_values_not_evidence", func(t *testing.T) {
		e := runWithScopes(t, ScopeConfig{AllowRawValues: true})
		fid, _ := findFID(e)
		evid := findEVID(e, fid)

		lf := e.callOK("list_findings", map[string]any{"include_values": true})
		m0 := lf["items"].([]any)[0].(map[string]any)
		if m0["value"] == nil || toStr(m0["value"]) == "" || m0["meta"] == nil || lf["value_fields_included"] != true {
			t.Fatalf("L1 list_findings include_values=true 应返回原始值与非 nil meta: %+v", m0)
		}
		gf := e.callOK("get_finding", map[string]any{"finding_id": fid, "include_values": true})
		if gf["value_fields_included"] != true || gf["finding"].(map[string]any)["value"] == nil {
			t.Fatalf("L1 get_finding include_values=true 未返回 value")
		}
		e.mustErrCode("get_evidence", map[string]any{"evidence_id": evid}, "PERMISSION_DENIED")
		if len(e.audit.Lines()) != 3 {
			t.Fatalf("两次 L1 成功读取 + 一次 deny 应产生三条审计行: got %d", len(e.audit.Lines()))
		}
		// 审计行不含秘密值本身。
		for _, l := range e.audit.Lines() {
			if strings.Contains(string(l), "RawScopeSecretPwd999!") {
				t.Fatalf("审计行泄露了秘密值: %s", string(l))
			}
		}
	})

	t.Run("L2_only_evidence_not_values", func(t *testing.T) {
		e := runWithScopes(t, ScopeConfig{AllowRawEvidence: true})
		fid, _ := findFID(e)
		evid := findEVID(e, fid)
		e.mustErrCode("list_findings", map[string]any{"include_values": true}, "PERMISSION_DENIED")
		ev := e.callOK("get_evidence", map[string]any{"evidence_id": evid})
		if ev["evidence_id"] != evid {
			t.Fatalf("get_evidence 返回 ID 不符")
		}
		lines := e.audit.Lines()
		if len(lines) != 2 {
			t.Fatalf("L2 deny + 成功 get_evidence 应写 2 条审计行: got %d", len(lines))
		}
		am := map[string]any{}
		_ = json.Unmarshal(lines[len(lines)-1], &am)
		if am["granted_scope"] != "raw:evidence" || am["decision"] != "allow" || am["error_code"] != "" {
			t.Fatalf("审计记录 scope/decision 不符: %+v", am)
		}
	})
}

// ---------- 4. W1–W6 真实 CallTool 诊断字段投影矩阵 ----------

// mcpStubService 嵌入 serviceAPI（未覆写的方法被调用会立即 panic，暴露意外路径）。
type mcpStubService struct {
	serviceAPI
	createTaskFn            func(ctx context.Context, req service.CreateTaskRequest) (*service.TaskDTO, error)
	addInputsFn             func(ctx context.Context, taskID domain.TaskID, specs []service.InputSpec) ([]service.InputDTO, error)
	startScanFn             func(ctx context.Context, taskID domain.TaskID) error
	cancelFn                func(ctx context.Context, taskID domain.TaskID, reason string) error
	waitFn                  func(ctx context.Context, taskID domain.TaskID) error
	getTaskFn               func(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error)
	listTasksFn             func(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error)
	listFindingsFn          func(ctx context.Context, f domain.FindingFilter) ([]service.FindingDTO, error)
	getFindingFn            func(ctx context.Context, id domain.FindingID) (*service.FindingDTO, error)
	getEvidenceFn           func(ctx context.Context, id domain.EvidenceID) (*service.EvidenceDTO, error)
	listEvidenceByFindingFn func(ctx context.Context, findingID domain.FindingID) ([]service.EvidenceDTO, error)
	listInputsFn            func(ctx context.Context, taskID domain.TaskID) ([]service.InputDTO, error)
	listTasksFilters        []domain.TaskFilter
	listFindingsFilters     []domain.FindingFilter
	createTaskCount         int
}

func (s *mcpStubService) CreateTask(ctx context.Context, req service.CreateTaskRequest) (*service.TaskDTO, error) {
	s.createTaskCount++
	if s.createTaskFn != nil {
		return s.createTaskFn(ctx, req)
	}
	return &service.TaskDTO{TaskSummary: service.TaskSummary{ID: domain.TaskID("01STUBTASK0000000000000001"), Name: req.Name, Status: domain.TaskStatusPending, InputType: domain.InputTypeText, CreatedAt: time.Now().UTC()}}, nil
}
func (s *mcpStubService) AddInputs(ctx context.Context, taskID domain.TaskID, specs []service.InputSpec) ([]service.InputDTO, error) {
	if s.addInputsFn != nil {
		return s.addInputsFn(ctx, taskID, specs)
	}
	out := make([]service.InputDTO, 0, len(specs))
	for i, sp := range specs {
		out = append(out, service.InputDTO{ID: domain.InputID(fmt.Sprintf("IN-%d", i)), TaskID: taskID, Path: sp.Path})
	}
	return out, nil
}
func (s *mcpStubService) StartScan(ctx context.Context, taskID domain.TaskID) error {
	if s.startScanFn != nil {
		return s.startScanFn(ctx, taskID)
	}
	return nil
}
func (s *mcpStubService) Cancel(ctx context.Context, taskID domain.TaskID, reason string) error {
	if s.cancelFn != nil {
		return s.cancelFn(ctx, taskID, reason)
	}
	return nil
}
func (s *mcpStubService) Wait(ctx context.Context, taskID domain.TaskID) error {
	if s.waitFn != nil {
		return s.waitFn(ctx, taskID)
	}
	return nil
}
func (s *mcpStubService) GetTask(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error) {
	if s.getTaskFn != nil {
		return s.getTaskFn(ctx, taskID)
	}
	return nil, domain.ErrNotFound
}
func (s *mcpStubService) ListTasks(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error) {
	s.listTasksFilters = append(s.listTasksFilters, f)
	if s.listTasksFn != nil {
		return s.listTasksFn(ctx, f)
	}
	return []service.TaskSummary{}, nil
}
func (s *mcpStubService) ListFindings(ctx context.Context, f domain.FindingFilter) ([]service.FindingDTO, error) {
	s.listFindingsFilters = append(s.listFindingsFilters, f)
	if s.listFindingsFn != nil {
		return s.listFindingsFn(ctx, f)
	}
	return []service.FindingDTO{}, nil
}
func (s *mcpStubService) GetFinding(ctx context.Context, id domain.FindingID) (*service.FindingDTO, error) {
	if s.getFindingFn != nil {
		return s.getFindingFn(ctx, id)
	}
	return nil, domain.ErrNotFound
}
func (s *mcpStubService) GetEvidence(ctx context.Context, id domain.EvidenceID) (*service.EvidenceDTO, error) {
	if s.getEvidenceFn != nil {
		return s.getEvidenceFn(ctx, id)
	}
	return nil, domain.ErrNotFound
}
func (s *mcpStubService) ListEvidenceByFinding(ctx context.Context, findingID domain.FindingID) ([]service.EvidenceDTO, error) {
	if s.listEvidenceByFindingFn != nil {
		return s.listEvidenceByFindingFn(ctx, findingID)
	}
	return []service.EvidenceDTO{}, nil
}
func (s *mcpStubService) ListInputs(ctx context.Context, taskID domain.TaskID) ([]service.InputDTO, error) {
	if s.listInputsFn != nil {
		return s.listInputsFn(ctx, taskID)
	}
	return []service.InputDTO{}, nil
}

var mcpWarnSummaryRe = regexp.MustCompile(`^\[(?:INPUT_READ_PERMISSION|INPUT_READ_NOT_FOUND|BODY_DECOMPRESS_FAILED|BODY_ENCODING_FALLBACK|BODY_DECODE_FAILED|BODY_BUDGET_LIMIT|DIR_SKIP_VCS_OR_DEPS|DIR_SKIP_HIDDEN|DIR_SKIP_NO_CONTENT|DIR_SKIP_SUMMARY|HAR_OR_PARSE_PARTIAL|PARSE_WARNING_OTHER)\] [^\n（]+（[1-9][0-9]* 项）$`)

var mcpWarnCodeOrder = map[string]int{
	"INPUT_READ_PERMISSION": 1, "INPUT_READ_NOT_FOUND": 2, "BODY_DECOMPRESS_FAILED": 3,
	"BODY_ENCODING_FALLBACK": 4, "BODY_DECODE_FAILED": 5, "BODY_BUDGET_LIMIT": 6,
	"DIR_SKIP_VCS_OR_DEPS": 7, "DIR_SKIP_HIDDEN": 8, "DIR_SKIP_NO_CONTENT": 9,
	"DIR_SKIP_SUMMARY": 10, "HAR_OR_PARSE_PARTIAL": 11, "PARSE_WARNING_OTHER": 12,
}

// assertDiagFieldsSafe 按 P2-8 契约仅检查 warnings、默认 fail_reason 与普通元数据字段（显式排除 input_path）。
func assertDiagFieldsSafe(t *testing.T, item map[string]any, forbidden []string, wantRawCount int) {
	t.Helper()
	wRaw, exists := item["warnings"]
	if !exists || wRaw == nil {
		t.Fatalf("warnings 必须存在且为非 nil 数组: %+v", item["warnings"])
	}
	wList, ok := wRaw.([]any)
	if !ok {
		t.Fatalf("warnings 不是数组: %T", wRaw)
	}
	seenCodes := map[string]bool{}
	lastOrder := 0
	sumN := 0
	for _, w := range wList {
		ws, ok := w.(string)
		if !ok || !mcpWarnSummaryRe.MatchString(ws) {
			t.Fatalf("warnings 元素不符合固定受控摘要正则: %q", ws)
		}
		code := ws[1:strings.Index(ws, "]")]
		if seenCodes[code] {
			t.Fatalf("同一响应 warnings 重复出现稳定码 %s", code)
		}
		seenCodes[code] = true
		ord := mcpWarnCodeOrder[code]
		if ord <= lastOrder {
			t.Fatalf("warnings 稳定码顺序违反 1..12 固定顺序: %d 在 %d 后", ord, lastOrder)
		}
		lastOrder = ord
		// 解析全角括号内计数（校验正则已保证以 （n 项） 结尾）
		openIdx := strings.LastIndex(ws, "（")
		numStr := ws[openIdx+len("（") : len(ws)-len(" 项）")]
		n, err := strconv.Atoi(numStr)
		if err != nil || n <= 0 {
			t.Fatalf("warnings 计数解析失败: %q", ws)
		}
		sumN += n
	}
	if wantRawCount >= 0 && sumN != wantRawCount {
		t.Fatalf("warnings 各码计数之和 %d != 原始告警数 %d", sumN, wantRawCount)
	}
	if fr, exists := item["fail_reason"]; exists && fr != nil {
		t.Fatalf("默认模式下 fail_reason 必须为 null，实际为 %v", fr)
	}
	if item["fail_reason_included"] == true {
		t.Fatalf("默认模式下 fail_reason_included 不应为 true")
	}
	// 只拼接受限字段（绝不拼入 input_path）
	checked := map[string]any{}
	for _, k := range []string{"warnings", "fail_reason", "name", "status", "input_type"} {
		if v, ok := item[k]; ok {
			checked[k] = v
		}
	}
	b, _ := json.Marshal(checked)
	s := string(b)
	if strings.Contains(s, `\u001b`) || strings.Contains(s, "\x1b") {
		t.Fatalf("被测字段含未中和 ESC: %s", s)
	}
	driveRe := regexp.MustCompile(`[A-Za-z]:\\`)
	if driveRe.MatchString(s) {
		t.Fatalf("被测字段含盘符绝对路径模式: %s", s)
	}
	for _, f := range forbidden {
		if f != "" && strings.Contains(s, f) {
			t.Fatalf("被测字段泄露了禁用子串 %q: %s", f, s)
		}
	}
}

func assertAnalyzeHasNoInputPathField(t *testing.T, item map[string]any) {
	t.Helper()
	if _, exists := item["input_path"]; exists {
		t.Fatalf("analyze Output Schema 未定义 input_path，按 W1 契约保持原 Schema 不增删字段")
	}
}

func assertWarningsContainCode(t *testing.T, item map[string]any, wantCode string) {
	t.Helper()
	ws, ok := item["warnings"].([]any)
	if !ok {
		t.Fatalf("warnings 非数组")
	}
	prefix := "[" + wantCode + "] "
	for _, w := range ws {
		if strings.HasPrefix(toStr(w), prefix) {
			return
		}
	}
	t.Fatalf("warnings 未包含期望稳定码 %s: %v", wantCode, ws)
}

func assertInputPathPreserved(t *testing.T, item map[string]any, wantInputPath string) {
	t.Helper()
	got, exists := item["input_path"]
	if !exists {
		t.Fatalf("input_path 键缺失，违反 input_path 原样保留契约")
	}
	gs, ok := got.(string)
	// D-07：默认只披露 basename，绝对路径不外泄。
	wantBase := wantInputPath
	if i := len(wantBase) - 1; i >= 0 {
		for j := len(wantBase) - 1; j >= 0; j-- {
			if wantBase[j] == '\\' || wantBase[j] == '/' {
				wantBase = wantBase[j+1:]
				break
			}
		}
	}
	if !ok || gs != wantBase {
		t.Fatalf("input_path 应投影为 basename: got=%v want=%q", got, wantBase)
	}
}

func newDiagStubBackend(t *testing.T, detail *service.TaskDetail, audit auditSink, sc ScopeConfig) (*Backend, *mcpTestAuditSink) {
	t.Helper()
	sum := detail.TaskSummary
	stub := &mcpStubService{
		getTaskFn: func(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error) {
			return detail, nil
		},
		listTasksFn: func(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error) {
			return []service.TaskSummary{sum}, nil
		},
	}
	if audit == nil {
		audit = &mcpTestAuditSink{}
	}
	be, err := NewBackend(BackendConfig{
		Service: stub, Audit: audit, Scopes: sc,
		QueryTimeout: 2 * time.Second, MaxQueryRows: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return be, audit.(*mcpTestAuditSink)
}

func callToolOnBackend(t *testing.T, b *Backend, name string, args map[string]any) (map[string]any, mcpErrEnvelope, bool) {
	t.Helper()
	srv := NewServer(b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sTr, cTr := mcpgo.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, sTr, nil)
	if err != nil {
		t.Fatalf("stub server connect: %v", err)
	}
	defer ss.Close()
	cli := mcpgo.NewClient(&mcpgo.Implementation{Name: "diag-test", Version: "1"}, nil)
	cs, err := cli.Connect(ctx, cTr, nil)
	if err != nil {
		t.Fatalf("stub client connect: %v", err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &mcpgo.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("stub CallTool %s 协议错误（如 -32603）: %v", name, err)
	}
	if !res.IsError {
		return resultToMap(t, res.StructuredContent), mcpErrEnvelope{}, true
	}
	txt := contentText(res)
	var p struct {
		Error *struct {
			Code      string         `json:"code"`
			Message   string         `json:"message"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(txt), &p); err != nil || p.Error == nil {
		// 入参未过基础 JSON Schema（minimum 等）时 SDK 返回 isError=true 校验文本而非业务 error 信封。
		return nil, mcpErrEnvelope{Code: "__SCHEMA_VALIDATION__", RawText: txt}, false
	}
	return nil, mcpErrEnvelope{Code: p.Error.Code, Message: p.Error.Message, Retryable: p.Error.Retryable, Details: p.Error.Details, RawText: txt}, false
}

func TestMCPW1ToW6DiagProjectionViaCallTool(t *testing.T) {
	forbidden := []string{"TestUserXyz", "The system cannot find", "Access is denied", "secretInternalDir", ".hidden", "decode failed"}

	t.Run("W1_fail_reason_and_read_error_warnings_hidden", func(t *testing.T) {
		inputPath := `C:\Users\TestUserXyz\input\capture.har`
		rawWarns := []string{
			`private.har: open C:\Users\TestUserXyz\private\private.har: Access is denied.`,
			`body: gzip: invalid header，已跳过该消息体`,
		}
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W1TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusFailed, InputType: domain.InputTypeHAR, InputPath: inputPath,
			CreatedAt: time.Now().UTC(), FailReason: `open C:\Users\TestUserXyz\private\private.har: Access is denied.`,
			Warnings: rawWarns,
		}, Progress: service.Progress{Status: domain.TaskStatusFailed}}
		b, _ := newDiagStubBackend(t, d, nil, ScopeConfig{})
		for _, tool := range []string{"get_task_status", "list_tasks"} {
			targs := map[string]any{}
			if tool == "get_task_status" {
				targs["task_id"] = string(d.ID)
			}
			m, env, ok := callToolOnBackend(t, b, tool, targs)
			if !ok {
				t.Fatalf("W1 %s 应成功返回: %s", tool, env.RawText)
			}
			if tool == "list_tasks" {
				m = m["items"].([]any)[0].(map[string]any)
			}
			assertDiagFieldsSafe(t, m, forbidden, len(rawWarns))
			assertWarningsContainCode(t, m, "INPUT_READ_PERMISSION")
			assertInputPathPreserved(t, m, inputPath)
		}
		m, env, ok := callToolOnBackend(t, b, "analyze", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "password=\"abc12345\""}}})
		if !ok {
			t.Fatalf("W1 analyze 应成功返回: %s", env.RawText)
		}
		assertDiagFieldsSafe(t, m, forbidden, len(rawWarns))
		assertWarningsContainCode(t, m, "INPUT_READ_PERMISSION")
		assertAnalyzeHasNoInputPathField(t, m)
	})

	t.Run("W2_missing_input_file_warnings_hidden", func(t *testing.T) {
		inputPath := `C:\Users\TestUserXyz\gone\x.har`
		rawWarns := []string{
			`open C:\Users\TestUserXyz\gone\x.har: The system cannot find the file specified.`,
		}
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W2TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusFailed, InputType: domain.InputTypeHAR, InputPath: inputPath,
			CreatedAt: time.Now().UTC(), FailReason: `open C:\Users\TestUserXyz\gone\x.har: The system cannot find the file specified.`,
			Warnings: rawWarns,
		}, Progress: service.Progress{Status: domain.TaskStatusFailed}}
		b, _ := newDiagStubBackend(t, d, nil, ScopeConfig{})
		for _, tool := range []string{"get_task_status", "list_tasks", "analyze"} {
			var args map[string]any
			switch tool {
			case "get_task_status":
				args = map[string]any{"task_id": string(d.ID)}
			case "list_tasks":
				args = map[string]any{}
			default:
				args = map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "password=\"abc12345\""}}}
			}
			m, env, ok := callToolOnBackend(t, b, tool, args)
			if !ok {
				t.Fatalf("W2 %s 应成功返回: %s", tool, env.RawText)
			}
			if tool == "list_tasks" {
				m = m["items"].([]any)[0].(map[string]any)
			}
			assertDiagFieldsSafe(t, m, append(forbidden, "TestUserXyz"), len(rawWarns))
			assertWarningsContainCode(t, m, "INPUT_READ_NOT_FOUND")
			if tool == "analyze" {
				assertAnalyzeHasNoInputPathField(t, m)
			} else {
				assertInputPathPreserved(t, m, inputPath)
			}
		}
	})

	t.Run("W3_hidden_dir_relative_structure_hidden", func(t *testing.T) {
		inputPath := `C:\cases\rootDir`
		rawWarns := []string{
			`目录扫描已跳过隐藏目录（默认不递归扫描）: sub/secretInternalDir/.hidden`,
			`file.txt: open C:\Users\TestUserXyz\rootDir\a.txt: Access is denied.`,
		}
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W3TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusCompleted, InputType: domain.InputTypeDirectory, InputPath: inputPath,
			CreatedAt: time.Now().UTC(), Warnings: rawWarns,
		}, Progress: service.Progress{Status: domain.TaskStatusCompleted}}
		b, _ := newDiagStubBackend(t, d, nil, ScopeConfig{})
		m, _, ok := callToolOnBackend(t, b, "get_task_status", map[string]any{"task_id": d.ID})
		if !ok {
			t.Fatal("W3 应成功返回")
		}
		// 空原始 Warnings 时输出精确 []
		assertDiagFieldsSafe(t, m, append(forbidden, "TestUserXyz"), 2)
		assertInputPathPreserved(t, m, inputPath)

		// 空原始 Warnings 输出精确 [] 且不触发 -32603
		d.Warnings = []string{}
		mEmpty, envE, okE := callToolOnBackend(t, b, "get_task_status", map[string]any{"task_id": d.ID})
		if !okE {
			t.Fatalf("空 Warnings 调用失败: %s", envE.RawText)
		}
		ws, isArr := mEmpty["warnings"].([]any)
		if !isArr || ws == nil || len(ws) != 0 {
			t.Fatalf("空原始 Warnings 应输出 []: %+v", mEmpty["warnings"])
		}
	})

	t.Run("W4_unified_denied_across_4_tools", func(t *testing.T) {
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W4TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusCompleted, InputType: domain.InputTypeFile, InputPath: `C:\Users\TestUserXyz\f.js`,
			CreatedAt: time.Now().UTC(), FailReason: `open C:\Users\TestUserXyz\f.js: Access is denied.`,
			Warnings: []string{`open C:\Users\TestUserXyz\f.js: Access is denied.`},
		}, Progress: service.Progress{Status: domain.TaskStatusCompleted}}
		b, rec := newDiagStubBackend(t, d, nil, ScopeConfig{}) // 未开启 --allow-raw-values
		calls := map[string]map[string]any{
			"analyze":         {"inputs": []map[string]any{{"path": "a.txt", "text": "password=\"xyz12345\""}}, "include_fail_reason": true},
			"get_task_status": {"task_id": string(d.ID), "include_fail_reason": true},
			"list_tasks":      {"include_fail_reason": true},
			"cancel_task":     {"task_id": string(d.ID), "include_fail_reason": true},
		}
		for tool, args := range calls {
			_, env, ok := callToolOnBackend(t, b, tool, args)
			if ok || env.Code != "PERMISSION_DENIED" {
				t.Fatalf("W4 %s 未授权 include_fail_reason=true 应返回 PERMISSION_DENIED: %+v", tool, env)
			}
			if env.Details["required_scope"] != "raw:findings" || env.Details["how_to_enable"] != "--allow-raw-values" {
				t.Fatalf("W4 %s details 不符: %+v", tool, env.Details)
			}
			if strings.Contains(env.RawText, "TestUserXyz") || strings.Contains(env.RawText, "Access is denied") {
				t.Fatalf("W4 %s 错误信封泄露诊断原文: %s", tool, env.RawText)
			}
			// 同时检查默认 false/省略全部 fail_reason=null
			falseArgs := map[string]any{}
			for k, v := range args {
				if k != "include_fail_reason" {
					falseArgs[k] = v
				}
			}
			mDef, _, okDef := callToolOnBackend(t, b, tool, falseArgs)
			if !okDef {
				t.Fatalf("W4 %s 默认调用应成功", tool)
			}
			if tool == "list_tasks" {
				arr := mDef["items"].([]any)
				if len(arr) == 0 {
					t.Fatalf("W4 list_tasks stub 预期返回 1 个任务")
				}
				mDef = arr[0].(map[string]any)
			}
			if mDef["fail_reason"] != nil || mDef["fail_reason_included"] != false {
				t.Fatalf("W4 %s 默认 fail_reason 非 null", tool)
			}
			if tool != "cancel_task" {
				if _, isArr := mDef["warnings"].([]any); !isArr {
					t.Fatalf("W4 %s 默认 warnings 非数组", tool)
				}
			}
		}
		// D-08：deny 写审计，但不得有 allow 行。
		for _, l := range rec.Lines() {
			if strings.Contains(string(l), `"decision":"allow"`) || strings.Contains(string(l), `"decision": "allow"`) {
				t.Fatalf("PERMISSION_DENIED 不应产生放行审计行: %s", l)
			}
		}
	})

	t.Run("W5_authorized_raw_identical_and_audited", func(t *testing.T) {
		rawFail := `open C:\Users\TestUserXyz\secret\payload.har: Access is denied.`
		inputPath := `C:\Users\TestUserXyz\secret\payload.har`
		rawWarns := []string{
			`C:\Users\TestUserXyz\internal\a.js: open C:\Users\TestUserXyz\internal\a.js: Access is denied.`,
			`sub\secretInternalDir\skip.txt: decode failed invalid header`,
		}
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W5TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusFailed, InputType: domain.InputTypeFile, InputPath: inputPath,
			CreatedAt: time.Now().UTC(), FailReason: rawFail, Warnings: rawWarns,
		}, Progress: service.Progress{Status: domain.TaskStatusFailed}}
		b, rec := newDiagStubBackend(t, d, nil, ScopeConfig{AllowRawValues: true})
		for _, tool := range []string{"analyze", "get_task_status", "list_tasks"} {
			args := map[string]any{"include_fail_reason": true}
			if tool == "get_task_status" {
				args["task_id"] = string(d.ID)
			}
			if tool == "analyze" {
				args = map[string]any{"inputs": []map[string]any{{"path": "a.txt", "text": "password=\"xyz12345\""}}, "include_fail_reason": true}
			}
			m, env, ok := callToolOnBackend(t, b, tool, args)
			if !ok {
				t.Fatalf("W5 %s 授权调用失败: %s", tool, env.RawText)
			}
			if tool == "list_tasks" {
				m = m["items"].([]any)[0].(map[string]any)
			}
			if m["fail_reason_included"] != true || toStr(m["fail_reason"]) != rawFail {
				t.Fatalf("W5 %s fail_reason 未逐字节等于 DB 原文: %v", tool, m["fail_reason"])
			}
			ws := m["warnings"].([]any)
			if len(ws) != len(rawWarns) {
				t.Fatalf("W5 %s warnings 条数不符", tool)
			}
			for i := range ws {
				if ws[i] != rawWarns[i] {
					t.Fatalf("W5 %s warnings[%d] 非逐字节原文", tool, i)
				}
			}
			if tool == "analyze" {
				assertAnalyzeHasNoInputPathField(t, m)
			} else if toStr(m["input_path"]) != inputPath {
				t.Fatalf("W5 raw 时 input_path 应为全路径: %v", m["input_path"])
			}
		}
		// cancel_task 含 fail_reason 同源验证
		dCancel := &service.TaskDetail{TaskSummary: d.TaskSummary}
		dCancel.Status = domain.TaskStatusCancelled
		bC, recC := newDiagStubBackend(t, dCancel, nil, ScopeConfig{AllowRawValues: true})
		mc, _, okC := callToolOnBackend(t, bC, "cancel_task", map[string]any{"task_id": string(d.ID), "include_fail_reason": true})
		if !okC || mc["fail_reason_included"] != true || toStr(mc["fail_reason"]) != rawFail {
			t.Fatalf("W5 cancel_task 授权 fail_reason 不一致: %+v", mc)
		}
		for _, l := range recC.Lines() {
			s := string(l)
			if strings.Contains(s, "TestUserXyz") || strings.Contains(s, "Access is denied") || strings.Contains(s, "secretInternalDir") {
				t.Fatalf("审计行包含诊断原文/路径子串: %s", s)
			}
			var am map[string]any
			_ = json.Unmarshal(l, &am)
			if am["decision"] != "allow" {
				t.Fatalf("审计 decision 非 allow")
			}
		}

		// 开启权限但传 include_fail_reason=false 仍默认摘要
		mF, _, _ := callToolOnBackend(t, b, "get_task_status", map[string]any{"task_id": string(d.ID), "include_fail_reason": false})
		assertDiagFieldsSafe(t, mF, forbidden, len(rawWarns))
		assertInputPathPreserved(t, mF, inputPath)
		_ = rec
	})

	t.Run("W6_HAR_real_and_forged_samples", func(t *testing.T) {
		posSamples := []string{
			`entries[0] 解析失败，已跳过: invalid character 'x'`,
			`entries[3] 为空元素，已跳过`,
			`entries[4] 为 null，已跳过`,
			`entries 数组未正常闭合（文件截断或损坏），已按切出的元素返回`,
			`另有 7 条警告已省略（警告上限 128 条）`,
			`entries[5]: decode failed ...`,
		}
		negSamples := []string{
			`my entries[3] 解析失败，已跳过: x`,
			`entries[abc] 解析失败，已跳过: x`,
			`目录 C:\HAR\entries[9] 里普通失败备注`,
			`另有 N 条警告已省略`,
			`普通文本提到 HAR 和 解析失败`,
			`file.txt: decode failed SECRETTOKEN999`,
			"esc\x1b[2J\nnewline SECRETTOKEN999",
			"",
		}
		for _, w := range posSamples {
			if !matchHARWarn(w) {
				t.Fatalf("真实 warnSink 样本未被 matchHARWarn 识别: %q", w)
			}
		}
		for _, w := range negSamples {
			if matchHARWarn(w) {
				t.Fatalf("防误判样本被 matchHARWarn 误判为 HAR: %q", w)
			}
		}
		all := append(append([]string{}, posSamples...), negSamples...)
		inputPath := `C:\Users\TestUserXyz\w6\har.har`
		d := &service.TaskDetail{TaskSummary: service.TaskSummary{
			ID: domain.TaskID("01W6TASK0000000000000000A"), Name: "fixed-task-name",
			Status: domain.TaskStatusCompleted, InputType: domain.InputTypeHAR, InputPath: inputPath,
			CreatedAt: time.Now().UTC(), Warnings: all,
		}, Progress: service.Progress{Status: domain.TaskStatusCompleted}}
		b, _ := newDiagStubBackend(t, d, nil, ScopeConfig{})
		m, env, ok := callToolOnBackend(t, b, "get_task_status", map[string]any{"task_id": string(d.ID)})
		if !ok {
			t.Fatalf("W6 CallTool 失败: %s", env.RawText)
		}
		ws := m["warnings"].([]any)
		if len(ws) != 2 {
			t.Fatalf("W6 预期聚合为 HAR_OR_PARSE_PARTIAL 与 PARSE_WARNING_OTHER 两项，实际 %d: %v", len(ws), ws)
		}
		s0 := toStr(ws[0])
		s1 := toStr(ws[1])
		if s0 != fmt.Sprintf("[HAR_OR_PARSE_PARTIAL] HAR 条目跳过或异常及警告省略汇总（%d 项）", len(posSamples)) {
			t.Fatalf("W6 第 11 码输出不符: %q", s0)
		}
		if s1 != fmt.Sprintf("[PARSE_WARNING_OTHER] 其他解析或探测告警已汇总并隐藏原文（%d 项）", len(negSamples)) {
			t.Fatalf("W6 第 12 码输出不符: %q", s1)
		}
		assertDiagFieldsSafe(t, m, append(forbidden, "SECRETTOKEN999", "C:\\HAR"), len(all))
		assertInputPathPreserved(t, m, inputPath)
	})
}

// ---------- 5. 幂等、取消、限额与输入一致性 ----------

func TestMCPAnalyzeIdempotencyAndCancelMatrix(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{AllowRawValues: true}})

	baseArgs := func(text string, crid string) map[string]any {
		m := map[string]any{
			"inputs":            []map[string]any{{"path": "idem.js", "text": text}},
			"client_request_id": crid,
			"wait":              false,
		}
		return m
	}
	// 同参两次幂等返回同一 task_id，任务总数 +1。
	a1 := e.callOK("analyze", baseArgs("password = \"IdemSecretA1!\"", "idem-key-001"))
	a2 := e.callOK("analyze", baseArgs("password = \"IdemSecretA1!\"", "idem-key-001"))
	if toStr(a1["task_id"]) != toStr(a2["task_id"]) || a2["deduplicated"] != true || a1["deduplicated"] != false {
		t.Fatalf("同键同参未命中幂等: %+v / %+v", a1, a2)
	}
	// 同键不同参 → IDEMPOTENCY_CONFLICT（details 含 client_request_id 与 original_task_id）
	ec := e.mustErrCode("analyze", baseArgs("password = \"IdemSecretDIFFERENT!\"", "idem-key-001"), "IDEMPOTENCY_CONFLICT")
	if ec.Details["client_request_id"] != "idem-key-001" || ec.Details["original_task_id"] != nil {
		t.Fatalf("IDEMPOTENCY_CONFLICT details 不符: %+v", ec.Details)
	}
	// 不传键两次生成不同任务
	n1 := e.callOK("analyze", map[string]any{"inputs": []map[string]any{{"path": "n.js", "text": "password=\"NoKeySecret1!\""}}})
	n2 := e.callOK("analyze", map[string]any{"inputs": []map[string]any{{"path": "n.js", "text": "password=\"NoKeySecret1!\""}}})
	if n1["task_id"] == n2["task_id"] {
		t.Fatalf("不传 client_request_id 不应合并任务")
	}
	// 首次 wait=false 用键，二次同键 wait=true → 同一 task_id 且正确执行 Wait
	w1 := e.callOK("analyze", baseArgs("password = \"IdemWaitSecret1!\"", "idem-key-wait"))
	w2args := baseArgs("password = \"IdemWaitSecret1!\"", "idem-key-wait")
	w2args["wait"] = true
	w2 := e.callOK("analyze", w2args)
	if w2["task_id"] != w1["task_id"] || w2["deduplicated"] != true || w2["status"] != "completed" || w2["results_final"] != true {
		t.Fatalf("首次异步二次 wait=true 幂等契约不符: %+v / %+v", w1, w2)
	}

	// 取消矩阵：completed 不可取消（TASK_NOT_CANCELLABLE 无 fail_reason）
	cc := e.mustErrCode("cancel_task", map[string]any{"task_id": w2["task_id"]}, "TASK_NOT_CANCELLABLE")
	if cc.Details["current_status"] != "completed" || cc.Details["is_terminal"] != true {
		t.Fatalf("TASK_NOT_CANCELLABLE details 不符: %+v", cc.Details)
	}
	for k := range cc.Details {
		if k == "fail_reason" {
			t.Fatalf("TASK_NOT_CANCELLABLE details 不得含 fail_reason")
		}
	}

	// 手动创建 Pending 任务（未 StartScan）→ cancel_task 成功，首次原因固定，重复取消幂等。
	pdto, err := e.svc.CreateTask(context.Background(), service.CreateTaskRequest{Name: "pending-cancel", InputType: domain.InputTypeText})
	if err != nil {
		t.Fatal(err)
	}
	firstReason := "first cancel reason from user"
	c1 := e.callOK("cancel_task", map[string]any{"task_id": string(pdto.ID), "reason": firstReason, "include_fail_reason": true, "wait_timeout_ms": 2000})
	if c1["status"] != "cancelled" || c1["previous_status"] != "pending" || c1["already_cancelled"] != false || c1["cancel_accepted"] != true || c1["worker_finished"] != true {
		t.Fatalf("首次 pending cancel 返回不符: %+v", c1)
	}
	if toStr(c1["fail_reason"]) != firstReason || c1["fail_reason_included"] != true {
		t.Fatalf("cancel_task include_fail_reason=true 应返回首次原因: %+v", c1)
	}
	c2 := e.callOK("cancel_task", map[string]any{"task_id": string(pdto.ID), "reason": "second different reason", "wait_timeout_ms": 0, "include_fail_reason": true})
	if c2["already_cancelled"] != true || c2["status"] != "cancelled" || c2["worker_finished"] != false {
		t.Fatalf("重复取消幂等/wait_timeout_ms=0 语义不符: %+v", c2)
	}
	if toStr(c2["fail_reason"]) != firstReason {
		t.Fatalf("重复取消覆盖了数据库首次原因: %+v", c2)
	}
	// reason 纯空白（Schema minLength=1 不拦截空格）→ normalize 报 INVALID_ARGUMENT（reason="empty_reason"）
	blank := e.mustErrCode("cancel_task", map[string]any{"task_id": string(pdto.ID), "reason": "   "}, "INVALID_ARGUMENT")
	if blank.Details["field"] != "reason" || blank.Details["reason"] != "empty_reason" {
		t.Fatalf("reason 空白 details 不符: %+v", blank.Details)
	}
	// 不存在任务 → TASK_NOT_FOUND
	e.mustErrCode("cancel_task", map[string]any{"task_id": "01JMISSINGTASK00000000000"}, "TASK_NOT_FOUND")
	e.mustErrCode("get_task_status", map[string]any{"task_id": "01JMISSINGTASK00000000000"}, "TASK_NOT_FOUND")
}

func TestMCPAnalyzeLimitsAndNoOrphanTasks(t *testing.T) {
	// 1. TOO_MANY_RUNNING_TASKS 预检（stub ListTasks 返回 maxRunning 条 running）
	stub := &mcpStubService{
		listTasksFn: func(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error) {
			out := make([]service.TaskSummary, f.Limit)
			for i := 0; i < f.Limit; i++ {
				out[i] = service.TaskSummary{ID: domain.TaskID(fmt.Sprintf("R%d", i)), Status: domain.TaskStatusRunning}
			}
			return out, nil
		},
	}
	be, _ := NewBackend(BackendConfig{
		Service: stub, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{},
		MaxRunning: 1, MaxQueryRows: 100, QueryTimeout: 2 * time.Second,
	})
	_, te := be.Analyze(context.Background(), AnalyzeInput{Inputs: []InlineInput{{Path: "a.js", Text: "password=\"abc12345\""}}})
	if te == nil || te.Code != "TOO_MANY_RUNNING_TASKS" || te.Details["max_running"] != 1 {
		t.Fatalf("TOO_MANY_RUNNING_TASKS 未触发: %+v", te)
	}
	if stub.createTaskCount != 0 {
		t.Fatalf("超过并发上限时不应调用 CreateTask")
	}

	// 2. 双重字节检查（真实 CallTool 直达 Backend，验证任何超限均无孤儿任务）
	e := newMCPTestEnv(t, mcpTestEnvOpts{})

	// 第 1 道：单条原始 text > 4 MiB
	bigRaw := strings.Repeat("A", (4<<20)+1)
	e1 := e.mustErrCode("analyze", map[string]any{"inputs": []map[string]any{{"path": "big.txt", "text": bigRaw}}}, "INPUT_TOO_LARGE")
	if toInt(e1.Details["limit_bytes"]) != (4<<20) || toInt(e1.Details["actual_bytes"]) <= (4<<20) {
		t.Fatalf("第 1 道 INPUT_TOO_LARGE details 不符: %+v", e1.Details)
	}
	// 第 1 道：多条合计 > 4 MiB（单条均未超 4 MiB）
	smallEach := strings.Repeat("C", (3 << 20))
	e1b := e.mustErrCode("analyze", map[string]any{"inputs": []map[string]any{
		{"path": "p1.txt", "text": smallEach}, {"path": "p2.txt", "text": smallEach},
	}}, "INPUT_TOO_LARGE")
	if toInt(e1b.Details["actual_bytes"]) != 2*(3<<20) {
		t.Fatalf("第 1 道累计超限 actual_bytes 不符: %+v", e1b.Details)
	}

	// 第 2 道（单条映射后超限）：gzip 压缩的 5 MiB 重复 'A' 内嵌 HAR（外层远小于 4 MiB）
	rawBody := bytes.Repeat([]byte("A"), 5<<20)
	b64 := prepGzipBase64(t, rawBody)
	har := fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":"https://example.test/app.js"},`+
		`"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],`+
		`"content":{"mimeType":"application/javascript","encoding":"base64","text":%q}}}]}`, b64)
	if len(har) > 4<<20 {
		t.Fatalf("外层 HAR 应 < 4 MiB")
	}
	e2 := e.mustErrCode("analyze", map[string]any{"inputs": []map[string]any{{"path": "capture.har", "text": har}}}, "INPUT_TOO_LARGE")
	if toInt(e2.Details["limit_bytes"]) != service.MaxTextPayloadBytes || toInt(e2.Details["actual_bytes"]) <= service.MaxTextPayloadBytes {
		t.Fatalf("第 2 道单条超限 details 不符: %+v", e2.Details)
	}

	// 第 2 道（累计超 32 MiB）：9 段各约 3.6 MiB 解压体（若解压超单条 4 MiB 则归单条拦截，均须 INPUT_TOO_LARGE）
	// 此处使用 6 段各 3 MiB 解压体使单条 <4 MiB、合计 18 MiB；再加 6 段至 12 段合计 36 MiB 验证累计分支
	singleB := prepGzipBase64(t, bytes.Repeat([]byte("B"), service.MaxTextPayloadBytes*9/10))
	entries := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		entries = append(entries, fmt.Sprintf(
			`{"request":{"method":"GET","url":"https://example.test/r%d"},`+
				`"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],`+
				`"content":{"mimeType":"application/octet-stream","encoding":"base64","text":%q}}}`, i, singleB))
	}
	bigHAR := `{"log":{"entries":[` + strings.Join(entries, ",") + `]}}`
	if len(bigHAR) > 4<<20 {
		t.Fatalf("9 段 HAR 外层长度应 < 4 MiB，实际 %d", len(bigHAR))
	}
	e2sum := e.mustErrCode("analyze", map[string]any{"inputs": []map[string]any{{"path": "multi.har", "text": bigHAR}}}, "INPUT_TOO_LARGE")
	if toInt(e2sum.Details["limit_bytes"]) != service.MaxTaskTextBytes || toInt(e2sum.Details["spec_index"]) != -1 {
		t.Fatalf("第 2 道累计超限应命中 spec_index=-1 与 MaxTaskTextBytes: %+v", e2sum.Details)
	}

	// 所有失败提交后库内必须 0 个任务（绝无孤儿任务）
	tasks, err := e.svc.ListTasks(context.Background(), domain.TaskFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("双重字节检查拦截后产生了 %d 个孤儿任务", len(tasks))
	}
}

func TestMCPInlineHARAndPathHARConsistencyAndRelativePath(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	har := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]any{"name": "consistency", "version": "1"},
			"entries": []map[string]any{
				{
					"request":  map[string]any{"method": "POST", "url": "https://api.example.com/login?u=admin", "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"HarSecretAlpha123!","api_key":"ak-har-Beta-9876543210"}`}},
				},
				{
					"request":  map[string]any{"method": "GET", "url": "https://api.example.com/token", "headers": []map[string]any{{"name": "Authorization", "value": "Bearer tokenGammaBearer1234567890"}}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"secret":"HarSecretDelta456?"}`}},
				},
			},
		},
	}
	harBytes, _ := json.Marshal(har)
	harPath := filepath.Join(sub, "capture.har")
	if err := os.WriteFile(harPath, harBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	e := newMCPTestEnv(t, mcpTestEnvOpts{
		Scopes:   ScopeConfig{AllowRawValues: true},
		Roots:    []string{root},
		StartCWD: root,
	})

	// 路径扫描（用 startCWD 相对路径 sub\capture.har）
	ap := e.callOK("analyze", map[string]any{
		"paths": []string{filepath.Join("sub", "capture.har")},
		"wait":  true,
	})
	lfP := e.callOK("list_findings", map[string]any{"task_id": ap["task_id"], "include_values": true, "limit": 200})
	pVals := []string{}
	for _, it := range lfP["items"].([]any) {
		pVals = append(pVals, toStr(it.(map[string]any)["value"]))
	}

	// 内联 HAR 扫描
	ai := e.callOK("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "capture.har", "text": string(harBytes)}},
		"wait":   true,
	})
	lfI := e.callOK("list_findings", map[string]any{"task_id": ai["task_id"], "include_values": true, "limit": 200})
	iVals := []string{}
	for _, it := range lfI["items"].([]any) {
		iVals = append(iVals, toStr(it.(map[string]any)["value"]))
	}

	sort.Strings(pVals)
	sort.Strings(iVals)
	if len(pVals) == 0 {
		t.Fatalf("HAR 未扫描出任何 Finding（测试夹具规则未命中）")
	}
	if !reflect.DeepEqual(pVals, iVals) {
		t.Fatalf("内联 HAR 与路径 HAR Finding.value 多重集不一致:\npath=%v\ninline=%v", pVals, iVals)
	}

	// D-07：get_task_status.input_path 默认只披露 basename。
	gs := e.callOK("get_task_status", map[string]any{"task_id": ap["task_id"]})
	if toStr(gs["input_path"]) != "capture.har" {
		t.Fatalf("input_path 应投影为 basename: %s", gs["input_path"])
	}
	_ = harPath
}
