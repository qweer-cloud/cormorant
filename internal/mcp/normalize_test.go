package mcp

import (
	"reflect"
	"strings"
	"testing"
)

func normPtr[T any](v T) *T { return &v }

func assertInvalidArg(t *testing.T, te *toolError, wantField, wantReason string) {
	t.Helper()
	if te == nil {
		t.Fatalf("期望返回 INVALID_ARGUMENT，实际为 nil")
	}
	if te.Code != "INVALID_ARGUMENT" {
		t.Fatalf("错误码 = %q，期望 INVALID_ARGUMENT", te.Code)
	}
	const fixedMsg = "请求参数不合法，请按 details 指示的字段检查取值。"
	if te.Message != fixedMsg {
		t.Fatalf("错误 message 非固定文案: %q", te.Message)
	}
	if te.Retryable {
		t.Fatalf("INVALID_ARGUMENT 不应 retryable")
	}
	if wantField != "" && te.Details["field"] != wantField {
		t.Fatalf("details.field = %v，期望 %q（details=%v）", te.Details["field"], wantField, te.Details)
	}
	if wantReason != "" && te.Details["reason"] != wantReason {
		t.Fatalf("details.reason = %v，期望 %q（details=%v）", te.Details["reason"], wantReason, te.Details)
	}
}

func TestNormalizeNilVsExplicitDefaultEquivalence(t *testing.T) {
	// analyze
	a1, e1 := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"app.js"}})
	a2, e2 := normalizeAnalyzeInput(AnalyzeInput{
		Paths:             []string{"app.js"},
		Name:              normPtr(""),
		Wait:              normPtr(false),
		WaitTimeoutMs:     normPtr(10000),
		ClientRequestID:   normPtr(""),
		IncludeFailReason: normPtr(false),
	})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(a1, a2) {
		t.Fatalf("analyze nil 与默认指针不等价: %+v(%v) vs %+v(%v)", a1, e1, a2, e2)
	}
	if a1.Name != "" || a1.Wait || a1.WaitTimeoutMS != 10000 || a1.ClientRequestID != "" || a1.IncludeFailReason {
		t.Fatalf("analyze 默认值不符合契约: %+v", a1)
	}

	// get_task_status
	s1, e1 := normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: "t1"})
	s2, e2 := normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: "t1", IncludeFailReason: normPtr(false)})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(s1, s2) {
		t.Fatalf("get_task_status nil 与默认不等价: %v %v", e1, e2)
	}

	// cancel_task
	c1, e1 := normalizeCancelTaskInput(CancelTaskInput{TaskID: "t1"})
	c2, e2 := normalizeCancelTaskInput(CancelTaskInput{
		TaskID: "t1", Reason: normPtr("cancelled via MCP"), WaitTimeoutMs: normPtr(2000), IncludeFailReason: normPtr(false),
	})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(c1, c2) || c1.Reason != "cancelled via MCP" || c1.WaitTimeoutMS != 2000 {
		t.Fatalf("cancel_task nil 与默认不等价: %+v(%v) vs %+v(%v)", c1, e1, c2, e2)
	}

	// list_tasks
	lt1, e1 := normalizeListTasksInput(ListTasksInput{})
	lt2, e2 := normalizeListTasksInput(ListTasksInput{Limit: normPtr(20), IncludeFailReason: normPtr(false)})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(lt1, lt2) || lt1.Limit != 20 {
		t.Fatalf("list_tasks nil 与默认不等价: %+v(%v) vs %+v(%v)", lt1, e1, lt2, e2)
	}

	// list_findings
	lf1, e1 := normalizeListFindingsInput(ListFindingsInput{})
	lf2, e2 := normalizeListFindingsInput(ListFindingsInput{MinConfidence: normPtr(0), Limit: normPtr(20), IncludeValues: normPtr(false)})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(lf1, lf2) || lf1.Limit != 20 || lf1.MinConfidence != 0 || lf1.IncludeValues {
		t.Fatalf("list_findings nil 与默认不等价: %+v(%v) vs %+v(%v)", lf1, e1, lf2, e2)
	}

	// get_finding
	gf1, e1 := normalizeGetFindingInput(GetFindingInput{FindingID: "f1"})
	gf2, e2 := normalizeGetFindingInput(GetFindingInput{FindingID: "f1", IncludeValues: normPtr(false), EvidenceLimit: normPtr(20)})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(gf1, gf2) || gf1.IncludeValues || gf1.EvidenceLimit != 20 {
		t.Fatalf("get_finding nil 与默认不等价: %+v(%v) vs %+v(%v)", gf1, e1, gf2, e2)
	}

	// get_evidence
	ge1, e1 := normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e1"})
	ge2, e2 := normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e1", Offset: normPtr(0), ReqURLOffset: normPtr(0), MaxChars: normPtr(2000)})
	if e1 != nil || e2 != nil || !reflect.DeepEqual(ge1, ge2) || ge1.MaxChars != 2000 || ge1.Offset != 0 || ge1.ReqURLOffset != 0 {
		t.Fatalf("get_evidence nil 与默认不等价: %+v(%v) vs %+v(%v)", ge1, e1, ge2, e2)
	}
}

func TestNormalizeExplicitZeroAndBlankSemantics(t *testing.T) {
	// analyze wait_timeout_ms 显式 0 报错
	_, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a.js"}, WaitTimeoutMs: normPtr(0)})
	assertInvalidArg(t, te, "wait_timeout_ms", "range")
	if te.Details["limit_min"] != 100 || te.Details["limit_max"] != 60000 {
		t.Fatalf("wait_timeout_ms limit bounds 错误: %v", te.Details)
	}
	// cancel_task wait_timeout_ms 显式 0 合法且与默认 2000 不同
	c, ce := normalizeCancelTaskInput(CancelTaskInput{TaskID: "t1", WaitTimeoutMs: normPtr(0)})
	if ce != nil || c.WaitTimeoutMS != 0 {
		t.Fatalf("cancel wait_timeout_ms=0 应合法表示不等待: %+v %v", c, ce)
	}
	// cancel_task reason 全空白报 empty_reason；非空白原文保留不 Trim
	_, te = normalizeCancelTaskInput(CancelTaskInput{TaskID: "t1", Reason: normPtr(" \t  \n ")})
	assertInvalidArg(t, te, "reason", "empty_reason")
	customReason := "  用户自定义原因  "
	c, ce = normalizeCancelTaskInput(CancelTaskInput{TaskID: "t1", Reason: &customReason})
	if ce != nil || c.Reason != customReason {
		t.Fatalf("非空白 reason 必须保留原文: %q err=%v", c.Reason, ce)
	}
	// list_tasks limit 显式 0 报错
	_, lte := normalizeListTasksInput(ListTasksInput{Limit: normPtr(0)})
	assertInvalidArg(t, lte, "limit", "range")
	// list_tasks cursor 显式空串报错
	_, lte = normalizeListTasksInput(ListTasksInput{Cursor: normPtr("")})
	assertInvalidArg(t, lte, "cursor", "range")
	// list_findings min_confidence 显式 0 合法
	lf, lfe := normalizeListFindingsInput(ListFindingsInput{MinConfidence: normPtr(0)})
	if lfe != nil || lf.MinConfidence != 0 {
		t.Fatalf("min_confidence=0 应合法: %+v %v", lf, lfe)
	}
	// get_evidence offset=0 合法
	ge, gee := normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", Offset: normPtr(0)})
	if gee != nil || ge.Offset != 0 {
		t.Fatalf("offset=0 应合法: %+v %v", ge, gee)
	}
}

func TestNormalizeAnalyzeBoundaries(t *testing.T) {
	longName := strings.Repeat("名", 200)
	if _, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, Name: &longName}); te != nil {
		t.Fatalf("200 rune name 应合法: %v", te)
	}
	tooLongName := strings.Repeat("名", 201)
	_, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, Name: &tooLongName})
	assertInvalidArg(t, te, "name", "range")

	// name 全空白归一化为空串供 Backend 生成默认名
	blank := "   "
	n, ne := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, Name: &blank})
	if ne != nil || n.Name != "" {
		t.Fatalf("全空白 name 应归一化为空串: %+v %v", n, ne)
	}

	for _, v := range []int{99, 100, 60000, 60001} {
		_, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, WaitTimeoutMs: &v})
		if v == 100 || v == 60000 {
			if te != nil {
				t.Fatalf("wait_timeout_ms=%d 应合法: %v", v, te)
			}
		} else {
			assertInvalidArg(t, te, "wait_timeout_ms", "range")
		}
	}
	for _, p := range [][]string{nil, {}} {
		_, te := normalizeAnalyzeInput(AnalyzeInput{Paths: p})
		assertInvalidArg(t, te, "paths", "range")
	}
	_, te = normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"  "}})
	assertInvalidArg(t, te, "paths", "range")
	// 空/纯空白内联合法（completed 0 findings + warning）。
	if _, te := normalizeAnalyzeInput(AnalyzeInput{Inputs: []InlineInput{{Path: "a.js", Text: ""}}}); te != nil {
		t.Fatalf("空内联 text 应合法: %v", te)
	}
	_, te = normalizeAnalyzeInput(AnalyzeInput{Inputs: []InlineInput{{Path: "", Text: "x"}}})
	assertInvalidArg(t, te, "inputs", "range")
	// paths 与 inputs 同时提供合法
	if _, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, Inputs: []InlineInput{{Path: "b", Text: "c"}}}); te != nil {
		t.Fatalf("paths+inputs 同传合法: %v", te)
	}

	// client_request_id
	if _, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, ClientRequestID: normPtr(strings.Repeat("a", 128))}); te != nil {
		t.Fatalf("128 位合法 client_request_id 被拒: %v", te)
	}
	for _, bad := range []string{"has space", "bad/char", "中文", strings.Repeat("a", 129), "\x00"} {
		_, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, ClientRequestID: &bad})
		assertInvalidArg(t, te, "client_request_id", "range")
	}
	for _, good := range []string{"Req-1.2:3_4", strings.Repeat("Z9._:-", 22)[:128]} {
		if _, te := normalizeAnalyzeInput(AnalyzeInput{Paths: []string{"a"}, ClientRequestID: &good}); te != nil {
			t.Fatalf("合法 client_request_id %q 被拒: %v", good, te)
		}
	}
	// 路径类错误 message 不泄露路径原文
	secretPath := `C:\Users\SecretUser\private\app.js`
	_ = secretPath
	_, te = normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: ""})
	assertInvalidArg(t, te, "task_id", "range")
	_, te = normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: secretPath + strings.Repeat("x", 200)})
	assertInvalidArg(t, te, "task_id", "range")
	if strings.Contains(te.Message, "SecretUser") || strings.Contains(te.Message, "C:\\") {
		t.Fatalf("message 泄露了路径片段: %q", te.Message)
	}
}

func TestNormalizeIDLengthsAndCancelBoundaries(t *testing.T) {
	id128 := strings.Repeat("x", 128)
	id129 := strings.Repeat("x", 129)
	if _, te := normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: id128}); te != nil {
		t.Fatalf("128 长 task_id 应合法: %v", te)
	}
	_, te := normalizeGetTaskStatusInput(GetTaskStatusInput{TaskID: id129})
	assertInvalidArg(t, te, "task_id", "range")

	for _, v := range []int{0, 15000} {
		if _, te := normalizeCancelTaskInput(CancelTaskInput{TaskID: "t", WaitTimeoutMs: &v}); te != nil {
			t.Fatalf("cancel wait=%d 应合法: %v", v, te)
		}
	}
	for _, v := range []int{-1, 15001} {
		_, te := normalizeCancelTaskInput(CancelTaskInput{TaskID: "t", WaitTimeoutMs: &v})
		assertInvalidArg(t, te, "wait_timeout_ms", "range")
	}
	reason512 := strings.Repeat("理", 512)
	if _, te := normalizeCancelTaskInput(CancelTaskInput{TaskID: "t", Reason: &reason512}); te != nil {
		t.Fatalf("512 rune reason 应合法: %v", te)
	}
	reason513 := strings.Repeat("理", 513)
	_, te = normalizeCancelTaskInput(CancelTaskInput{TaskID: "t", Reason: &reason513})
	assertInvalidArg(t, te, "reason", "range")
}

func TestNormalizeListTasksBoundaries(t *testing.T) {
	for _, tc := range []struct {
		limit int
		ok    bool
	}{{0, false}, {1, true}, {20, true}, {200, true}, {201, false}, {-1, false}} {
		_, te := normalizeListTasksInput(ListTasksInput{Limit: &tc.limit})
		if tc.ok && te != nil {
			t.Fatalf("limit=%d 应合法: %v", tc.limit, te)
		}
		if !tc.ok {
			assertInvalidArg(t, te, "limit", "range")
		}
	}
	if n, te := normalizeListTasksInput(ListTasksInput{Cursor: normPtr(strings.Repeat("c", 1024))}); te != nil || n.Cursor == "" {
		t.Fatalf("1024 长 cursor 归一化长度校验应通过（格式交 decodeCursor）: %v", te)
	}
	_, te := normalizeListTasksInput(ListTasksInput{Cursor: normPtr(strings.Repeat("c", 1025))})
	assertInvalidArg(t, te, "cursor", "range")

	validStatuses := []string{"pending", "running", "completed", "failed", "cancelled"}
	if _, te := normalizeListTasksInput(ListTasksInput{Statuses: validStatuses}); te != nil {
		t.Fatalf("5 个合法状态应通过: %v", te)
	}
	_, te = normalizeListTasksInput(ListTasksInput{Statuses: []string{"pending", "pending"}})
	assertInvalidArg(t, te, "statuses", "range")
	_, te = normalizeListTasksInput(ListTasksInput{Statuses: []string{}})
	// 空切片非 nil：长度 0 不符合 1–5（若调用方传非 nil 空切片）
	assertInvalidArg(t, te, "statuses", "range")
	_, te = normalizeListTasksInput(ListTasksInput{Statuses: []string{"unknown"}})
	assertInvalidArg(t, te, "statuses", "range")
	if te.Details["allowed_values"] == nil {
		t.Fatalf("statuses 错误应附 allowed_values")
	}
}

func TestNormalizeListFindingsBoundaries(t *testing.T) {
	// task_id 与 task_ids 互斥
	_, te := normalizeListFindingsInput(ListFindingsInput{TaskID: normPtr("t1"), TaskIDs: []string{"t2"}})
	assertInvalidArg(t, te, "task_id", "mutex")
	// task_id 空串
	_, te = normalizeListFindingsInput(ListFindingsInput{TaskID: normPtr("")})
	assertInvalidArg(t, te, "task_id", "range")
	// task_ids 重复 / 超长 / 空元素 / 超 32
	_, te = normalizeListFindingsInput(ListFindingsInput{TaskIDs: []string{"t1", "t1"}})
	assertInvalidArg(t, te, "task_ids", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{TaskIDs: []string{""}})
	assertInvalidArg(t, te, "task_ids", "range")
	tooManyIDs := make([]string, 33)
	for i := range tooManyIDs {
		tooManyIDs[i] = strings.Repeat("a", i+1)
	}
	_, te = normalizeListFindingsInput(ListFindingsInput{TaskIDs: tooManyIDs})
	assertInvalidArg(t, te, "task_ids", "range")
	if _, te := normalizeListFindingsInput(ListFindingsInput{TaskIDs: tooManyIDs[:32]}); te != nil {
		t.Fatalf("32 个 task_ids 应合法: %v", te)
	}

	// rule_ids / categories
	_, te = normalizeListFindingsInput(ListFindingsInput{Categories: []string{"手机号", "手机号"}})
	assertInvalidArg(t, te, "categories", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{Categories: []string{""}})
	assertInvalidArg(t, te, "categories", "range")
	cats := make([]string, 51)
	for i := range cats {
		cats[i] = string(rune('a'+i%26)) + strings.Repeat("x", i+1)
	}
	_, te = normalizeListFindingsInput(ListFindingsInput{Categories: cats})
	assertInvalidArg(t, te, "categories", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{RuleIDs: []string{strings.Repeat("r", 65)}})
	assertInvalidArg(t, te, "rule_ids", "range")
	if _, te := normalizeListFindingsInput(ListFindingsInput{RuleIDs: []string{"rule-1"}, Categories: []string{"手机号"}}); te != nil {
		t.Fatalf("合法 rule_ids+categories 应通过: %v", te)
	}

	// tiers / severities / statuses 枚举
	if _, te := normalizeListFindingsInput(ListFindingsInput{
		Tiers: []string{"A", "B", "C"}, Severities: []string{"critical", "high", "medium", "low", "info"},
		Statuses: []string{"open", "confirmed", "false_positive", "resolved"},
	}); te != nil {
		t.Fatalf("合法枚举组合被拒: %v", te)
	}
	_, te = normalizeListFindingsInput(ListFindingsInput{Tiers: []string{"D"}})
	assertInvalidArg(t, te, "tiers", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{Tiers: []string{"A", "A"}})
	assertInvalidArg(t, te, "tiers", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{Severities: []string{"urgent"}})
	assertInvalidArg(t, te, "severities", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{Statuses: []string{"done"}})
	assertInvalidArg(t, te, "statuses", "range")

	// min_confidence / limit / cursor
	for _, v := range []int{-1, 101} {
		_, te := normalizeListFindingsInput(ListFindingsInput{MinConfidence: &v})
		assertInvalidArg(t, te, "min_confidence", "range")
	}
	for _, v := range []int{100} {
		if _, te := normalizeListFindingsInput(ListFindingsInput{MinConfidence: &v}); te != nil {
			t.Fatalf("min_confidence=%d 应合法: %v", v, te)
		}
	}
	_, te = normalizeListFindingsInput(ListFindingsInput{Limit: normPtr(0)})
	assertInvalidArg(t, te, "limit", "range")
	_, te = normalizeListFindingsInput(ListFindingsInput{Cursor: normPtr("")})
	assertInvalidArg(t, te, "cursor", "range")
}

func TestNormalizeGetFindingAndEvidenceBoundaries(t *testing.T) {
	_, te := normalizeGetFindingInput(GetFindingInput{FindingID: ""})
	assertInvalidArg(t, te, "finding_id", "range")
	for _, v := range []int{0, 51} {
		_, te := normalizeGetFindingInput(GetFindingInput{FindingID: "f", EvidenceLimit: &v})
		assertInvalidArg(t, te, "evidence_limit", "range")
	}
	for _, v := range []int{1, 50} {
		if _, te := normalizeGetFindingInput(GetFindingInput{FindingID: "f", EvidenceLimit: &v}); te != nil {
			t.Fatalf("evidence_limit=%d 应合法: %v", v, te)
		}
	}
	_, te = normalizeGetFindingInput(GetFindingInput{FindingID: "f", TaskID: normPtr("")})
	assertInvalidArg(t, te, "task_id", "range")

	_, te = normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: ""})
	assertInvalidArg(t, te, "evidence_id", "range")
	_, te = normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", ExpectedFindingID: normPtr("")})
	assertInvalidArg(t, te, "expected_finding_id", "range")
	_, te = normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", TaskID: normPtr("")})
	assertInvalidArg(t, te, "task_id", "range")
	_, te = normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", Offset: normPtr(-1)})
	assertInvalidArg(t, te, "offset", "out_of_range")
	_, te = normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", ReqURLOffset: normPtr(-1)})
	assertInvalidArg(t, te, "req_url_offset", "out_of_range")
	for _, v := range []int{0, 16001} {
		_, te := normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", MaxChars: &v})
		assertInvalidArg(t, te, "max_chars", "range")
	}
	for _, v := range []int{1, 16000} {
		if _, te := normalizeGetEvidenceInput(GetEvidenceInput{EvidenceID: "e", MaxChars: &v}); te != nil {
			t.Fatalf("max_chars=%d 应合法: %v", v, te)
		}
	}
}
