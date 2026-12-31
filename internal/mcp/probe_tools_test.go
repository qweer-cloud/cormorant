package mcp

// 工具层+权限矩阵探针（分工 B）：11 工具逐个实测正常/缺参/错类型/超长/
// 路径不存在/路径越界/不存在 ID，profile readonly/standard/full 11x3
// 可见性+直调矩阵，--read-only 与 profile 组合冲突。
// 协议层经 SDK Client（InMemoryTransport）调用，Backend 直调绕过
// tools/list 与 JSON Schema，验证分发门禁与 Backend 层限额复检。

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// probeToolsOutcome 把一次协议调用归类：OK / ERR:<业务码> /
// SCHEMA_ERR（SDK validating arguments）/ PROTO_ERR（unknown tool 等）。
func probeToolsOutcome(e *mcpTestEnv, name string, args any) string {
	res, err := e.callRaw(name, args)
	if err != nil {
		return "PROTO_ERR: " + err.Error()
	}
	if res == nil {
		return "NIL_RESULT"
	}
	if !res.IsError {
		return "OK"
	}
	txt := contentText(res)
	var parsed struct {
		Error *struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(txt), &parsed) == nil && parsed.Error != nil {
		d, _ := json.Marshal(parsed.Error.Details)
		return "ERR:" + parsed.Error.Code + " " + string(d)
	}
	return "SCHEMA_ERR: " + txt
}

func probeToolsExpect(t *testing.T, e *mcpTestEnv, tool, label string, args any, wantPrefix string) {
	t.Helper()
	got := probeToolsOutcome(e, tool, args)
	short := got
	if len(short) > 160 {
		short = short[:160]
	}
	t.Logf("%s/%s => %s", tool, label, short)
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("%s/%s 结果 = %q，期望前缀 %q", tool, label, short, wantPrefix)
	}
}

type probeToolsSeed struct {
	env         *mcpTestEnv
	root        string
	outside     string
	insideFile  string
	outsideFile string
	taskID      string
	findingID   string
	evidenceID  string
	dedupKey    string
}

// probeToolsNewSeeded 建 env（指定 scopes）并用 standard+raw 的旁路
// Backend 在同一 Service 上种数据，使 readonly/read-only env 也能有
// 真实 task/finding/evidence/注册表行供直调矩阵使用。
func probeToolsNewSeeded(t *testing.T, scopes ScopeConfig) *probeToolsSeed {
	t.Helper()
	root := t.TempDir()
	outside := t.TempDir()
	insideFile := filepath.Join(root, "a.txt")
	if err := os.WriteFile(insideFile, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\npassword = S3cretPassword!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "b.txt")
	if err := os.WriteFile(outsideFile, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: scopes, Roots: []string{root}})

	cwd, _ := os.Getwd()
	pc, err := newPathChecker([]string{root}, cwd)
	if err != nil {
		t.Fatal(err)
	}
	seedBE, err := NewBackend(BackendConfig{
		Service:     e.svc,
		Audit:       e.audit,
		Scopes:      ScopeConfig{AllowRawValues: true, AllowRawEvidence: true, Profile: profileStandard},
		PathChecker: pc,
		Stderr:      e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	wait := true
	an, te := seedBE.Analyze(ctx, AnalyzeInput{Paths: []string{insideFile}, Wait: &wait})
	if te != nil {
		t.Fatalf("seed analyze: %s %v", te.Code, te.Details)
	}
	lf, te := seedBE.ListFindings(ctx, ListFindingsInput{TaskID: &an.TaskID})
	if te != nil || len(lf.Items) == 0 {
		t.Fatalf("seed list_findings: %v items=%d", te, len(lf.Items))
	}
	fid := lf.Items[0].FindingID
	gf, te := seedBE.GetFinding(ctx, GetFindingInput{FindingID: fid})
	if te != nil || len(gf.EvidenceRefs) == 0 {
		t.Fatalf("seed get_finding: %v refs=%d", te, len(gf.EvidenceRefs))
	}
	lfs, te := seedBE.ListFindingStatus(ctx, ListFindingStatusInput{})
	if te != nil || len(lfs.Items) == 0 {
		t.Fatalf("seed list_finding_status: %v items=%d", te, len(lfs.Items))
	}
	return &probeToolsSeed{
		env: e, root: root, outside: outside,
		insideFile: insideFile, outsideFile: outsideFile,
		taskID: an.TaskID, findingID: fid,
		evidenceID: gf.EvidenceRefs[0].EvidenceID,
		dedupKey:   lfs.Items[0].DedupKey,
	}
}

func (s *probeToolsSeed) pendingTask(t *testing.T) string {
	t.Helper()
	pend, err := s.env.svc.CreateTask(context.Background(),
		service.CreateTaskRequest{Name: "probe-cancel-me", InputType: domain.InputTypeText})
	if err != nil {
		t.Fatal(err)
	}
	return string(pend.ID)
}

const probeToolsMissingID = "01JNOTEXIST000000000000000"

// 11 工具逐个：正常 / 缺参 / 错类型 / 超长 / 不存在 ID·路径 / 越界。
// 无必填参的工具缺参即正常（{} 成功），另测多余字段被 schema 拒绝。
func TestProbeToolsPerTool(t *testing.T) {
	s := probeToolsNewSeeded(t, ScopeConfig{AllowRawValues: true, AllowRawEvidence: true})
	e := s.env
	pendID := s.pendingTask(t)
	rep := strings.Repeat
	goodTitle := "生产环境云访问密钥泄露在配置文件中"
	goodSummary := "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。"
	gateItem := func(key, title string) []map[string]any {
		return []map[string]any{{"dedup_key": key, "title": title, "summary": goodSummary}}
	}

	cases := []struct {
		tool, label string
		args        any
		want        string
	}{
		// analyze（sensitive）
		{"analyze", "normal_inline", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "hello plain text"}}, "wait": true}, "OK"},
		{"analyze", "normal_path_inside", map[string]any{"paths": []string{s.insideFile}, "wait": true}, "OK"},
		{"analyze", "missing_both", map[string]any{}, "SCHEMA_ERR"},
		{"analyze", "wrongtype_paths", map[string]any{"paths": s.insideFile}, "SCHEMA_ERR"},
		{"analyze", "wrongtype_wait", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "hi"}}, "wait": "yes"}, "SCHEMA_ERR"},
		{"analyze", "extra_field", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "hi"}}, "bogus": 1}, "SCHEMA_ERR"},
		{"analyze", "overlong_name201", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": "hi"}}, "name": rep("n", 201)}, "SCHEMA_ERR"},
		{"analyze", "overlong_path4097", map[string]any{"paths": []string{rep("p", 4097)}}, "SCHEMA_ERR"},
		{"analyze", "overlong_inline4MiB", map[string]any{"inputs": []map[string]any{{"path": "x.txt", "text": rep("a", (4<<20)+1)}}}, "ERR:INPUT_TOO_LARGE"},
		{"analyze", "path_not_exist_inside", map[string]any{"paths": []string{filepath.Join(s.root, "nope.txt")}}, "ERR:INPUT_NOT_FOUND"},
		{"analyze", "path_outside_exist", map[string]any{"paths": []string{s.outsideFile}}, "ERR:PATH_FORBIDDEN"},
		{"analyze", "path_outside_not_exist_no_leak", map[string]any{"paths": []string{filepath.Join(s.outside, "nope.txt")}}, "ERR:PATH_FORBIDDEN"},
		{"analyze", "path_dotdot_escape", map[string]any{"paths": []string{filepath.Join(s.root, "..", filepath.Base(s.outside), "b.txt")}}, "ERR:PATH_FORBIDDEN"},
		{"analyze", "inline_label_abs_path", map[string]any{"inputs": []map[string]any{{"path": "/etc/passwd", "text": "hi"}}}, "ERR:INVALID_ARGUMENT"},
		// get_task_status（read）
		{"get_task_status", "normal", map[string]any{"task_id": s.taskID}, "OK"},
		{"get_task_status", "missing", map[string]any{}, "SCHEMA_ERR"},
		{"get_task_status", "wrongtype", map[string]any{"task_id": 123}, "SCHEMA_ERR"},
		{"get_task_status", "overlong_id129", map[string]any{"task_id": rep("t", 129)}, "SCHEMA_ERR"},
		{"get_task_status", "not_exist", map[string]any{"task_id": probeToolsMissingID}, "ERR:TASK_NOT_FOUND"},
		// cancel_task（write）
		{"cancel_task", "missing", map[string]any{}, "SCHEMA_ERR"},
		{"cancel_task", "wrongtype", map[string]any{"task_id": true}, "SCHEMA_ERR"},
		{"cancel_task", "overlong_reason513", map[string]any{"task_id": pendID, "reason": rep("r", 513)}, "SCHEMA_ERR"},
		{"cancel_task", "not_exist", map[string]any{"task_id": probeToolsMissingID}, "ERR:TASK_NOT_FOUND"},
		{"cancel_task", "completed_not_cancellable", map[string]any{"task_id": s.taskID}, "ERR:TASK_NOT_CANCELLABLE"},
		{"cancel_task", "normal_pending", map[string]any{"task_id": pendID, "reason": "probe"}, "OK"},
		// list_tasks（read，无必填）
		{"list_tasks", "normal_no_args", map[string]any{}, "OK"},
		{"list_tasks", "wrongtype_limit", map[string]any{"limit": "20"}, "SCHEMA_ERR"},
		{"list_tasks", "overlong_cursor600", map[string]any{"cursor": rep("c", 600)}, "SCHEMA_ERR"},
		{"list_tasks", "bad_status_enum", map[string]any{"statuses": []string{"bogus"}}, "SCHEMA_ERR"},
		{"list_tasks", "limit_0", map[string]any{"limit": 0}, "SCHEMA_ERR"},
		{"list_tasks", "limit_201", map[string]any{"limit": 201}, "SCHEMA_ERR"},
		// list_findings（read，无必填）
		{"list_findings", "normal_no_args", map[string]any{}, "OK"},
		{"list_findings", "normal_by_task", map[string]any{"task_id": s.taskID}, "OK"},
		{"list_findings", "wrongtype_limit_float", map[string]any{"limit": 1.5}, "SCHEMA_ERR"},
		{"list_findings", "overlong_rule_id65", map[string]any{"rule_ids": []string{rep("r", 65)}}, "SCHEMA_ERR"},
		{"list_findings", "unknown_rule_no_fake_empty", map[string]any{"rule_ids": []string{"no_such_rule"}}, "ERR:INVALID_ARGUMENT"},
		{"list_findings", "task_not_exist", map[string]any{"task_id": probeToolsMissingID}, "ERR:TASK_NOT_FOUND"},
		{"list_findings", "task_ids_with_missing", map[string]any{"task_ids": []string{s.taskID, probeToolsMissingID}}, "ERR:TASK_NOT_FOUND"},
		{"list_findings", "mutex_task_and_task_ids", map[string]any{"task_id": s.taskID, "task_ids": []string{s.taskID}}, "ERR:INVALID_ARGUMENT"},
		// get_finding（read）
		{"get_finding", "normal", map[string]any{"finding_id": s.findingID, "task_id": s.taskID}, "OK"},
		{"get_finding", "missing", map[string]any{}, "SCHEMA_ERR"},
		{"get_finding", "wrongtype", map[string]any{"finding_id": 42}, "SCHEMA_ERR"},
		{"get_finding", "overlong_id129", map[string]any{"finding_id": rep("f", 129)}, "SCHEMA_ERR"},
		{"get_finding", "not_exist", map[string]any{"finding_id": probeToolsMissingID}, "ERR:FINDING_NOT_FOUND"},
		{"get_finding", "task_not_exist", map[string]any{"finding_id": s.findingID, "task_id": probeToolsMissingID}, "ERR:TASK_NOT_FOUND"},
		// get_evidence（sensitive）
		{"get_evidence", "normal", map[string]any{"evidence_id": s.evidenceID, "task_id": s.taskID, "expected_finding_id": s.findingID}, "OK"},
		{"get_evidence", "missing", map[string]any{}, "SCHEMA_ERR"},
		{"get_evidence", "wrongtype_offset", map[string]any{"evidence_id": s.evidenceID, "offset": "0"}, "SCHEMA_ERR"},
		{"get_evidence", "overlong_id129", map[string]any{"evidence_id": rep("e", 129)}, "SCHEMA_ERR"},
		{"get_evidence", "not_exist", map[string]any{"evidence_id": probeToolsMissingID}, "ERR:EVIDENCE_NOT_FOUND"},
		{"get_evidence", "wrong_task", map[string]any{"evidence_id": s.evidenceID, "task_id": probeToolsMissingID}, "ERR:EVIDENCE_NOT_FOUND"},
		{"get_evidence", "wrong_expected_finding", map[string]any{"evidence_id": s.evidenceID, "expected_finding_id": probeToolsMissingID}, "ERR:EVIDENCE_FINDING_MISMATCH"},
		{"get_evidence", "offset_beyond_total", map[string]any{"evidence_id": s.evidenceID, "offset": 999999}, "ERR:INVALID_ARGUMENT"},
		{"get_evidence", "max_chars_0", map[string]any{"evidence_id": s.evidenceID, "max_chars": 0}, "SCHEMA_ERR"},
		// list_rules（read，无参）
		{"list_rules", "normal_no_args", map[string]any{}, "OK"},
		{"list_rules", "extra_field", map[string]any{"bogus": rep("x", 100)}, "SCHEMA_ERR"},
		{"list_rules", "wrongtype_extra_field", map[string]any{"limit": "x"}, "SCHEMA_ERR"},
		// list_finding_status（read，无必填）
		{"list_finding_status", "normal_no_args", map[string]any{}, "OK"},
		{"list_finding_status", "wrongtype_limit", map[string]any{"limit": "50"}, "SCHEMA_ERR"},
		{"list_finding_status", "overlong_rule_id65", map[string]any{"rule_ids": []string{rep("r", 65)}}, "SCHEMA_ERR"},
		{"list_finding_status", "bad_verdict_enum", map[string]any{"verdicts": []string{"bogus"}}, "SCHEMA_ERR"},
		{"list_finding_status", "unknown_rule_no_fake_empty", map[string]any{"rule_ids": []string{"no_such_rule"}}, "ERR:INVALID_ARGUMENT"},
		{"list_finding_status", "limit_201", map[string]any{"limit": 201}, "SCHEMA_ERR"},
		// check_report_gate（read）
		{"check_report_gate", "normal", map[string]any{"items": gateItem(s.dedupKey, goodTitle)}, "OK"},
		{"check_report_gate", "missing_items", map[string]any{}, "SCHEMA_ERR"},
		{"check_report_gate", "wrongtype_items", map[string]any{"items": "x"}, "SCHEMA_ERR"},
		{"check_report_gate", "overlong_title501", map[string]any{"items": gateItem(s.dedupKey, rep("题", 501))}, "SCHEMA_ERR"},
		{"check_report_gate", "key_bad_format", map[string]any{"items": gateItem("XYZ", goodTitle)}, "SCHEMA_ERR"},
		{"check_report_gate", "key_uppercase", map[string]any{"items": gateItem(strings.ToUpper(s.dedupKey), goodTitle)}, "SCHEMA_ERR"},
		// mark_finding_status（write）
		{"mark_finding_status", "missing_keys", map[string]any{}, "SCHEMA_ERR"},
		{"mark_finding_status", "wrongtype_keys", map[string]any{"dedup_keys": s.dedupKey, "verdict": "pending"}, "SCHEMA_ERR"},
		{"mark_finding_status", "overlong_note501", map[string]any{"dedup_keys": []string{s.dedupKey}, "verdict": "pending", "note": rep("n", 501)}, "SCHEMA_ERR"},
		{"mark_finding_status", "key_not_exist", map[string]any{"dedup_keys": []string{rep("0", 32)}, "verdict": "pending"}, "ERR:INVALID_ARGUMENT"},
		{"mark_finding_status", "no_verdict_no_status", map[string]any{"dedup_keys": []string{s.dedupKey}}, "ERR:INVALID_ARGUMENT"},
		{"mark_finding_status", "ready_without_items", map[string]any{"dedup_keys": []string{s.dedupKey}, "report_status": "ready"}, "ERR:INVALID_ARGUMENT"},
		{"mark_finding_status", "normal_verdict_pending", map[string]any{"dedup_keys": []string{s.dedupKey}, "verdict": "pending"}, "OK"},
	}
	for _, c := range cases {
		t.Run(c.tool+"/"+c.label, func(t *testing.T) {
			probeToolsExpect(t, e, c.tool, c.label, c.args, c.want)
		})
	}

	// check_report_gate 不存在键：不是工具错误，门禁 exists 检查失败交人。
	t.Run("check_report_gate/key_not_exist_gate_fails", func(t *testing.T) {
		out := e.callOK("check_report_gate", map[string]any{"items": gateItem(rep("0", 32), goodTitle)})
		if out["pass"] != false || out["applied"] != false || out["stop"] != true || out["stop_reason"] != "operator_only" {
			t.Fatalf("不存在键门禁应 pass=false/stop=operator_only: %+v", out)
		}
		found := false
		for _, c := range out["checks"].([]any) {
			cm := c.(map[string]any)
			if cm["check"] == "exists" && cm["pass"] == false && cm["owner"] == "operator" {
				found = true
			}
		}
		if !found {
			t.Fatalf("不存在键应有 exists 失败检查: %+v", out["checks"])
		}
	})

	// symlink 越界：末级文件、末级目录、中间目录三形态都须 PATH_FORBIDDEN。
	t.Run("analyze/symlink_escape", func(t *testing.T) {
		linkFile := filepath.Join(s.root, "link.txt")
		linkDir := filepath.Join(s.root, "linkdir")
		if err := os.Symlink(s.outsideFile, linkFile); err != nil {
			t.Skipf("symlink 不可用: %v", err)
		}
		if err := os.Symlink(s.outside, linkDir); err != nil {
			t.Skipf("symlink 不可用: %v", err)
		}
		probeToolsExpect(t, e, "analyze", "symlink_file", map[string]any{"paths": []string{linkFile}}, "ERR:PATH_FORBIDDEN")
		probeToolsExpect(t, e, "analyze", "symlink_dir", map[string]any{"paths": []string{linkDir}}, "ERR:PATH_FORBIDDEN")
		probeToolsExpect(t, e, "analyze", "symlink_ancestor_dir", map[string]any{"paths": []string{filepath.Join(linkDir, "b.txt")}}, "ERR:PATH_FORBIDDEN")
	})

	// 未配 --allow-read-root：paths 一律越界，内联照常。
	t.Run("analyze/no_read_root", func(t *testing.T) {
		eNoRoot := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
		probeToolsExpect(t, eNoRoot, "analyze", "path_no_root", map[string]any{"paths": []string{s.insideFile}}, "ERR:PATH_FORBIDDEN")
		probeToolsExpect(t, eNoRoot, "analyze", "inline_no_root", map[string]any{
			"inputs": []map[string]any{{"path": "x.txt", "text": "hello plain text"}}, "wait": true,
		}, "OK")
	})
}

// Backend 直调绕过 JSON Schema：超长/超量参数须在 Backend 层复检
// （D-23 纵深防御），含双状态三工具与 schema 上限对齐。
func TestProbeToolsBackendDirectLimits(t *testing.T) {
	s := probeToolsNewSeeded(t, ScopeConfig{AllowRawValues: true, AllowRawEvidence: true})
	be := s.env.be
	ctx := context.Background()
	rep := strings.Repeat
	strPtr := func(v string) *string { return &v }
	intPtr := func(v int) *int { return &v }

	checks := []struct {
		label string
		call  func() *toolError
	}{
		{"analyze_65_paths", func() *toolError {
			_, te := be.Analyze(ctx, AnalyzeInput{Paths: make([]string, 65)})
			return te
		}},
		{"analyze_name201", func() *toolError {
			_, te := be.Analyze(ctx, AnalyzeInput{Inputs: []InlineInput{{Path: "x.txt", Text: "hi"}}, Name: strPtr(rep("n", 201))})
			return te
		}},
		{"analyze_missing_both", func() *toolError {
			_, te := be.Analyze(ctx, AnalyzeInput{})
			return te
		}},
		{"get_task_status_id129", func() *toolError {
			_, te := be.GetTaskStatus(ctx, GetTaskStatusInput{TaskID: rep("t", 129)})
			return te
		}},
		{"cancel_reason513", func() *toolError {
			_, te := be.CancelTask(ctx, CancelTaskInput{TaskID: s.taskID, Reason: strPtr(rep("r", 513))})
			return te
		}},
		{"list_tasks_limit201", func() *toolError {
			_, te := be.ListTasks(ctx, ListTasksInput{Limit: intPtr(201)})
			return te
		}},
		{"list_tasks_cursor1025", func() *toolError {
			_, te := be.ListTasks(ctx, ListTasksInput{Cursor: strPtr(rep("c", 1025))})
			return te
		}},
		{"list_findings_rule65", func() *toolError {
			_, te := be.ListFindings(ctx, ListFindingsInput{RuleIDs: []string{rep("r", 65)}})
			return te
		}},
		{"get_finding_id129", func() *toolError {
			_, te := be.GetFinding(ctx, GetFindingInput{FindingID: rep("f", 129)})
			return te
		}},
		{"get_evidence_id129", func() *toolError {
			_, te := be.GetEvidence(ctx, GetEvidenceInput{EvidenceID: rep("e", 129)})
			return te
		}},
		{"get_evidence_max_chars16001", func() *toolError {
			_, te := be.GetEvidence(ctx, GetEvidenceInput{EvidenceID: s.evidenceID, MaxChars: intPtr(16001)})
			return te
		}},
		{"lfs_verdicts5", func() *toolError {
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{Verdicts: []string{"pending", "confirmed", "false_positive", "ignored", "pending"}})
			return te
		}},
		{"lfs_report_statuses7", func() *toolError {
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{ReportStatuses: []string{"none", "ready", "submitted", "accepted", "rejected", "duplicate", "none"}})
			return te
		}},
		{"lfs_rule_ids33", func() *toolError {
			ids := make([]string, 33)
			for i := range ids {
				ids[i] = "cloud_ak"
			}
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{RuleIDs: ids})
			return te
		}},
		{"lfs_rule_id65", func() *toolError {
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{RuleIDs: []string{rep("r", 65)}})
			return te
		}},
		{"lfs_rule_id_empty", func() *toolError {
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{RuleIDs: []string{""}})
			return te
		}},
		{"lfs_unknown_rule", func() *toolError {
			_, te := be.ListFindingStatus(ctx, ListFindingStatusInput{RuleIDs: []string{"no_such_rule"}})
			return te
		}},
		{"gate_title501", func() *toolError {
			_, te := be.CheckReportGate(ctx, CheckReportGateInput{Items: []ReportGateItemInput{
				{DedupKey: s.dedupKey, Title: rep("题", 501), Summary: "摘要"},
			}})
			return te
		}},
		{"gate_summary4001", func() *toolError {
			_, te := be.CheckReportGate(ctx, CheckReportGateInput{Items: []ReportGateItemInput{
				{DedupKey: s.dedupKey, Title: "标题", Summary: rep("摘", 4001)},
			}})
			return te
		}},
		{"gate_prev_failed_ids501", func() *toolError {
			prev := make([]string, 501)
			for i := range prev {
				prev[i] = "x"
			}
			_, te := be.CheckReportGate(ctx, CheckReportGateInput{
				Items:         []ReportGateItemInput{{DedupKey: s.dedupKey, Title: "标题", Summary: "摘要"}},
				PrevFailedIDs: prev,
			})
			return te
		}},
		{"gate_prev_failed_id129", func() *toolError {
			_, te := be.CheckReportGate(ctx, CheckReportGateInput{
				Items:         []ReportGateItemInput{{DedupKey: s.dedupKey, Title: "标题", Summary: "摘要"}},
				PrevFailedIDs: []string{rep("x", 129)},
			})
			return te
		}},
		{"mark_note501", func() *toolError {
			_, te := be.MarkFindingStatus(ctx, MarkFindingStatusInput{
				DedupKeys: []string{s.dedupKey}, Verdict: strPtr("pending"), Note: strPtr(rep("n", 501)),
			})
			return te
		}},
		{"mark_keys101", func() *toolError {
			keys := make([]string, 101)
			for i := range keys {
				keys[i] = s.dedupKey
			}
			_, te := be.MarkFindingStatus(ctx, MarkFindingStatusInput{DedupKeys: keys, Verdict: strPtr("pending")})
			return te
		}},
	}
	for _, c := range checks {
		t.Run(c.label, func(t *testing.T) {
			te := c.call()
			if te == nil {
				t.Fatalf("Backend 直调 %s 应 INVALID_ARGUMENT 却成功", c.label)
			}
			t.Logf("backend/%s => %s %v", c.label, te.Code, te.Details)
			if te.Code != "INVALID_ARGUMENT" {
				t.Fatalf("Backend 直调 %s 错误码 = %s，期望 INVALID_ARGUMENT", c.label, te.Code)
			}
		})
	}
}

// profile 权限矩阵 11x3：每 profile tools/list 可见集 + 协议强行调用
// 未注册工具被拒 + Backend 直调逐工具放行/拒绝（raw scope 全开，
// 只隔离 profile 变量）。
func TestProbeToolsProfileMatrix(t *testing.T) {
	readTools := map[string]bool{
		toolNameGetTaskStatus: true, toolNameListTasks: true,
		toolNameListFindings: true, toolNameGetFinding: true,
		toolNameListRules: true, toolNameListFindingStatus: true,
		toolNameCheckReportGate: true, toolNameListTargets: true,
		toolNameGetContext: true,
	}
	tierOf := map[string]string{}
	for _, reg := range toolRegistry {
		tierOf[reg.Name] = string(reg.Tier)
	}
	profiles := []struct {
		name    string
		profile mcpProfile
		visible int
	}{
		{"readonly", profileReadonly, 9},
		{"standard", profileStandard, 14},
		{"full", profileFull, 14},
	}
	for _, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			s := probeToolsNewSeeded(t, ScopeConfig{
				AllowRawValues: true, AllowRawEvidence: true, Profile: p.profile,
			})
			e := s.env
			names := listToolNames(t, e)
			t.Logf("profile=%s tools/list=%d %v", p.name, len(names), names)
			if len(names) != p.visible {
				t.Fatalf("profile=%s tools/list = %d，期望 %d", p.name, len(names), p.visible)
			}
			visible := map[string]bool{}
			for _, n := range names {
				visible[n] = true
			}
			pendID := s.pendingTask(t)
			ctx := context.Background()
			wait := true
			pendVerdict := "pending"
			direct := map[string]func() *toolError{
				toolNameAnalyze: func() *toolError {
					_, te := e.be.Analyze(ctx, AnalyzeInput{
						Inputs: []InlineInput{{Path: "x.txt", Text: "hello plain text"}}, Wait: &wait,
					})
					return te
				},
				toolNameGetTaskStatus: func() *toolError {
					_, te := e.be.GetTaskStatus(ctx, GetTaskStatusInput{TaskID: s.taskID})
					return te
				},
				toolNameCancelTask: func() *toolError {
					_, te := e.be.CancelTask(ctx, CancelTaskInput{TaskID: pendID})
					return te
				},
				toolNameListTasks: func() *toolError {
					_, te := e.be.ListTasks(ctx, ListTasksInput{})
					return te
				},
				toolNameListFindings: func() *toolError {
					_, te := e.be.ListFindings(ctx, ListFindingsInput{TaskID: &s.taskID})
					return te
				},
				toolNameGetFinding: func() *toolError {
					_, te := e.be.GetFinding(ctx, GetFindingInput{FindingID: s.findingID})
					return te
				},
				toolNameGetEvidence: func() *toolError {
					_, te := e.be.GetEvidence(ctx, GetEvidenceInput{EvidenceID: s.evidenceID})
					return te
				},
				toolNameListRules: func() *toolError {
					_, te := e.be.ListRules(ctx, ListRulesInput{})
					return te
				},
				toolNameListFindingStatus: func() *toolError {
					_, te := e.be.ListFindingStatus(ctx, ListFindingStatusInput{})
					return te
				},
				toolNameCheckReportGate: func() *toolError {
					_, te := e.be.CheckReportGate(ctx, CheckReportGateInput{Items: []ReportGateItemInput{
						{DedupKey: s.dedupKey, Title: "生产环境云访问密钥泄露在配置文件中",
							Summary: "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。"},
					}})
					return te
				},
				toolNameMarkFindingStatus: func() *toolError {
					_, te := e.be.MarkFindingStatus(ctx, MarkFindingStatusInput{
						DedupKeys: []string{s.dedupKey}, Verdict: &pendVerdict,
					})
					return te
				},
				toolNameSetTarget: func() *toolError {
					_, te := e.be.SetTarget(ctx, SetTargetInput{Target: "example.edu.cn"})
					return te
				},
				toolNameListTargets: func() *toolError {
					_, te := e.be.ListTargets(ctx, ListTargetsInput{})
					return te
				},
				toolNameGetContext: func() *toolError {
					tgt := "example.edu.cn"
					_, te := e.be.GetContext(ctx, GetContextInput{Target: &tgt})
					return te
				},
			}
			toolNames := append([]string(nil), allToolNames...)
			sort.Strings(toolNames)
			for _, name := range toolNames {
				admitted := p.profile != profileReadonly || readTools[name]
				t.Run(name, func(t *testing.T) {
					if visible[name] != admitted {
						t.Fatalf("profile=%s 工具 %s 可见=%v，期望 %v", p.name, name, visible[name], admitted)
					}
					if !admitted {
						// 协议强行调用未注册工具：unknown tool 协议错误。
						if _, err := e.callRaw(name, map[string]any{}); err == nil {
							t.Fatalf("profile=%s 协议调用未注册工具 %s 应被拒", p.name, name)
						} else {
							t.Logf("profile=%s %s protocol => PROTO_ERR %v", p.name, name, err)
						}
					}
					te := direct[name]()
					if admitted {
						if te != nil {
							t.Fatalf("profile=%s 直调 %s 应放行却 %s %v", p.name, name, te.Code, te.Details)
						}
						t.Logf("profile=%s %s direct => OK (tier=%s)", p.name, name, tierOf[name])
					} else {
						wantScope := "tool-tier:" + tierOf[name]
						if te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != wantScope {
							t.Fatalf("profile=%s 直调 %s 应 PERMISSION_DENIED(%s)，实际 %+v", p.name, name, wantScope, te)
						}
						t.Logf("profile=%s %s direct => PERMISSION_DENIED %s", p.name, name, wantScope)
					}
				})
			}
		})
	}
}

// --read-only 与 profile 组合：冲突拒绝、同向取更严、直调拒绝形态、
// profile 与 raw scope 正交（不授予也不禁止）。
func TestProbeToolsReadOnlyProfileCombos(t *testing.T) {
	// flag 层组合
	flagCases := []struct {
		label string
		args  []string
		ok    bool
	}{
		{"default", nil, true},
		{"readonly", []string{"--mcp-profile=readonly"}, true},
		{"standard+read-only", []string{"--mcp-profile=standard", "--read-only"}, true},
		{"readonly+read-only", []string{"--mcp-profile=readonly", "--read-only"}, true},
		{"full", []string{"--mcp-profile=full"}, true},
		{"full+read-only", []string{"--mcp-profile=full", "--read-only"}, false},
		{"read-only+full_reversed", []string{"--read-only", "--mcp-profile=full"}, false},
		{"profile_bogus", []string{"--mcp-profile=bogus"}, false},
		{"profile_uppercase", []string{"--mcp-profile=READONLY"}, false},
		{"profile_empty", []string{"--mcp-profile="}, false},
	}
	for _, c := range flagCases {
		t.Run("flags/"+c.label, func(t *testing.T) {
			opt, err := parseMCPFlags(c.args)
			t.Logf("flags %v => opt=%+v err=%v", c.args, opt, err)
			if c.ok && err != nil {
				t.Fatalf("parseMCPFlags(%v) 应成功: %v", c.args, err)
			}
			if !c.ok && err == nil {
				t.Fatalf("parseMCPFlags(%v) 应报错", c.args)
			}
		})
	}

	// Backend 构造层冲突/非法 profile 同样拒绝（绕过 flag 直构）。
	t.Run("backend/full+read-only_rejected", func(t *testing.T) {
		s := probeToolsNewSeeded(t, ScopeConfig{})
		for _, scopes := range []ScopeConfig{
			{Profile: profileFull, ReadOnly: true},
			{Profile: mcpProfile("bogus")},
			{Profile: mcpProfile("READONLY")},
		} {
			if _, err := NewBackend(BackendConfig{Service: s.env.svc, Audit: s.env.audit, Scopes: scopes}); err == nil {
				t.Fatalf("NewBackend(Scopes=%+v) 应报错", scopes)
			}
		}
	})

	// standard+--read-only：可见 8（get_evidence 保留），写工具直调
	// 按 task:ops 拒绝（tier 已放行，scope 层拒绝）。
	t.Run("standard+read-only", func(t *testing.T) {
		s := probeToolsNewSeeded(t, ScopeConfig{AllowRawEvidence: true, Profile: profileStandard, ReadOnly: true})
		e := s.env
		names := listToolNames(t, e)
		t.Logf("standard+read-only tools/list=%d %v", len(names), names)
		if len(names) != 10 {
			t.Fatalf("standard+--read-only tools/list = %d，期望 10", len(names))
		}
		for _, name := range []string{toolNameAnalyze, toolNameCancelTask, toolNameMarkFindingStatus} {
			if _, err := e.callRaw(name, map[string]any{}); err == nil {
				t.Fatalf("standard+--read-only 协议调用未注册工具 %s 应被拒", name)
			}
		}
		ctx := context.Background()
		pendVerdict := "pending"
		direct := map[string]func() *toolError{
			toolNameAnalyze: func() *toolError {
				_, te := e.be.Analyze(ctx, AnalyzeInput{Inputs: []InlineInput{{Path: "x.txt", Text: "hi"}}})
				return te
			},
			toolNameCancelTask: func() *toolError {
				_, te := e.be.CancelTask(ctx, CancelTaskInput{TaskID: s.taskID})
				return te
			},
			toolNameMarkFindingStatus: func() *toolError {
				_, te := e.be.MarkFindingStatus(ctx, MarkFindingStatusInput{
					DedupKeys: []string{s.dedupKey}, Verdict: &pendVerdict,
				})
				return te
			},
		}
		for name, call := range direct {
			te := call()
			if te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != scopeTaskOps {
				t.Fatalf("standard+--read-only 直调 %s 应 PERMISSION_DENIED(task:ops)，实际 %+v", name, te)
			}
			t.Logf("standard+read-only %s direct => PERMISSION_DENIED task:ops", name)
		}
		// get_evidence 在 --read-only 下仍注册，raw 已开时可读。
		probeToolsExpect(t, e, "get_evidence", "read-only_still_registered", map[string]any{"evidence_id": s.evidenceID}, "OK")
	})

	// readonly+--read-only：取更严，可见 7，直调先按 tier 拒绝。
	t.Run("readonly+read-only", func(t *testing.T) {
		s := probeToolsNewSeeded(t, ScopeConfig{Profile: profileReadonly, ReadOnly: true})
		names := listToolNames(t, s.env)
		t.Logf("readonly+read-only tools/list=%d %v", len(names), names)
		if len(names) != 9 {
			t.Fatalf("readonly+--read-only tools/list = %d，期望 9", len(names))
		}
		_, te := s.env.be.Analyze(context.Background(), AnalyzeInput{Inputs: []InlineInput{{Path: "x.txt", Text: "hi"}}})
		if te == nil || te.Details["required_scope"] != "tool-tier:sensitive" {
			t.Fatalf("readonly+--read-only 直调 analyze 应先按 tier 拒绝，实际 %+v", te)
		}
	})

	// 零值 profile 等价 standard。
	t.Run("zero_profile_is_standard", func(t *testing.T) {
		e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
		if got := len(listToolNames(t, e)); got != 14 {
			t.Fatalf("零值 profile tools/list = %d，期望 14", got)
		}
		eRO := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{ReadOnly: true}})
		if got := len(listToolNames(t, eRO)); got != 10 {
			t.Fatalf("零值 profile+--read-only tools/list = %d，期望 10", got)
		}
	})

	// profile 不授予 raw：full 无 raw 时明文仍拒；readonly 开 raw 时
	// read 工具 include_values 仍可返回原文（正交），但 get_evidence
	// 仍被 tier 挡住（raw 不救 sensitive 工具）。
	t.Run("profile_raw_orthogonal", func(t *testing.T) {
		sFull := probeToolsNewSeeded(t, ScopeConfig{Profile: profileFull})
		probeToolsExpect(t, sFull.env, "get_evidence", "full_no_raw", map[string]any{"evidence_id": sFull.evidenceID}, "ERR:PERMISSION_DENIED")
		probeToolsExpect(t, sFull.env, "list_findings", "full_no_raw_values", map[string]any{"include_values": true}, "ERR:PERMISSION_DENIED")

		sRO := probeToolsNewSeeded(t, ScopeConfig{
			AllowRawValues: true, AllowRawEvidence: true, Profile: profileReadonly,
		})
		out := sRO.env.callOK("list_findings", map[string]any{"task_id": sRO.taskID, "include_values": true})
		items := out["items"].([]any)
		if len(items) == 0 || items[0].(map[string]any)["value"] == nil {
			t.Fatalf("readonly+raw 时 list_findings include_values 应返回原文: %+v", out)
		}
		_, te := sRO.env.be.GetEvidence(context.Background(), GetEvidenceInput{EvidenceID: sRO.evidenceID})
		if te == nil || te.Details["required_scope"] != "tool-tier:sensitive" {
			t.Fatalf("readonly+raw 直调 get_evidence 仍应 tier 拒绝，实际 %+v", te)
		}
	})
}

// mark 双写原子性回归：verdict+report_status 组合调用报错时，
// verdict 不得已落库（调用方收到 INVALID_ARGUMENT 却改了状态）。
func TestProbeToolsMarkNoPartialWriteOnError(t *testing.T) {
	s := probeToolsNewSeeded(t, ScopeConfig{})
	e := s.env
	aiVerdict := func() string {
		out := e.callOK("list_finding_status", map[string]any{})
		for _, it := range out["items"].([]any) {
			m := it.(map[string]any)
			if m["dedup_key"] == s.dedupKey {
				return toStr(m["ai_verdict"]) + "/" + toStr(m["report_status"])
			}
		}
		t.Fatal("注册表行丢失")
		return ""
	}
	if got := aiVerdict(); got != "pending/none" {
		t.Fatalf("初始状态 = %s，期望 pending/none", got)
	}
	// 协议层：verdict 合法 + report 流转非法（none->submitted）。
	probeToolsExpect(t, e, "mark_finding_status", "verdict+invalid_transition",
		map[string]any{"dedup_keys": []string{s.dedupKey}, "verdict": "confirmed", "report_status": "submitted"},
		"ERR:INVALID_ARGUMENT")
	if got := aiVerdict(); got != "pending/none" {
		t.Fatalf("报错后状态被部分写入: %s，期望 pending/none", got)
	}
	// 协议层：verdict 合法 + ready 无 items。
	probeToolsExpect(t, e, "mark_finding_status", "verdict+ready_without_items",
		map[string]any{"dedup_keys": []string{s.dedupKey}, "verdict": "confirmed", "report_status": "ready"},
		"ERR:INVALID_ARGUMENT")
	if got := aiVerdict(); got != "pending/none" {
		t.Fatalf("报错后状态被部分写入: %s，期望 pending/none", got)
	}
	// Backend 直调：verdict 合法 + report_status 非法枚举（schema 挡不住直调）。
	conf, bad := "confirmed", "bogus"
	if _, te := e.be.MarkFindingStatus(context.Background(), MarkFindingStatusInput{
		DedupKeys: []string{s.dedupKey}, Verdict: &conf, ReportStatus: &bad,
	}); te == nil || te.Code != "INVALID_ARGUMENT" {
		t.Fatalf("直调 verdict+非法 report_status 应 INVALID_ARGUMENT，实际 %+v", te)
	}
	if got := aiVerdict(); got != "pending/none" {
		t.Fatalf("报错后状态被部分写入: %s，期望 pending/none", got)
	}
	// 正常组合仍可双写：verdict + report_status=none（同态幂等）。
	probeToolsExpect(t, e, "mark_finding_status", "verdict+report_none_ok",
		map[string]any{"dedup_keys": []string{s.dedupKey}, "verdict": "confirmed", "report_status": "none"}, "OK")
	if got := aiVerdict(); got != "confirmed/none" {
		t.Fatalf("正常双写后状态 = %s，期望 confirmed/none", got)
	}
}

// 权限拒绝审计归属回归：cancel_task 的 raw 拒绝不得记成 list_tasks，
// list_tasks 的 raw 拒绝必须有审计（D-08）。
func TestProbeToolsDenyAuditAttribution(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	probeToolsExpect(t, e, "cancel_task", "include_fail_reason_no_raw",
		map[string]any{"task_id": probeToolsMissingID, "include_fail_reason": true}, "ERR:PERMISSION_DENIED")
	probeToolsExpect(t, e, "list_tasks", "include_fail_reason_no_raw",
		map[string]any{"include_fail_reason": true}, "ERR:PERMISSION_DENIED")
	tools := map[string]int{}
	for _, line := range e.audit.Lines() {
		var rec struct {
			Tool     string `json:"tool"`
			Decision string `json:"decision"`
			Scope    string `json:"granted_scope"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("审计行不可解析: %s", line)
		}
		t.Logf("deny audit tool=%s scope=%s decision=%s", rec.Tool, rec.Scope, rec.Decision)
		if rec.Decision == "deny" {
			tools[rec.Tool]++
		}
	}
	if tools["cancel_task"] != 1 || tools["list_tasks"] != 1 {
		t.Fatalf("deny 审计归属 = %v，期望 cancel_task/list_tasks 各 1", tools)
	}
}
