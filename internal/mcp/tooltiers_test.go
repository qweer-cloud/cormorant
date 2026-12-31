package mcp

import (
	"context"
	"sort"
	"strings"
	"testing"
)

// 强制归类：枚举注册表断言等级合法、sensitive 理由非空一行。
// 新增工具未登记等级或未更新期望表，本测试变红。
func TestToolRegistryForcedClassification(t *testing.T) {
	if err := validateToolRegistry(toolRegistry); err != nil {
		t.Fatalf("toolRegistry 校验失败: %v", err)
	}
	want := map[string]toolTier{
		toolNameAnalyze:           tierSensitive,
		toolNameGetTaskStatus:     tierRead,
		toolNameCancelTask:        tierWrite,
		toolNameListTasks:         tierRead,
		toolNameListFindings:      tierRead,
		toolNameGetFinding:        tierRead,
		toolNameGetEvidence:       tierSensitive,
		toolNameListRules:         tierRead,
		toolNameListFindingStatus: tierRead,
		toolNameCheckReportGate:   tierRead,
		toolNameMarkFindingStatus: tierWrite,
		toolNameSetTarget:         tierWrite,
		toolNameListTargets:       tierRead,
		toolNameGetContext:        tierRead,
	}
	if len(toolRegistry) != len(want) {
		t.Fatalf("注册表工具数 = %d，期望 %d（新增工具须先登记等级并更新本表）", len(toolRegistry), len(want))
	}
	for _, reg := range toolRegistry {
		wt, ok := want[reg.Name]
		if !ok {
			t.Fatalf("注册表含未预期工具 %q（新增工具须在此显式归类）", reg.Name)
		}
		if reg.Tier != wt {
			t.Fatalf("工具 %s 等级 = %q，期望 %q", reg.Name, reg.Tier, wt)
		}
		if !reg.Tier.valid() {
			t.Fatalf("工具 %s 等级非法: %q", reg.Name, reg.Tier)
		}
		if reg.Tier == tierSensitive {
			if strings.TrimSpace(reg.SensitiveReason) == "" {
				t.Fatalf("sensitive 工具 %s 理由为空", reg.Name)
			}
			if strings.ContainsAny(reg.SensitiveReason, "\r\n") {
				t.Fatalf("sensitive 工具 %s 理由不是一行: %q", reg.Name, reg.SensitiveReason)
			}
		}
	}
}

// 假注册表证明漏归类会被 validateToolRegistry 拒绝。
func TestValidateToolRegistryRejectsUnclassified(t *testing.T) {
	cases := []struct {
		name string
		reg  []toolRegistration
	}{
		{"empty_registry", nil},
		{"unclassified_empty_tier", []toolRegistration{{Name: "new_tool"}}},
		{"invalid_tier", []toolRegistration{{Name: "new_tool", Tier: "admin"}}},
		{"sensitive_without_reason", []toolRegistration{{Name: "new_tool", Tier: tierSensitive}}},
		{"sensitive_blank_reason", []toolRegistration{{Name: "new_tool", Tier: tierSensitive, SensitiveReason: "  "}}},
		{"sensitive_multiline_reason", []toolRegistration{{Name: "new_tool", Tier: tierSensitive, SensitiveReason: "第一行\n第二行"}}},
		{"duplicate_name", []toolRegistration{{Name: "dup", Tier: tierRead}, {Name: "dup", Tier: tierWrite}}},
		{"empty_name", []toolRegistration{{Name: "", Tier: tierRead}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateToolRegistry(tc.reg); err == nil {
				t.Fatalf("validateToolRegistry(%+v) 应报错却通过", tc.reg)
			}
		})
	}
	ok := []toolRegistration{
		{Name: "a", Tier: tierRead},
		{Name: "b", Tier: tierWrite},
		{Name: "c", Tier: tierSensitive, SensitiveReason: "返回原始秘密"},
	}
	if err := validateToolRegistry(ok); err != nil {
		t.Fatalf("合法假注册表应通过: %v", err)
	}
}

func TestMCPProfileParsingAndAdmission(t *testing.T) {
	for _, s := range []string{"readonly", "standard", "full"} {
		p, err := parseMCPProfile(s)
		if err != nil || string(p) != s {
			t.Fatalf("parseMCPProfile(%q) = %q, %v", s, p, err)
		}
	}
	for _, s := range []string{"", "READONLY", "ReadOnly", " readonly", "readonly ", "all", "read-only", "none"} {
		if _, err := parseMCPProfile(s); err == nil {
			t.Fatalf("parseMCPProfile(%q) 应报错（非法值启动拒绝）", s)
		}
	}
	// 准入矩阵：readonly 只放 read，standard/full 全放，非法值不放行。
	matrix := []struct {
		profile mcpProfile
		tier    toolTier
		want    bool
	}{
		{profileReadonly, tierRead, true},
		{profileReadonly, tierWrite, false},
		{profileReadonly, tierSensitive, false},
		{profileStandard, tierRead, true},
		{profileStandard, tierWrite, true},
		{profileStandard, tierSensitive, true},
		{profileFull, tierRead, true},
		{profileFull, tierWrite, true},
		{profileFull, tierSensitive, true},
		{"", tierSensitive, true},
		{"bogus", tierRead, false},
		{profileFull, toolTier(""), false},
		{profileFull, toolTier("admin"), false},
	}
	for _, tc := range matrix {
		if got := tc.profile.admits(tc.tier); got != tc.want {
			t.Fatalf("profile %q admits tier %q = %v，期望 %v", tc.profile, tc.tier, got, tc.want)
		}
	}
}

func TestParseMCPFlagsProfile(t *testing.T) {
	opt, err := parseMCPFlags(nil)
	if err != nil || opt.profile != profileStandard {
		t.Fatalf("默认 profile 应为 standard: %+v err=%v", opt, err)
	}
	opt, err = parseMCPFlags([]string{"--mcp-profile=readonly"})
	if err != nil || opt.profile != profileReadonly {
		t.Fatalf("--mcp-profile=readonly 解析失败: %+v err=%v", opt, err)
	}
	opt, err = parseMCPFlags([]string{"--mcp-profile", "full"})
	if err != nil || opt.profile != profileFull {
		t.Fatalf("--mcp-profile full 解析失败: %+v err=%v", opt, err)
	}
	if _, err := parseMCPFlags([]string{"--mcp-profile=bogus"}); err == nil {
		t.Fatal("--mcp-profile=bogus 应启动报错")
	}
	if _, err := parseMCPFlags([]string{"--mcp-profile="}); err == nil {
		t.Fatal("--mcp-profile=（空值）应启动报错")
	}
	// full 与 --read-only 冲突：明确报错。
	if _, err := parseMCPFlags([]string{"--mcp-profile=full", "--read-only"}); err == nil {
		t.Fatal("--mcp-profile=full + --read-only 应冲突报错")
	}
	// readonly 与 --read-only 同向：取更严（readonly），不报错。
	opt, err = parseMCPFlags([]string{"--mcp-profile=readonly", "--read-only"})
	if err != nil || opt.profile != profileReadonly || !opt.readOnly {
		t.Fatalf("readonly + --read-only 应取更严且不报错: %+v err=%v", opt, err)
	}
	// standard 与 --read-only：既有语义不变。
	opt, err = parseMCPFlags([]string{"--mcp-profile=standard", "--read-only"})
	if err != nil || opt.profile != profileStandard || !opt.readOnly {
		t.Fatalf("standard + --read-only 解析失败: %+v err=%v", opt, err)
	}
}

func listToolNames(t *testing.T, e *mcpTestEnv) []string {
	t.Helper()
	res, err := e.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

func assertToolNames(t *testing.T, e *mcpTestEnv, want []string) {
	t.Helper()
	got := listToolNames(t, e)
	sortedWant := append([]string(nil), want...)
	sort.Strings(sortedWant)
	if len(got) != len(sortedWant) {
		t.Fatalf("tools/list = %v，期望 %v", got, sortedWant)
	}
	for i := range got {
		if got[i] != sortedWant[i] {
			t.Fatalf("tools/list = %v，期望 %v", got, sortedWant)
		}
	}
}

var allToolNames = []string{
	toolNameAnalyze, toolNameCancelTask, toolNameGetEvidence, toolNameGetFinding,
	toolNameGetTaskStatus, toolNameListFindings, toolNameListRules, toolNameListTasks,
	toolNameListFindingStatus, toolNameCheckReportGate, toolNameMarkFindingStatus,
	toolNameSetTarget, toolNameListTargets, toolNameGetContext,
}

var readToolNames = []string{
	toolNameGetFinding, toolNameGetTaskStatus, toolNameListFindings,
	toolNameListRules, toolNameListTasks, toolNameListFindingStatus,
	toolNameCheckReportGate, toolNameListTargets, toolNameGetContext,
}

// readonly：只暴露 read 工具，write/sensitive 不可见且调用被拒，
// profile 不授予 raw scope。
func TestMCPProfileReadonlyExposureAndDispatch(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileReadonly}})
	assertToolNames(t, e, readToolNames)

	for _, name := range []string{toolNameAnalyze, toolNameCancelTask, toolNameGetEvidence, toolNameMarkFindingStatus} {
		if _, err := e.callRaw(name, map[string]any{}); err == nil {
			t.Fatalf("readonly 下协议调用未注册工具 %s 应被拒", name)
		}
		if e.be.toolVisible(name) {
			t.Fatalf("readonly 下 %s 不应可见", name)
		}
	}
	// 绕过 tools/list 直调 Backend：分发前按规范名查等级拒绝。
	if _, te := e.be.Analyze(context.Background(), AnalyzeInput{Inputs: []InlineInput{{Path: "a.js", Text: "var x=1;"}}}); te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != "tool-tier:sensitive" {
		t.Fatalf("readonly 直调 Analyze 应 PERMISSION_DENIED(tool-tier:sensitive): %+v", te)
	}
	if _, te := e.be.CancelTask(context.Background(), CancelTaskInput{TaskID: "01JANYTASKID000000000000"}); te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != "tool-tier:write" {
		t.Fatalf("readonly 直调 CancelTask 应 PERMISSION_DENIED(tool-tier:write): %+v", te)
	}
	if _, te := e.be.GetEvidence(context.Background(), GetEvidenceInput{EvidenceID: "01JANYEVIDENCEID00000000"}); te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != "tool-tier:sensitive" {
		t.Fatalf("readonly 直调 GetEvidence 应 PERMISSION_DENIED(tool-tier:sensitive): %+v", te)
	}
	// 内部别名/大小写变体查不到登记，fail-closed，不绕过门禁。
	for _, alias := range []string{"Analyze", "analyze ", "get-evidence", "unknown_tool"} {
		if te := e.be.requireToolTier(context.Background(), alias); te == nil || te.Code != "PERMISSION_DENIED" {
			t.Fatalf("别名 %q 应被分发门禁拒绝: %+v", alias, te)
		}
		if e.be.toolVisible(alias) {
			t.Fatalf("别名 %q 不应可见", alias)
		}
	}
	// read 工具照常可用。
	e.callOK(toolNameListRules, map[string]any{})
	e.callOK(toolNameListTasks, map[string]any{})
	// profile 不授予 raw scope：未开 --allow-raw-values 时
	// include_values 仍按 raw:findings 拒绝。
	env := e.mustErrCode(toolNameListFindings, map[string]any{"include_values": true}, "PERMISSION_DENIED")
	if env.Details["required_scope"] != scopeRawFindings {
		t.Fatalf("readonly 下 include_values 应仍需 raw:findings: %+v", env.Details)
	}
}

// standard/full 全量工具；与 --read-only 叠加时写工具不注册。
func TestMCPProfileStandardFullAndReadOnlyCompat(t *testing.T) {
	eStd := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileStandard}})
	assertToolNames(t, eStd, allToolNames)

	eFull := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileFull}})
	assertToolNames(t, eFull, allToolNames)

	eStdRO := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileStandard, ReadOnly: true}})
	assertToolNames(t, eStdRO, []string{
		toolNameGetEvidence, toolNameGetFinding, toolNameGetTaskStatus,
		toolNameListFindings, toolNameListRules, toolNameListTasks,
		toolNameListFindingStatus, toolNameCheckReportGate,
		toolNameListTargets, toolNameGetContext,
	})

	eReadonlyRO := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileReadonly, ReadOnly: true}})
	assertToolNames(t, eReadonlyRO, readToolNames)

	// 零值 ScopeConfig（未设 Profile）等价 standard 全量暴露。
	eZero := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	assertToolNames(t, eZero, allToolNames)
}

// 非法 profile 与 full+--read-only 冲突在构造 Backend 时拒绝。
func TestNewBackendRejectsBadProfile(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	for _, scopes := range []ScopeConfig{
		{Profile: mcpProfile("bogus")},
		{Profile: profileFull, ReadOnly: true},
	} {
		if _, err := NewBackend(BackendConfig{Service: e.svc, Audit: e.audit, Scopes: scopes}); err == nil {
			t.Fatalf("NewBackend(Scopes=%+v) 应报错", scopes)
		}
	}
}
