package mcp

// 协议层原始帧探针（分工 A）：绕过 RunStdio/RunMain 的非 Windows 门禁，
// 但使用与生产相同的 NewServer/Backend 与 frame guard（runGuardedServer，
// 入站单行限长 32MiB），经管道发送原始 JSON-RPC 帧，在 Linux 上模拟
// stdio 协议层行为。断言钉住 frame guard 契约：畸形/超大帧回明确
// JSON-RPC 错误帧后会话存活、initialize/setLevel 类型错回 -32602、
// tools/call schema 校验失败回 INVALID_ARGUMENT 错误信封。SDK 升级后
// 若行为变化，本文件变红即提示重新评估，而不是静默漂移。

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type probeConn struct {
	t         *testing.T
	inW       *io.PipeWriter
	lines     chan string
	done      chan error
	cancel    context.CancelFunc
	closeOnce sync.Once
	runErr    error
}

func probeStart(t *testing.T, be *Backend) *probeConn {
	t.Helper()
	return probeStartLimit(t, be, maxStdioFrameBytes)
}

// probeStartLimit 以指定单行限长启动（小限长便于边界/超大聚焦测试）。
func probeStartLimit(t *testing.T, be *Backend, limit int) *probeConn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := NewServer(be)
	done := make(chan error, 1)
	go func() {
		done <- runGuardedServerLimit(ctx, srv, inR, outW, limit)
	}()
	lines := make(chan string, 256)
	go func() {
		br := bufio.NewReaderSize(outR, 64<<10)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				lines <- strings.TrimRight(line, "\r\n")
			}
			if err != nil {
				close(lines)
				return
			}
		}
	}()
	pc := &probeConn{t: t, inW: inW, lines: lines, done: done, cancel: cancel}
	t.Cleanup(pc.close)
	return pc
}

func (p *probeConn) close() {
	p.closeOnce.Do(func() {
		_ = p.inW.Close()
		p.cancel()
		select {
		case p.runErr = <-p.done:
		case <-time.After(3 * time.Second):
			p.runErr = fmt.Errorf("server Run 3s 内未返回")
		}
	})
}

func (p *probeConn) sendErr(raw string) error {
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(p.inW, raw+"\n")
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		return fmt.Errorf("send timeout")
	}
}

func (p *probeConn) send(raw string) {
	p.t.Helper()
	if err := p.sendErr(raw); err != nil {
		p.t.Fatalf("probe send 失败: %v (raw=%.120q)", err, raw)
	}
}

func (p *probeConn) recv(timeout time.Duration) (string, bool) {
	select {
	case line, ok := <-p.lines:
		if !ok {
			return "", false
		}
		return line, true
	case <-time.After(timeout):
		return "", false
	}
}

func (p *probeConn) mustRecv(timeout time.Duration) string {
	p.t.Helper()
	line, ok := p.recv(timeout)
	if !ok {
		p.t.Fatalf("probe recv 超时/连接关闭（%v 内无响应帧）", timeout)
	}
	return line
}

type probeResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

func (p *probeConn) rpc(raw string) probeResp {
	p.t.Helper()
	p.send(raw)
	line := p.mustRecv(5 * time.Second)
	var r probeResp
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		p.t.Fatalf("响应帧不是合法 JSON-RPC: %v (%.200q)", err, line)
	}
	if r.JSONRPC != "2.0" {
		p.t.Fatalf("响应 jsonrpc=%q，期望 2.0 (%.200q)", r.JSONRPC, line)
	}
	return r
}

func probeInitFrame(version string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"probe","version":"0.1"}}}`, version)
}

func (p *probeConn) initOK(version string) probeResp {
	p.t.Helper()
	r := p.rpc(probeInitFrame(version))
	if r.Error != nil {
		p.t.Fatalf("initialize %q 返回错误: %+v", version, r.Error)
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return r
}

func probeBackend(t *testing.T) *Backend {
	t.Helper()
	return newMCPTestEnv(t, mcpTestEnvOpts{}).be
}

func TestProbeProtocolInitializeNegotiation(t *testing.T) {
	be := probeBackend(t)

	// 支持的 legacy 版本原样协商；2026-07-28 经 initialize 封顶 2025-11-25
	// （新版走 server/discover）；旧/未来/空/垃圾版本一律回落 2025-11-25 而非报错。
	cases := []struct{ req, want string }{
		{"2024-11-05", "2024-11-05"},
		{"2025-03-26", "2025-03-26"},
		{"2025-06-18", "2025-06-18"},
		{"2025-11-25", "2025-11-25"},
		{"2026-07-28", "2025-11-25"},
		{"2023-01-01", "2025-11-25"},
		{"2099-01-01", "2025-11-25"},
		{"", "2025-11-25"},
		{"garbage", "2025-11-25"},
	}
	for _, tc := range cases {
		pc := probeStart(t, be)
		r := pc.rpc(probeInitFrame(tc.req))
		if r.Error != nil {
			t.Fatalf("initialize %q 应成功协商，却报错 %+v", tc.req, r.Error)
		}
		var res struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
			Capabilities struct {
				Tools struct {
					ListChanged bool `json:"listChanged"`
				} `json:"tools"`
				Logging *struct{} `json:"logging"`
			} `json:"capabilities"`
			Instructions string `json:"instructions"`
		}
		if err := json.Unmarshal(r.Result, &res); err != nil {
			t.Fatalf("initialize result 解析失败: %v", err)
		}
		if res.ProtocolVersion != tc.want {
			t.Fatalf("initialize req=%q 协商=%q，期望 %q", tc.req, res.ProtocolVersion, tc.want)
		}
		if res.ServerInfo.Name != "cormorant-mcp" || res.ServerInfo.Version == "" {
			t.Fatalf("serverInfo 不符: %+v", res.ServerInfo)
		}
		if !res.Capabilities.Tools.ListChanged || res.Capabilities.Logging == nil {
			t.Fatalf("capabilities 应含 tools.listChanged 与 logging: %s", r.Result)
		}
		if !strings.Contains(res.Instructions, "2024-11-05") || !strings.Contains(res.Instructions, "2026-07-28") {
			t.Fatalf("instructions 未声明支持版本范围: %q", res.Instructions)
		}
		pc.close()
	}

	// 缺字段：缺 protocolVersion / 缺 clientInfo 仍协商成功；缺 params 报 -32600；
	// 字段类型错由 frame guard 回 -32602 并保留 id（SDK 原回 code 0 且回显 params）。
	missing := []struct {
		name    string
		raw     string
		wantErr int // 0 表示成功
	}{
		{"no-protocolVersion", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"p","version":"1"}}}`, 0},
		{"no-clientInfo", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, 0},
		{"no-params", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, -32600},
		{"protocolVersion-number", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":20251125,"capabilities":{},"clientInfo":{"name":"p","version":"1"}}}`, -32602},
		{"clientInfo-name-number", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":123,"version":"1"}}}`, -32602},
	}
	for _, tc := range missing {
		pc := probeStart(t, be)
		r := pc.rpc(tc.raw)
		switch {
		case tc.wantErr == 0 && r.Error != nil:
			t.Fatalf("%s 应成功，却报错 %+v", tc.name, r.Error)
		case tc.wantErr != 0 && (r.Error == nil || r.Error.Code != tc.wantErr):
			t.Fatalf("%s 期望错误码 %d，实际 %+v", tc.name, tc.wantErr, r.Error)
		case tc.wantErr != 0 && string(r.ID) != "1":
			t.Fatalf("%s 错误帧应保留 id=1，实际 %s", tc.name, r.ID)
		}
		pc.close()
	}

	// initialize 前：tools/list、tools/call 报 -32600；ping 允许。
	for _, tc := range []struct {
		raw     string
		wantErr int
	}{
		{`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`, -32600},
		{`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_rules","arguments":{}}}`, -32600},
		{`{"jsonrpc":"2.0","id":9,"method":"ping"}`, 0},
	} {
		pc := probeStart(t, be)
		r := pc.rpc(tc.raw)
		if tc.wantErr == 0 && r.Error != nil {
			t.Fatalf("pre-init %s 应成功，却报错 %+v", tc.raw, r.Error)
		}
		if tc.wantErr != 0 && (r.Error == nil || r.Error.Code != tc.wantErr) {
			t.Fatalf("pre-init %s 期望 %d，实际 %+v", tc.raw, tc.wantErr, r.Error)
		}
		pc.close()
	}

	// 重复 initialize（initialized 通知前后）均报 -32603，会话仍可用。
	pc := probeStart(t, be)
	_ = pc.rpc(probeInitFrame("2025-11-25"))
	r := pc.rpc(probeInitFrame("2024-11-05"))
	if r.Error == nil || r.Error.Code != -32603 {
		t.Fatalf("重复 initialize 期望 -32603，实际 %+v", r.Error)
	}
	pc.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	r = pc.rpc(`{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	if r.Error != nil {
		t.Fatalf("重复 initialize 后 ping 应仍可用: %+v", r.Error)
	}
	pc.close()

	// 2026-07-28：server/discover 声明全部版本，无状态 tools/list/tools/call 可用，ping 已移除。
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"probe","version":"0.1"}}`
	pc2 := probeStart(t, be)
	r = pc2.rpc(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + meta + `}}`)
	if r.Error != nil {
		t.Fatalf("server/discover 报错: %+v", r.Error)
	}
	var disc struct {
		SupportedVersions []string `json:"supportedVersions"`
	}
	_ = json.Unmarshal(r.Result, &disc)
	wantVersions := []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}
	if fmt.Sprint(disc.SupportedVersions) != fmt.Sprint(wantVersions) {
		t.Fatalf("discover supportedVersions=%v，期望 %v", disc.SupportedVersions, wantVersions)
	}
	r = pc2.rpc(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + meta + `}}`)
	if r.Error != nil || !strings.Contains(string(r.Result), `"analyze"`) {
		t.Fatalf("2026 tools/list 不可用: err=%+v", r.Error)
	}
	r = pc2.rpc(`{"jsonrpc":"2.0","id":3,"method":"ping","params":{` + meta + `}}`)
	if r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("2026 ping 应 -32601（已移除），实际 %+v", r.Error)
	}
	pc2.close()
}

func TestProbeProtocolToolsListSchemas(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")
	pc.send(`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`)
	line := pc.mustRecv(5 * time.Second)
	t.Logf("tools/list frame bytes=%d", len(line))
	var resp struct {
		Result struct {
			Tools []struct {
				Name         string          `json:"name"`
				Title        string          `json:"title"`
				Description  string          `json:"description"`
				InputSchema  json.RawMessage `json:"inputSchema"`
				OutputSchema json.RawMessage `json:"outputSchema"`
				Annotations  map[string]any  `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("tools/list 解析失败: %v", err)
	}
	tools := resp.Result.Tools
	wantNames := []string{"analyze", "cancel_task", "check_report_gate", "get_context", "get_evidence", "get_finding",
		"get_task_status", "list_finding_status", "list_findings", "list_rules", "list_targets", "list_tasks", "mark_finding_status", "set_target"}
	if len(tools) != len(wantNames) {
		t.Fatalf("tools/list 数量=%d，期望 14", len(tools))
	}
	gotNames := make([]string, 0, len(tools))
	for _, tool := range tools {
		gotNames = append(gotNames, tool.Name)
	}
	if !sort.IsSorted(sort.StringSlice(gotNames)) || fmt.Sprint(gotNames) != fmt.Sprint(wantNames) {
		t.Fatalf("tools/list 名称/顺序不符: %v", gotNames)
	}

	checkSchema := func(toolName, kind string, raw json.RawMessage) map[string]any {
		t.Helper()
		if len(raw) == 0 {
			t.Fatalf("%s %s 缺失", toolName, kind)
		}
		var s map[string]any
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s %s 不是合法 JSON: %v", toolName, kind, err)
		}
		if s["type"] != "object" {
			t.Fatalf("%s %s type=%v，期望 object", toolName, kind, s["type"])
		}
		props, _ := s["properties"].(map[string]any)
		if props == nil {
			t.Fatalf("%s %s 缺 properties 对象", toolName, kind)
		}
		for _, reqAny := range asSlice(s["required"]) {
			req, _ := reqAny.(string)
			if req == "" {
				t.Fatalf("%s %s required 含非字符串: %v", toolName, kind, s["required"])
			}
			if _, ok := props[req]; !ok {
				t.Fatalf("%s %s required %q 不在 properties 中", toolName, kind, req)
			}
		}
		return s
	}

	for _, tool := range tools {
		if tool.Title == "" || len(tool.Description) < 100 {
			t.Fatalf("%s title/description 过短: title=%q descBytes=%d", tool.Name, tool.Title, len(tool.Description))
		}
		if !strings.Contains(tool.Description, "【错误处理】") {
			t.Fatalf("%s description 缺错误信封解析说明", tool.Name)
		}
		if len(tool.Annotations) == 0 {
			t.Fatalf("%s annotations 缺失", tool.Name)
		}
		inS := checkSchema(tool.Name, "inputSchema", tool.InputSchema)
		outS := checkSchema(tool.Name, "outputSchema", tool.OutputSchema)
		if inS["additionalProperties"] != false {
			t.Fatalf("%s inputSchema additionalProperties=%v，期望 false", tool.Name, inS["additionalProperties"])
		}
		if len(asSlice(outS["required"])) == 0 {
			t.Fatalf("%s outputSchema required 为空", tool.Name)
		}
		// 每个顶层入参属性必须声明 type（或组合关键字），否则客户端无法校验/生成表单。
		inProps, _ := inS["properties"].(map[string]any)
		for prop, specAny := range inProps {
			spec, _ := specAny.(map[string]any)
			if spec == nil {
				t.Fatalf("%s inputSchema.%s 不是对象", tool.Name, prop)
			}
			if _, ok := spec["type"]; !ok {
				if _, ok := spec["anyOf"]; !ok {
					if _, ok := spec["enum"]; !ok {
						t.Fatalf("%s inputSchema.%s 缺 type/anyOf/enum: %v", tool.Name, prop, spec)
					}
				}
			}
		}
		t.Logf("tool %-20s descBytes=%d inProps=%d inRequired=%v outProps=%d outRequired=%d",
			tool.Name, len(tool.Description), len(inProps), inS["required"],
			len(outS["properties"].(map[string]any)), len(asSlice(outS["required"])))
	}
	// analyze 无顶层 required，靠 anyOf(paths|inputs) 约束——钉住该形态。
	for _, tool := range tools {
		if tool.Name == "analyze" {
			var s map[string]any
			_ = json.Unmarshal(tool.InputSchema, &s)
			if len(asSlice(s["anyOf"])) != 2 {
				t.Fatalf("analyze inputSchema anyOf 应为 paths/inputs 两分支: %v", s["anyOf"])
			}
		}
		if tool.Name == "list_rules" {
			var s map[string]any
			_ = json.Unmarshal(tool.InputSchema, &s)
			if props, _ := s["properties"].(map[string]any); len(props) != 0 {
				t.Fatalf("list_rules inputSchema properties 应为空对象: %v", props)
			}
		}
	}
	pc.close()
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func TestProbeProtocolErrorsAndCallArgs(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	// 协议级错误：未知方法 -32601、未知工具/缺 name -32602、缺 params -32600。
	protoErrs := []struct {
		name string
		raw  string
		code int
	}{
		{"unknown-method", `{"jsonrpc":"2.0","id":11,"method":"no/such"}`, -32601},
		{"unknown-tool", `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`, -32602},
		{"call-missing-name", `{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"arguments":{}}}`, -32602},
		{"call-name-number", `{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":42,"arguments":{}}}`, -32602},
		{"call-no-params", `{"jsonrpc":"2.0","id":22,"method":"tools/call"}`, -32600},
		{"tools-list-bogus-cursor", `{"jsonrpc":"2.0","id":82,"method":"tools/list","params":{"cursor":"bogus"}}`, -32602},
		{"roots-list", `{"jsonrpc":"2.0","id":84,"method":"roots/list"}`, -32601},
	}
	for _, tc := range protoErrs {
		r := pc.rpc(tc.raw)
		if r.Error == nil || r.Error.Code != tc.code {
			t.Fatalf("%s 期望协议错误 %d，实际 err=%+v result=%.120s", tc.name, tc.code, r.Error, r.Result)
		}
	}

	// arguments 类型错/字段错：isError=true 错误信封 code=INVALID_ARGUMENT
	// （frame guard 改写 SDK validating 文本；非协议错误）。
	isErrCalls := []struct{ name, raw string }{
		{"args-string", `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"list_rules","arguments":"hi"}}`},
		{"args-array", `{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"list_rules","arguments":[]}}`},
		{"args-number", `{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"list_rules","arguments":7}}`},
		{"args-field-wrong-type", `{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"list_tasks","arguments":{"limit":"abc"}}}`},
		{"args-unknown-field", `{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"list_rules","arguments":{"bogus":1}}}`},
		{"args-missing-required", `{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"get_task_status","arguments":{}}}`},
		{"args-analyze-empty", `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"analyze","arguments":{}}}`},
	}
	for _, tc := range isErrCalls {
		r := pc.rpc(tc.raw)
		if r.Error != nil {
			t.Fatalf("%s 不应是协议错误: %+v", tc.name, r.Error)
		}
		var res struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		_ = json.Unmarshal(r.Result, &res)
		if !res.IsError || len(res.Content) == 0 {
			t.Fatalf("%s 期望 isError 信封，实际 %.250s", tc.name, r.Result)
		}
		var env struct {
			Error struct {
				Code      string         `json:"code"`
				Retryable bool           `json:"retryable"`
				Details   map[string]any `json:"details"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(res.Content[0].Text), &env); err != nil ||
			env.Error.Code != "INVALID_ARGUMENT" || env.Error.Retryable ||
			env.Error.Details["reason"] != "schema_validation" {
			t.Fatalf("%s 期望 INVALID_ARGUMENT/schema_validation 信封，实际 %.250s", tc.name, r.Result)
		}
		if strings.Contains(res.Content[0].Text, "validating") {
			t.Fatalf("%s 信封不应残留 SDK validating 文本: %.250s", tc.name, r.Result)
		}
	}

	// arguments null / 省略：无必填工具正常执行。
	for _, raw := range []string{
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"list_rules","arguments":null}}`,
		`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"list_rules"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":14,"method":"ping","params":{"x":1}}`,
		`{"jsonrpc":"2.0","id":25,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":26,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":80,"method":"logging/setLevel","params":{"level":"debug"}}`,
	} {
		r := pc.rpc(raw)
		if r.Error != nil {
			t.Fatalf("%s 应成功，报错 %+v", raw, r.Error)
		}
		if strings.Contains(raw, "resources/list") && !strings.Contains(string(r.Result), `"resources":[]`) {
			t.Fatalf("resources/list 应为空数组: %s", r.Result)
		}
		if strings.Contains(raw, "prompts/list") && !strings.Contains(string(r.Result), `"prompts":[]`) {
			t.Fatalf("prompts/list 应为空数组: %s", r.Result)
		}
	}
	pc.close()
}

func TestProbeProtocolNotificationsNoResponse(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	taskCount := func(id int) int {
		r := pc.rpc(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`, id))
		var res struct {
			StructuredContent struct {
				TotalMatching int `json:"total_matching"`
			} `json:"structuredContent"`
		}
		_ = json.Unmarshal(r.Result, &res)
		return res.StructuredContent.TotalMatching
	}
	before := taskCount(1)

	// 未知通知、cancelled 未知 id、id:null ping、通知形式 tools/call（含写工具）
	// 均无响应帧；且通知形式 analyze 不得被执行（不建任务）。
	for _, raw := range []string{
		`{"jsonrpc":"2.0","method":"notifications/unknown_thing","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999,"reason":"x"}}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"analyze","arguments":{"inputs":[{"path":"n.js","text":"password=\"NotifSecret123!\""}],"wait":true}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"analyze","arguments":{"inputs":[{"path":"n2.js","text":"password=\"NotifSecret456!\""}],"wait":true}}}`,
	} {
		pc.send(raw)
	}
	// 随后 ping 的响应必须是下一帧（证明通知无响应、顺序未被污染）。
	r := pc.rpc(`{"jsonrpc":"2.0","id":30,"method":"ping"}`)
	if string(r.ID) != "30" || r.Error != nil {
		t.Fatalf("通知后首帧应为 ping id=30，实际 id=%s err=%+v", r.ID, r.Error)
	}
	if extra, ok := pc.recv(400 * time.Millisecond); ok {
		t.Fatalf("通知产生了多余响应帧: %.200q", extra)
	}
	time.Sleep(300 * time.Millisecond)
	if after := taskCount(2); after != before {
		t.Fatalf("通知形式 analyze 被执行了：任务数 %d -> %d", before, after)
	}
	pc.close()
}

func TestProbeProtocolConcurrencyIDMatching(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	const N = 50
	for i := 0; i < N; i++ {
		id := 1000 + i
		switch i % 3 {
		case 0:
			pc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, id))
		case 1:
			pc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, id))
		default:
			pc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_rules","arguments":{}}}`, id))
		}
	}
	seen := map[int]bool{}
	for i := 0; i < N; i++ {
		line := pc.mustRecv(10 * time.Second)
		var r probeResp
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("并发响应解析失败: %v", err)
		}
		var id int
		if err := json.Unmarshal(r.ID, &id); err != nil {
			t.Fatalf("并发响应 id 非整数: %s", r.ID)
		}
		if r.Error != nil {
			t.Fatalf("并发 id=%d 报错 %+v", id, r.Error)
		}
		if seen[id] {
			t.Fatalf("并发响应 id %d 重复", id)
		}
		seen[id] = true
	}
	for i := 0; i < N; i++ {
		if !seen[1000+i] {
			t.Fatalf("并发响应缺 id %d（收到 %d/%d）", 1000+i, len(seen), N)
		}
	}

	// id 形态：字符串、大整数（>2^53 精确回显）、0、负数均原样匹配；
	// 重复 id 两请求各得一响应（客户端自负匹配歧义，服务端不拒绝）。
	for _, tc := range []struct{ raw, wantID string }{
		{`{"jsonrpc":"2.0","id":"str-id","method":"ping"}`, `"str-id"`},
		{`{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}`, `9007199254740993`},
		{`{"jsonrpc":"2.0","id":0,"method":"ping"}`, `0`},
		{`{"jsonrpc":"2.0","id":-5,"method":"ping"}`, `-5`},
	} {
		r := pc.rpc(tc.raw)
		if string(r.ID) != tc.wantID || r.Error != nil {
			t.Fatalf("%s 响应 id=%s err=%+v，期望 id=%s", tc.raw, r.ID, r.Error, tc.wantID)
		}
	}
	pc.send(`{"jsonrpc":"2.0","id":2000,"method":"ping"}`)
	pc.send(`{"jsonrpc":"2.0","id":2000,"method":"ping"}`)
	for i := 0; i < 2; i++ {
		line := pc.mustRecv(3 * time.Second)
		if !strings.Contains(line, `"id":2000`) {
			t.Fatalf("重复 id 第 %d 个响应不符: %.150q", i, line)
		}
	}
	pc.close()
}

func TestProbeProtocolMalformedFrames(t *testing.T) {
	be := probeBackend(t)

	// 畸形帧：frame guard 回明确错误帧后会话存活（SDK 原设计为断连）。
	// 非法 JSON 回 -32700 id=null；合法 JSON 但信封不合法回 -32600，
	// id 合法时保留、id 本身不合法时为 null。
	guarded := []struct {
		name, raw, wantID string
		wantCode          int
	}{
		{"not-json", `not json at all`, "null", -32700},
		{"truncated", `{`, "null", -32700},
		{"trailing-data", `{"jsonrpc":"2.0","id":44,"method":"ping"} {"x":1}`, "null", -32700},
		{"empty-array", `[]`, "null", -32600},
		{"number", `123`, "null", -32600},
		{"string", `"hello"`, "null", -32600},
		{"null", `null`, "null", -32600},
		{"jsonrpc-1.0", `{"jsonrpc":"1.0","id":45,"method":"ping"}`, "45", -32600},
		{"missing-jsonrpc", `{"id":46,"method":"ping"}`, "46", -32600},
		{"method-number", `{"jsonrpc":"2.0","id":48,"method":123}`, "48", -32600},
		{"id-bool", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, "null", -32600},
		{"id-object", `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`, "null", -32600},
	}
	for _, tc := range guarded {
		pc := probeStart(t, be)
		pc.initOK("2025-11-25")
		r := pc.rpc(tc.raw)
		if r.Error == nil || r.Error.Code != tc.wantCode || string(r.ID) != tc.wantID {
			t.Fatalf("%s 期望错误 %d id=%s，实际 id=%s err=%+v", tc.name, tc.wantCode, tc.wantID, r.ID, r.Error)
		}
		r = pc.rpc(`{"jsonrpc":"2.0","id":99,"method":"ping"}`)
		if r.Error != nil || string(r.ID) != "99" {
			t.Fatalf("%s 后会话应存活: id=%s err=%+v", tc.name, r.ID, r.Error)
		}
		pc.close()
	}

	// 非空 batch 交 SDK：2025-11-25 已不支持 batching，仍断连（残余限制，
	// guard 不抢答以保留旧协议 batch 语义）。
	pcb := probeStart(t, be)
	pcb.initOK("2025-11-25")
	_ = pcb.sendErr(`[{"jsonrpc":"2.0","id":50,"method":"ping"},{"jsonrpc":"2.0","id":51,"method":"ping"}]`)
	if line, ok := pcb.recv(600 * time.Millisecond); ok {
		t.Fatalf("batch-2025 应无响应帧（SDK 断连），却收到 %.200q", line)
	}
	pcb.close()
	if pcb.runErr == nil || strings.Contains(pcb.runErr.Error(), "context canceled") {
		t.Fatalf("batch-2025 后 Server.Run 应返回 SDK 错误，实际 %v", pcb.runErr)
	}

	// 非致命：空行/空白行被跳过；缺 method 帧被忽略；params 数组报 -32602；
	// 三者之后会话仍可用。
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")
	pc.send("")
	pc.send("   ")
	pc.send(`{"jsonrpc":"2.0","id":47}`)
	r := pc.rpc(`{"jsonrpc":"2.0","id":49,"method":"ping","params":[1,2]}`)
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("ping params 数组期望 -32602，实际 %+v", r.Error)
	}
	r = pc.rpc(`{"jsonrpc":"2.0","id":77,"method":"ping"}`)
	if r.Error != nil || string(r.ID) != "77" {
		t.Fatalf("空行/缺 method 帧后会话应仍可用: id=%s err=%+v", r.ID, r.Error)
	}
	pc.close()

	// 截断帧 "{" 单行即回 -32700，下一帧正常（不再吞掉后续帧断连）。
	pc2 := probeStart(t, be)
	pc2.initOK("2025-11-25")
	r = pc2.rpc(`{`)
	if r.Error == nil || r.Error.Code != -32700 || string(r.ID) != "null" {
		t.Fatalf("截断帧期望 -32700 id=null，实际 id=%s err=%+v", r.ID, r.Error)
	}
	r = pc2.rpc(`{"jsonrpc":"2.0","id":78,"method":"ping"}`)
	if r.Error != nil || string(r.ID) != "78" {
		t.Fatalf("截断帧后 ping 应正常: id=%s err=%+v", r.ID, r.Error)
	}
	pc2.close()
}

func TestProbeProtocolOversizeFrame(t *testing.T) {
	be := probeBackend(t)

	// 超 32MiB 单帧：guard 丢弃到行尾后回 -32600 id=null，会话存活。
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")
	big := `{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"analyze","arguments":{"inputs":[{"path":"a.js","text":"` +
		strings.Repeat("A", 33<<20) + `"}]}}}`
	writeDone := make(chan error, 1)
	go func() { writeDone <- pc.sendErr(big) }()
	line := pc.mustRecv(10 * time.Second)
	var bigResp probeResp
	if err := json.Unmarshal([]byte(line), &bigResp); err != nil {
		t.Fatalf("超大帧错误帧解析失败: %v", err)
	}
	if bigResp.Error == nil || bigResp.Error.Code != -32600 || string(bigResp.ID) != "null" ||
		!strings.Contains(string(bigResp.Error.Data), `"frame_too_large"`) {
		t.Fatalf("超大帧期望 -32600 id=null frame_too_large，实际 %.250q", line)
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("超大帧写端应完整写出后解除阻塞: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("超大帧写端未解除阻塞")
	}
	r := pc.rpc(`{"jsonrpc":"2.0","id":63,"method":"ping"}`)
	if r.Error != nil || string(r.ID) != "63" {
		t.Fatalf("超大帧后会话应存活: id=%s err=%+v", r.ID, r.Error)
	}
	pc.close()

	// 上限内大帧（约 31MiB）正常响应且会话存活。
	pc2 := probeStart(t, be)
	pc2.initOK("2025-11-25")
	bigOK := `{"jsonrpc":"2.0","id":61,"method":"ping","params":{"_meta":{"pad":"` + strings.Repeat("B", 31<<20) + `"}}}`
	if len(bigOK) >= 32<<20 {
		t.Fatalf("测试帧应小于 32MiB: %d", len(bigOK))
	}
	r = pc2.rpc(bigOK)
	if r.Error != nil || string(r.ID) != "61" {
		t.Fatalf("31MiB ping 应成功: id=%s err=%+v", r.ID, r.Error)
	}
	r = pc2.rpc(`{"jsonrpc":"2.0","id":62,"method":"ping"}`)
	if r.Error != nil {
		t.Fatalf("大帧后会话应仍可用: %+v", r.Error)
	}
	pc2.close()
}

func TestProbeProtocolFraming(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	// CRLF 行尾可接受。
	if err := pc.sendErr(probeInitFrame("2025-11-25") + "\r"); err != nil {
		t.Fatalf("CRLF initialize 发送失败: %v", err)
	}
	line := pc.mustRecv(3 * time.Second)
	if !strings.Contains(line, `"protocolVersion":"2025-11-25"`) {
		t.Fatalf("CRLF initialize 响应不符: %.200q", line)
	}
	pc.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	// 两帧一写：两响应按序到达。
	pc.send("{\"jsonrpc\":\"2.0\",\"id\":90,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":91,\"method\":\"ping\"}")
	for _, want := range []string{`"id":90`, `"id":91`} {
		line := pc.mustRecv(3 * time.Second)
		if !strings.Contains(line, want) {
			t.Fatalf("两帧一写响应期望含 %s，实际 %.150q", want, line)
		}
	}

	// 一帧拆两写：半截不触发响应，补齐后正常响应。
	go func() { _, _ = io.WriteString(pc.inW, `{"jsonrpc":"2.0","id":92,"method":"pi`) }()
	if line, ok := pc.recv(300 * time.Millisecond); ok {
		t.Fatalf("半截帧不应有响应: %.150q", line)
	}
	go func() { _, _ = io.WriteString(pc.inW, "ng\"}\n") }()
	line = pc.mustRecv(3 * time.Second)
	if !strings.Contains(line, `"id":92`) {
		t.Fatalf("拆帧补齐后响应不符: %.150q", line)
	}
	pc.close()
}

// ---------- frame guard 聚焦测试 ----------

func TestProbeFrameGuardInitializeTypeErrors(t *testing.T) {
	be := probeBackend(t)
	cases := []struct{ name, params, wantField string }{
		{"params-string", `"x"`, "params"},
		{"params-array", `[]`, "params"},
		{"params-null", `null`, "params"},
		{"protocolVersion-number", `{"protocolVersion":20251125}`, "protocolVersion"},
		{"protocolVersion-null", `{"protocolVersion":null}`, "protocolVersion"},
		{"protocolVersion-object-secret", `{"protocolVersion":{"k":"GuardSecretXYZ"}}`, "protocolVersion"},
		{"capabilities-array", `{"protocolVersion":"2025-11-25","capabilities":[]}`, "capabilities"},
		{"clientInfo-string", `{"protocolVersion":"2025-11-25","clientInfo":"x"}`, "clientInfo"},
		{"clientInfo-null", `{"protocolVersion":"2025-11-25","clientInfo":null}`, "clientInfo"},
		{"clientInfo-name-number", `{"protocolVersion":"2025-11-25","clientInfo":{"name":123,"version":"1"}}`, "clientInfo.name"},
		{"clientInfo-version-bool", `{"protocolVersion":"2025-11-25","clientInfo":{"name":"p","version":true}}`, "clientInfo.version"},
		{"clientInfo-title-number", `{"protocolVersion":"2025-11-25","clientInfo":{"name":"p","version":"1","title":7}}`, "clientInfo.title"},
	}
	for _, tc := range cases {
		pc := probeStart(t, be)
		raw := `{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":` + tc.params + `}`
		pc.send(raw)
		line := pc.mustRecv(5 * time.Second)
		if strings.Contains(line, "GuardSecretXYZ") {
			t.Fatalf("%s 错误帧回显了 params 内容: %.250q", tc.name, line)
		}
		var r probeResp
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%s 响应解析失败: %v", tc.name, err)
		}
		if r.Error == nil || r.Error.Code != -32602 || string(r.ID) != `"init-1"` ||
			!strings.Contains(string(r.Error.Data), `"field":"`+tc.wantField+`"`) {
			t.Fatalf("%s 期望 -32602 id=init-1 field=%s，实际 %.250q", tc.name, tc.wantField, line)
		}
		// 类型错未污染会话：随后正确 initialize 仍可协商。
		pc.initOK("2025-11-25")
		pc.close()
	}

	// 通知形式 initialize（无 id）类型错不回响应，随后正常 initialize。
	pc := probeStart(t, be)
	pc.send(`{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":123}}`)
	if line, ok := pc.recv(400 * time.Millisecond); ok {
		t.Fatalf("通知形式 initialize 不应有响应: %.200q", line)
	}
	pc.initOK("2025-11-25")
	pc.close()
}

func TestProbeFrameGuardSetLevel(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	for i, level := range mcpLoggingLevels {
		r := pc.rpc(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"logging/setLevel","params":{"level":%q}}`, 300+i, level))
		if r.Error != nil {
			t.Fatalf("setLevel %q 应成功: %+v", level, r.Error)
		}
	}
	bad := []struct{ name, raw string }{
		{"level-verbose", `{"jsonrpc":"2.0","id":400,"method":"logging/setLevel","params":{"level":"verbose"}}`},
		{"level-empty", `{"jsonrpc":"2.0","id":401,"method":"logging/setLevel","params":{"level":""}}`},
		{"level-missing", `{"jsonrpc":"2.0","id":402,"method":"logging/setLevel","params":{}}`},
		{"level-number", `{"jsonrpc":"2.0","id":403,"method":"logging/setLevel","params":{"level":3}}`},
		{"level-null", `{"jsonrpc":"2.0","id":404,"method":"logging/setLevel","params":{"level":null}}`},
		{"level-case", `{"jsonrpc":"2.0","id":405,"method":"logging/setLevel","params":{"level":"DEBUG"}}`},
		{"params-string", `{"jsonrpc":"2.0","id":406,"method":"logging/setLevel","params":"debug"}`},
		{"params-array", `{"jsonrpc":"2.0","id":407,"method":"logging/setLevel","params":["debug"]}`},
	}
	for _, tc := range bad {
		r := pc.rpc(tc.raw)
		if r.Error == nil || r.Error.Code != -32602 {
			t.Fatalf("%s 期望 -32602，实际 id=%s err=%+v", tc.name, r.ID, r.Error)
		}
		if strings.HasPrefix(tc.name, "level-") &&
			!strings.Contains(string(r.Error.Data), `"allowed_values"`) {
			t.Fatalf("%s 错误 data 应含 allowed_values: %s", tc.name, r.Error.Data)
		}
	}
	// params 缺失交 SDK 回 -32600（与 initialize 缺 params 一致）。
	r := pc.rpc(`{"jsonrpc":"2.0","id":408,"method":"logging/setLevel"}`)
	if r.Error == nil || r.Error.Code != -32600 || string(r.ID) != "408" {
		t.Fatalf("setLevel 缺 params 期望 -32600 id=408: id=%s err=%+v", r.ID, r.Error)
	}
	// 非法 level 后合法 setLevel 与 ping 仍可用；通知形式不回响应。
	r = pc.rpc(`{"jsonrpc":"2.0","id":410,"method":"logging/setLevel","params":{"level":"info"}}`)
	if r.Error != nil {
		t.Fatalf("非法 setLevel 后合法 setLevel 应成功: %+v", r.Error)
	}
	pc.send(`{"jsonrpc":"2.0","method":"logging/setLevel","params":{"level":"bogus"}}`)
	r = pc.rpc(`{"jsonrpc":"2.0","id":411,"method":"ping"}`)
	if r.Error != nil || string(r.ID) != "411" {
		t.Fatalf("通知 setLevel 后首帧应为 ping 411: id=%s err=%+v", r.ID, r.Error)
	}
	pc.close()
}

func TestProbeFrameGuardSchemaEnvelope(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	// 未知字段名含秘密/路径形态：信封 details 不得泄露，id 原样保留。
	pc.send(`{"jsonrpc":"2.0","id":"schema-1","method":"tools/call","params":{"name":"list_rules","arguments":{"C:\\Users\\guard\\secret.txt":1}}}`)
	line := pc.mustRecv(5 * time.Second)
	for _, leak := range []string{"secret.txt", "validating", `C:\\Users`} {
		if strings.Contains(line, leak) {
			t.Fatalf("schema 信封泄露 %q: %.300q", leak, line)
		}
	}
	var r probeResp
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("schema 响应解析失败: %v", err)
	}
	if string(r.ID) != `"schema-1"` || r.Error != nil ||
		!strings.Contains(string(r.Result), `"isError":true`) ||
		!strings.Contains(string(r.Result), "INVALID_ARGUMENT") {
		t.Fatalf("schema 期望 isError INVALID_ARGUMENT 信封保留 id，实际 %.300q", line)
	}

	// 范围/枚举 schema 失败同样走信封。
	for _, raw := range []string{
		`{"jsonrpc":"2.0","id":501,"method":"tools/call","params":{"name":"list_tasks","arguments":{"limit":0}}}`,
		`{"jsonrpc":"2.0","id":502,"method":"tools/call","params":{"name":"list_tasks","arguments":{"statuses":["bogus"]}}}`,
		`{"jsonrpc":"2.0","id":503,"method":"tools/call","params":{"name":"get_task_status","arguments":{"task_id":123}}}`,
	} {
		r = pc.rpc(raw)
		if r.Error != nil || !strings.Contains(string(r.Result), "INVALID_ARGUMENT") ||
			!strings.Contains(string(r.Result), "schema_validation") {
			t.Fatalf("%s 期望 INVALID_ARGUMENT 信封，实际 err=%+v result=%.250s", raw, r.Error, r.Result)
		}
	}

	// 业务错误信封与成功响应不被改写。
	r = pc.rpc(`{"jsonrpc":"2.0","id":504,"method":"tools/call","params":{"name":"get_task_status","arguments":{"task_id":"no-such-task"}}}`)
	if !strings.Contains(string(r.Result), "TASK_NOT_FOUND") {
		t.Fatalf("业务错误应保持 TASK_NOT_FOUND: %.250s", r.Result)
	}
	r = pc.rpc(`{"jsonrpc":"2.0","id":505,"method":"tools/call","params":{"name":"list_rules","arguments":{}}}`)
	if r.Error != nil || strings.Contains(string(r.Result), `"isError":true`) {
		t.Fatalf("成功响应不应被改写: err=%+v result=%.200s", r.Error, r.Result)
	}
	pc.close()
}

func TestProbeFrameGuardConcurrency(t *testing.T) {
	be := probeBackend(t)
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")

	// ping、畸形行、schema 失败交错发送不等待：guard 错误帧与 SDK
	// 出站帧共用写锁，每行都必须是完整合法 JSON 且 id 可匹配。
	const nPing, nBad, nSchema = 30, 30, 10
	for i := 0; i < nPing; i++ {
		pc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, 6000+i))
		pc.send(`not json ` + fmt.Sprint(i))
		if i < nSchema {
			pc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_rules","arguments":{"bogus":1}}}`, 7000+i))
		}
	}
	pingIDs := map[int]bool{}
	schemaIDs := map[int]bool{}
	parseErrs := 0
	for i := 0; i < nPing+nBad+nSchema; i++ {
		line := pc.mustRecv(10 * time.Second)
		var r probeResp
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("并发帧不是完整 JSON（疑似交错串扰）: %v (%.200q)", err, line)
		}
		switch {
		case r.Error != nil:
			if r.Error.Code != -32700 || string(r.ID) != "null" {
				t.Fatalf("并发畸形帧期望 -32700 id=null: %.200q", line)
			}
			parseErrs++
		default:
			var id int
			if err := json.Unmarshal(r.ID, &id); err != nil {
				t.Fatalf("并发响应 id 非整数: %s", r.ID)
			}
			if id >= 7000 {
				if !strings.Contains(string(r.Result), "INVALID_ARGUMENT") {
					t.Fatalf("并发 schema id=%d 期望信封: %.200q", id, line)
				}
				schemaIDs[id] = true
			} else {
				pingIDs[id] = true
			}
		}
	}
	if parseErrs != nBad || len(pingIDs) != nPing || len(schemaIDs) != nSchema {
		t.Fatalf("并发计数不符 parseErrs=%d ping=%d schema=%d", parseErrs, len(pingIDs), len(schemaIDs))
	}
	pc.close()
}

func TestProbeFrameGuardLimitBoundary(t *testing.T) {
	be := probeBackend(t)
	const limit = 4096
	pc := probeStartLimit(t, be, limit)
	pc.initOK("2025-11-25")

	pingOfLen := func(id, total int) string {
		prefix := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping","params":{"_meta":{"pad":"`, id)
		suffix := `"}}}`
		return prefix + strings.Repeat("P", total-len(prefix)-len(suffix)) + suffix
	}
	// 恰在上限（含 CRLF 行尾）放行；超 1 字节回 -32600 后存活。
	r := pc.rpc(pingOfLen(801, limit))
	if r.Error != nil || string(r.ID) != "801" {
		t.Fatalf("恰上限帧应成功: id=%s err=%+v", r.ID, r.Error)
	}
	if err := pc.sendErr(pingOfLen(802, limit) + "\r"); err != nil {
		t.Fatalf("恰上限 CRLF 帧发送失败: %v", err)
	}
	line := pc.mustRecv(5 * time.Second)
	if !strings.Contains(line, `"id":802`) {
		t.Fatalf("恰上限 CRLF 帧响应不符: %.150q", line)
	}
	r = pc.rpc(pingOfLen(803, limit+1))
	if r.Error == nil || r.Error.Code != -32600 || string(r.ID) != "null" {
		t.Fatalf("超上限 1 字节期望 -32600 id=null: id=%s err=%+v", r.ID, r.Error)
	}
	r = pc.rpc(`{"jsonrpc":"2.0","id":804,"method":"ping"}`)
	if r.Error != nil || string(r.ID) != "804" {
		t.Fatalf("超限后会话应存活: id=%s err=%+v", r.ID, r.Error)
	}
	pc.close()
}

func TestProbeFrameGuardEOFAndCancel(t *testing.T) {
	be := probeBackend(t)

	// 半行 EOF：截断半行回 -32700 后 Run 正常返回，不挂起。
	pc := probeStart(t, be)
	pc.initOK("2025-11-25")
	go func() {
		_, _ = io.WriteString(pc.inW, `{`)
		_ = pc.inW.Close()
	}()
	line := pc.mustRecv(5 * time.Second)
	var r probeResp
	if err := json.Unmarshal([]byte(line), &r); err != nil ||
		r.Error == nil || r.Error.Code != -32700 || string(r.ID) != "null" {
		t.Fatalf("半行 EOF 期望 -32700 id=null: %.200q", line)
	}
	pc.close()
	if pc.runErr != nil && !strings.Contains(pc.runErr.Error(), "context canceled") {
		t.Fatalf("半行 EOF 后 Run 应正常返回: %v", pc.runErr)
	}

	// 超大半行 EOF（小限长）：回 frame_too_large 后返回。
	pc2 := probeStartLimit(t, be, 4096)
	pc2.initOK("2025-11-25")
	go func() {
		_, _ = io.WriteString(pc2.inW, strings.Repeat("Q", 5000))
		_ = pc2.inW.Close()
	}()
	line = pc2.mustRecv(5 * time.Second)
	if !strings.Contains(line, `"frame_too_large"`) {
		t.Fatalf("超大半行 EOF 期望 frame_too_large: %.200q", line)
	}
	pc2.close()

	// 干净 EOF：initialize+ping 后关 stdin，Run 及时返回。
	pc3 := probeStart(t, be)
	pc3.initOK("2025-11-25")
	r = pc3.rpc(`{"jsonrpc":"2.0","id":901,"method":"ping"}`)
	if r.Error != nil {
		t.Fatalf("EOF 前 ping 应成功: %+v", r.Error)
	}
	_ = pc3.inW.Close()
	select {
	case err := <-pc3.done:
		pc3.runErr = err
		pc3.closeOnce.Do(func() {}) // 已消费 done，阻止 cleanup 重复等待
	case <-time.After(5 * time.Second):
		t.Fatal("EOF 后 Run 5s 内未返回")
	}
	pc3.cancel()

	// context 取消（stdin 仍开着）：Run 及时返回取消错误。
	pc4 := probeStart(t, be)
	pc4.initOK("2025-11-25")
	pc4.cancel()
	select {
	case err := <-pc4.done:
		pc4.runErr = err
		pc4.closeOnce.Do(func() {})
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("context 取消后 Run 应返回 context canceled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("context 取消后 Run 5s 内未返回")
	}
	_ = pc4.inW.Close()
}
