package coreaccept_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	mcpgo "github.com/modelcontextprotocol/go-sdk/mcp"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

var (
	binOnce   sync.Once
	cliBin    string
	mcpBin    string
	buildOnce error
)

// requireWindowsMCP 平台门禁：MCP 本体仅支持 Windows 11（internal/mcp
// RunMain 在非 Windows 按设计拒绝启动，Connect 只会得到 EOF），
// 依赖 MCP 真实二进制的验收在非 Windows 明确跳过；Windows 行为不变。
func requireWindowsMCP(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skipf("MCP 仅支持 Windows 11，非 Windows 平台拒绝启动，当前平台 %s 跳过 MCP 通道验收", runtime.GOOS)
	}
}

// ensureBinaries 在临时目录构建真实 CLI 与 MCP 可执行文件（不写入仓库根目录）。
func ensureBinaries(t *testing.T) (string, string) {
	t.Helper()
	binOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cormorant-coreacc-bin-")
		if err != nil {
			buildOnce = err
			return
		}
		cliBin = filepath.Join(dir, "cormorant.exe")
		mcpBin = filepath.Join(dir, "cormorant-mcp.exe")
		for out, pkg := range map[string]string{cliBin: "./cmd/cormorant", mcpBin: "./cmd/cormorant-mcp"} {
			cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				buildOnce = errors.New("构建 " + pkg + " 失败: " + err.Error() + "\n" + string(b))
				return
			}
		}
	})
	if buildOnce != nil {
		t.Fatalf("构建测试二进制失败: %v", buildOnce)
	}
	return cliBin, mcpBin
}

func testFingerprint(t *testing.T) *fingerprint.Service {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x41 + (i % 23))
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// openRT 打开隔离 SQLite Runtime（默认全量规则，传入显式 Rules 非 nil 时尊重传入切片）。
func openRT(t *testing.T, dbPath string, rules []*rule.Rule) *app.Runtime {
	t.Helper()
	rt, err := app.Open(app.Options{
		DBPath:      dbPath,
		Fingerprint: testFingerprint(t),
		Rules:       rules,
	})
	if err != nil {
		t.Fatalf("app.Open: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func runRuntimeScan(t *testing.T, rt *app.Runtime, req app.ScanRequest) (*app.Result, *service.TaskDetail, []service.FindingDTO, []service.EvidenceDTO, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	run, err := rt.Start(ctx, req)
	if err != nil {
		t.Fatalf("rt.Start: %v", err)
	}
	werr := run.Wait(ctx)
	svc := rt.Service()
	detail, gerr := svc.GetTask(ctx, run.TaskID)
	if gerr != nil {
		t.Fatalf("GetTask: %v", gerr)
	}
	fs, ferr := svc.ListFindings(ctx, domain.FindingFilter{TaskID: run.TaskID})
	if ferr != nil {
		t.Fatalf("ListFindings: %v", ferr)
	}
	evs, eerr := svc.ListEvidence(ctx, run.TaskID)
	if eerr != nil {
		t.Fatalf("ListEvidence: %v", eerr)
	}
	res, _ := run.Result(ctx) // 对已 cancelled/failed 任务会话快照可能不可读，忽略此处错误单独验证 DB
	return res, detail, fs, evs, werr
}

// valueSet 返回去重后的 Finding.Value 集合。
func valueSet(fs []service.FindingDTO) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.Value]++
	}
	return m
}

func hasValue(fs []service.FindingDTO, ruleID, val string) bool {
	for _, f := range fs {
		if f.RuleID == ruleID && f.Value == val {
			return true
		}
	}
	return false
}

func hasAnyRuleValue(fs []service.FindingDTO, val string) bool {
	for _, f := range fs {
		if f.Value == val {
			return true
		}
	}
	return false
}

func findingByRuleValue(fs []service.FindingDTO, ruleID, val string) *service.FindingDTO {
	for i := range fs {
		if fs[i].RuleID == ruleID && fs[i].Value == val {
			return &fs[i]
		}
	}
	return nil
}

func evidenceForFinding(evs []service.EvidenceDTO, fid domain.FindingID) []service.EvidenceDTO {
	var out []service.EvidenceDTO
	for _, e := range evs {
		if e.FindingID == fid {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// keyCount 多重集键（rule_id + \x00 + value）。
func multisetOfRV(fs []service.FindingDTO) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.RuleID+"\x00"+f.Value]++
	}
	return m
}

type mcpClientConn struct {
	t   *testing.T
	cs  *mcpgo.ClientSession
	cmd *exec.Cmd
}

func startMCPServer(t *testing.T, bin string, args []string, env map[string]string) *mcpClientConn {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if len(env) > 0 {
		e := os.Environ()
		for k, v := range env {
			e = append(e, k+"="+v)
		}
		cmd.Env = e
	}
	cmd.Dir = os.TempDir()
	tr := &mcpgo.CommandTransport{Command: cmd, TerminateDuration: 8 * time.Second, MaxLineLength: 32 << 20}
	cli := mcpgo.NewClient(&mcpgo.Implementation{Name: "core-accept-client", Version: "1.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cs, err := cli.Connect(ctx, tr, &mcpgo.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("MCP Connect 失败: %v", err)
	}
	c := &mcpClientConn{t: t, cs: cs, cmd: cmd}
	t.Cleanup(func() {
		_ = cs.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	return c
}

func (c *mcpClientConn) callOK(name string, args map[string]any) map[string]any {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	res, err := c.cs.CallTool(ctx, &mcpgo.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		c.t.Fatalf("MCP %s RPC 错误: %v", name, err)
	}
	if res.IsError {
		c.t.Fatalf("MCP %s isError=true: %v", name, res.Content)
	}
	b, _ := json.Marshal(res.StructuredContent)
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		c.t.Fatalf("MCP %s structuredContent 解析: %v", name, err)
	}
	return m
}

func (c *mcpClientConn) listAllFindings(taskID string, includeValues bool) []map[string]any {
	c.t.Helper()
	var out []map[string]any
	cur := ""
	for i := 0; i < 200; i++ {
		args := map[string]any{"task_id": taskID, "limit": 50, "include_values": includeValues}
		if cur != "" {
			args["cursor"] = cur
		}
		m := c.callOK("list_findings", args)
		for _, it := range m["items"].([]any) {
			out = append(out, it.(map[string]any))
		}
		if more, _ := m["has_more"].(bool); !more {
			return out
		}
		cur, _ = m["next_cursor"].(string)
	}
	c.t.Fatalf("MCP list_findings 分页超过 200 页未结束")
	return nil
}
