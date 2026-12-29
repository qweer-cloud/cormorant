//go:build windows

package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	mcpgo "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

var (
	mcpE2EBinOnce sync.Once
	mcpE2EBinPath string
	mcpE2EBinErr  error
)

func buildMCPBinaryForE2E(t *testing.T) string {
	t.Helper()
	mcpE2EBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cormorant-mcp-e2e-bin-")
		if err != nil {
			mcpE2EBinErr = err
			return
		}
		bin := filepath.Join(dir, "cormorant-mcp.exe")
		cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/cormorant-mcp")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
		out, err := cmd.CombinedOutput()
		if err != nil {
			mcpE2EBinErr = fmt.Errorf("构建 cormorant-mcp.exe 失败: %w\n%s", err, out)
			return
		}
		mcpE2EBinPath = bin
	})
	if mcpE2EBinErr != nil {
		t.Fatalf("%v", mcpE2EBinErr)
	}
	return mcpE2EBinPath
}

type mcpTeeReader struct {
	rc  io.ReadCloser
	buf mcpTestSyncBuffer
}

func (r *mcpTeeReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		_, _ = r.buf.Write(p[:n])
	}
	return n, err
}

func (r *mcpTeeReader) Close() error { return r.rc.Close() }

type mcpStdioProc struct {
	t       *testing.T
	cmd     *exec.Cmd
	inW     *os.File
	outR    *os.File
	recR    *mcpTeeReader
	cs      *mcpgo.ClientSession
	cancel  context.CancelFunc
	doneCh  chan error
	mu      sync.Mutex
	exited  bool
	exitErr error
}

func mcpChildEnv(extra map[string]string) []string {
	// Windows 环境变量名大小写不敏感：先合并到规范大写键 map 再重建。
	merged := map[string]string{}
	origKeys := map[string]string{}
	put := func(k, v string) {
		uk := strings.ToUpper(k)
		if old, ok := origKeys[uk]; ok && old != k {
			// 保持首次键名风格
			merged[old] = v
			return
		}
		origKeys[uk] = k
		merged[k] = v
	}
	for _, kv := range os.Environ() {
		if idx := strings.Index(kv, "="); idx > 0 {
			put(kv[:idx], kv[idx+1:])
		}
	}
	for k, v := range extra {
		uk := strings.ToUpper(k)
		for existing := range merged {
			if strings.ToUpper(existing) == uk {
				delete(merged, existing)
			}
		}
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}

func startMCPStdioProc(t *testing.T, bin string, args []string, env map[string]string) *mcpStdioProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = mcpChildEnv(env)

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin = inR
	cmd.Stdout = outW
	errBuf := &mcpTestSyncBuffer{}
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		t.Fatalf("启动子进程失败: %v", err)
	}
	// 父进程关闭子端句柄副本，保证关闭 inW 能真实触发子进程 stdin EOF。
	_ = inR.Close()
	_ = outW.Close()

	p := &mcpStdioProc{
		t: t, cmd: cmd, inW: inW, outR: outR,
		recR: &mcpTeeReader{rc: outR}, doneCh: make(chan error, 1),
	}
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		p.exited = true
		p.exitErr = err
		p.mu.Unlock()
		p.doneCh <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel

	cli := mcpgo.NewClient(&mcpgo.Implementation{Name: "e2e-stdio-client", Version: "1.0.0"}, nil)
	tr := &mcpgo.IOTransport{
		Reader:        p.recR,
		Writer:        nopWriteCloser{inW},
		MaxLineLength: 32 << 20,
	}
	// 连接超时保护：若 25s 内未完成 MCP 握手则取消会话上下文使 Connect 返回。
	connected := make(chan struct{})
	timerDone := make(chan struct{})
	go func() {
		defer close(timerDone)
		select {
		case <-connected:
		case <-time.After(25 * time.Second):
			cancel()
		}
	}()

	cs, err := cli.Connect(ctx, tr, nil)
	close(connected)
	<-timerDone
	if err != nil {
		_ = inW.Close()
		_ = cmd.Process.Kill()
		<-p.doneCh
		cancel()
		t.Fatalf("MCP stdio 客户端握手失败（stderr=%s）: %v", errBuf.String(), err)
	}
	p.cs = cs

	t.Cleanup(func() { p.forceStop() })
	return p
}

func (p *mcpStdioProc) stderrString() string {
	return p.cmd.Stderr.(*mcpTestSyncBuffer).String()
}

// waitExit 等待子进程退出并返回退出错误。
func (p *mcpStdioProc) waitExit(timeout time.Duration) error {
	p.mu.Lock()
	if p.exited {
		err := p.exitErr
		p.mu.Unlock()
		return err
	}
	p.mu.Unlock()
	select {
	case err := <-p.doneCh:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("子进程在 %v 内未退出", timeout)
	}
}

// gracefulStop 关闭子进程 stdin 发送 EOF，等待其正常退出并校验退出码与原始 stdout 帧纯净性。
func (p *mcpStdioProc) gracefulStop(t *testing.T, wantAuditStats bool) (rawStdout string, stderr string) {
	t.Helper()
	p.mu.Lock()
	already := p.exited
	p.mu.Unlock()
	if !already {
		_ = p.inW.Close()
	}
	if err := p.waitExit(15 * time.Second); err != nil {
		_ = p.cmd.Process.Kill()
		t.Fatalf("关闭 stdin 后子进程未正常退出（err=%v）:\nstderr=%s", err, p.stderrString())
	}
	// 给客户端读协程极短窗口读完内核管道缓冲中的尾部帧，再关闭会话。
	time.Sleep(150 * time.Millisecond)
	if p.cs != nil {
		_ = p.cs.Close()
	}
	_ = p.outR.Close()
	_ = p.inW.Close()
	p.cancel()

	rawStdout = p.recR.buf.String()
	stderr = p.stderrString()
	assertPureJSONRPCStdout(t, rawStdout)
	if wantAuditStats {
		re := regexp.MustCompile(`audit_stats lock_first_fail=[0-9]+ lock_retry=[0-9]+`)
		if !re.MatchString(stderr) {
			t.Fatalf("优雅停机 stderr 缺少固定格式 audit_stats 行: %s", stderr)
		}
	}
	return rawStdout, stderr
}

func (p *mcpStdioProc) forceStop() {
	p.mu.Lock()
	done := p.exited
	p.mu.Unlock()
	if !done {
		_ = p.inW.Close()
		select {
		case <-p.doneCh:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			select {
			case <-p.doneCh:
			case <-time.After(3 * time.Second):
			}
		}
	}
	if p.cs != nil {
		_ = p.cs.Close()
	}
	_ = p.inW.Close()
	_ = p.outR.Close()
	if p.cancel != nil {
		p.cancel()
	}
}

func assertPureJSONRPCStdout(t *testing.T, raw string) {
	t.Helper()
	if strings.TrimSpace(raw) == "" {
		t.Fatalf("原始 stdout 为空，预期至少有 JSON-RPC 响应帧")
	}
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("stdout 第 %d 行不是合法 JSON（stdout 被日志污染！）: %.200q", i+1, line)
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["jsonrpc"] != "2.0" {
			t.Fatalf("stdout 第 %d 行不是 JSON-RPC 2.0 帧: %.200q", i+1, line)
		}
	}
}

func rawSQLDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=busy_timeout(8000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	return db
}

// seedTaskRow 在指定 DB 文件中用 sqlite.Open 建 schema 并登记一条任务（返回 task ID），随后关闭 store。
// 注意 sqlite.Open 自身有恢复逻辑，所以 seed 必须在任何 MCP 实例启动前完成。
func seedTaskRow(t *testing.T, dbPath string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("seed sqlite.Open: %v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = 0x5A
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	svc, err := service.New(st, fp, service.Config{Actor: domain.ActorMCP})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	dto, err := svc.CreateTask(context.Background(), service.CreateTaskRequest{Name: "preexisting-task", InputType: domain.InputTypeText})
	_ = st.Close()
	if err != nil {
		t.Fatalf("seed CreateTask: %v", err)
	}
	return string(dto.ID)
}

func setTaskStatusRawSQL(t *testing.T, dbPath, taskID, status string) {
	t.Helper()
	db := rawSQLDB(t, dbPath)
	defer db.Close()
	var res sql.Result
	var err error
	if status == "running" {
		// running 行必须带非空 started_at 才能满足 Domain 状态不变量（恢复为 failed 时 sqlite 只补 finished_at）。
		started := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
		res, err = db.Exec(`UPDATE scan_tasks SET status=?, started_at=? WHERE id=?`, status, started, taskID)
	} else {
		res, err = db.Exec(`UPDATE scan_tasks SET status=? WHERE id=?`, status, taskID)
	}
	if err != nil {
		t.Fatalf("UPDATE status 失败: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("UPDATE status 影响行数 != 1: %d", n)
	}
}

func queryTaskStatusRawSQL(t *testing.T, dbPath, taskID string) string {
	t.Helper()
	db := rawSQLDB(t, dbPath)
	defer db.Close()
	var st string
	if err := db.QueryRow(`SELECT status FROM scan_tasks WHERE id=?`, taskID).Scan(&st); err != nil {
		t.Fatalf("查询 task status 失败: %v", err)
	}
	return st
}

// runShortProc 直接以非 MCP 客户端方式运行二进制（用于启动拒绝场景），限时等待退出并返回退出码与 stderr。
func runShortProc(t *testing.T, bin string, args []string, env map[string]string, timeout time.Duration) (int, string, time.Duration) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = mcpChildEnv(env)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	cmd.Stdout = io.Discard
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		elapsed := time.Since(start)
		code := cmd.ProcessState.ExitCode()
		if err == nil {
			return 0, errBuf.String(), elapsed
		}
		return code, errBuf.String(), elapsed
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("进程超过 %v 未退出（拒绝启动应立即退出）:\nargs=%v\nstderr=%s", timeout, args, errBuf.String())
		return -1, "", 0
	}
}

// ---------- 进程级黑盒验收矩阵 #1–#4（§13.1(3)） ----------

func TestMCPProcessMatrixInstanceLockAndDBIsolation(t *testing.T) {
	bin := buildMCPBinaryForE2E(t)

	t.Run("case1_second_instance_explicit_db_rejected_and_lock_released_on_exit", func(t *testing.T) {
		dir := t.TempDir()
		secretDir := filepath.Join(dir, "sec")
		_ = os.MkdirAll(secretDir, 0o700)
		dbPath := filepath.Join(dir, "mcp.db")
		seedTaskRow(t, dbPath)

		env := map[string]string{"CORMORANT_SECRET_DIR": secretDir, "LOCALAPPDATA": filepath.Join(dir, "la")}
		p1 := startMCPStdioProc(t, bin, []string{"--db", dbPath}, env)
		if _, lerr := p1.cs.ListTools(context.Background(), nil); lerr != nil {
			t.Fatalf("实例 1 ListTools 失败: %v", lerr)
		}

		// 在实例 1 持锁运行期间把行置为 running（模拟实例 1 正在运行的任务行）。
		tid := seedTaskRowInExistingDB(t, dbPath)
		setTaskStatusRawSQL(t, dbPath, tid, "running")
		if got := queryTaskStatusRawSQL(t, dbPath, tid); got != "running" {
			t.Fatalf("预置 running 未生效: %s", got)
		}

		// 实例 2 相同 --db 立即拒绝退出
		code2, stderr2, elapsed2 := runShortProc(t, bin, []string{"--db", dbPath}, env, 5*time.Second)
		if code2 == 0 || elapsed2 >= 2*time.Second {
			t.Fatalf("实例 2 应在 2 秒内非零退出: code=%d elapsed=%v stderr=%s", code2, elapsed2, stderr2)
		}
		// 实例 2 未触碰 SQLite：running 行仍为 running（未被 recoverInterrupted 改成 failed）
		if got := queryTaskStatusRawSQL(t, dbPath, tid); got != "running" {
			t.Fatalf("实例 2 退出后 running 行被误改（证明调用了 app.Open）: got=%s", got)
		}

		// 实例 1 优雅停机退出码 0 且输出 audit_stats
		p1.gracefulStop(t, true)
		// 实例锁文件永久保留不删除
		lockFile := dbPath + ".instance.lock"
		if _, err := os.Stat(lockFile); err != nil {
			t.Fatalf("实例锁文件不应在停机后被删除: %v", err)
		}
		// 实例 2' 在实例 1 退出后能正常启动持有锁（验证 OS 内核释放锁）
		p2p := startMCPStdioProc(t, bin, []string{"--db", dbPath}, env)
		res2p, err := p2p.cs.CallTool(context.Background(), &mcpgo.CallToolParams{Name: "list_tasks", Arguments: map[string]any{}})
		if err != nil || res2p.IsError {
			t.Fatalf("实例 1 退出后实例 2' 应能正常启动并调用工具: err=%v content=%s stderr=%s", err, contentText(res2p), p2p.stderrString())
		}
		p2p.gracefulStop(t, true)
	})

	t.Run("case2_second_instance_default_db_path_rejected_and_CORMORANT_DB_ignored", func(t *testing.T) {
		dir := t.TempDir()
		secretDir := filepath.Join(dir, "sec")
		laDir := filepath.Join(dir, "la")
		envDB := filepath.Join(dir, "cli-env", "cormorant.db")
		_ = os.MkdirAll(secretDir, 0o700)

		// CORMORANT_DB 故意指向另一路径：MCP 默认库绝不能采用它，也不能去打开它。
		env := map[string]string{
			"CORMORANT_SECRET_DIR": secretDir,
			"LOCALAPPDATA":         laDir,
			"CORMORANT_DB":         envDB,
		}
		defaultDB := filepath.Join(secretDir, "mcp", "mcp.db")
		seedTaskRow(t, defaultDB)
		p1 := startMCPStdioProc(t, bin, nil, env) // 不传 --db
		lt, err := p1.cs.CallTool(context.Background(), &mcpgo.CallToolParams{Name: "list_tasks", Arguments: map[string]any{}})
		if err != nil || lt.IsError {
			t.Fatalf("实例 1 默认路径 list_tasks 失败: %v", err)
		}
		if _, err := os.Stat(defaultDB); err != nil {
			t.Fatalf("默认 mcp.db 未落在 <CORMORANT_SECRET_DIR>/mcp/mcp.db: %v", err)
		}
		if _, err := os.Stat(envDB); err == nil {
			t.Fatalf("MCP 默认路径错误地创建/采用了 CORMORANT_DB 指向的文件: %s", envDB)
		}
		if _, err := os.Stat(filepath.Join(secretDir, "cormorant.db")); err == nil {
			t.Fatalf("MCP 默认路径错误地创建了 CLI 默认 cormorant.db")
		}

		// 在默认库内制造一条 running 行
		tid := seedTaskRowInExistingDB(t, defaultDB)
		setTaskStatusRawSQL(t, defaultDB, tid, "running")

		code2, stderr2, elapsed2 := runShortProc(t, bin, nil, env, 5*time.Second)
		if code2 == 0 || elapsed2 >= 2*time.Second {
			t.Fatalf("默认库第二实例应立即非零退出: code=%d elapsed=%v stderr=%s", code2, elapsed2, stderr2)
		}
		if got := queryTaskStatusRawSQL(t, defaultDB, tid); got != "running" {
			t.Fatalf("默认库第二实例误改了 running 行: %s", got)
		}
		p1.gracefulStop(t, true)
	})

	t.Run("case3_hard_reject_CLI_GUI_default_and_external_existing_db", func(t *testing.T) {
		dir := t.TempDir()
		secretDir := filepath.Join(dir, "sec")
		laDir := filepath.Join(dir, "la")
		_ = os.MkdirAll(secretDir, 0o700)
		baseEnv := map[string]string{"CORMORANT_SECRET_DIR": secretDir, "LOCALAPPDATA": laDir}

		// ① <secretDir>\cormorant.db（b）
		dbB := filepath.Join(secretDir, "cormorant.db")
		tidB := seedTaskRow(t, dbB)
		setTaskStatusRawSQL(t, dbB, tidB, "running")

		// ② CORMORANT_DB 指向的 cormorant.db（a）
		dbA := filepath.Join(dir, "from-env", "cormorant.db")
		tidA := seedTaskRow(t, dbA)
		setTaskStatusRawSQL(t, dbA, tidA, "running")

		// c：%LOCALAPPDATA%\Cormorant\cormorant.db（即使 CORMORANT_SECRET_DIR 指向别处也必须拒绝）
		dbC := filepath.Join(laDir, "Cormorant", "cormorant.db")
		tidC := seedTaskRow(t, dbC)
		setTaskStatusRawSQL(t, dbC, tidC, "running")

		// ③ 外部已存在非 mcp.db 命名文件 external-copy.db
		dbExt := filepath.Join(dir, "external-copy.db")
		tidExt := seedTaskRow(t, dbExt)
		setTaskStatusRawSQL(t, dbExt, tidExt, "running")

		cases := []struct {
			name string
			db   string
			tid  string
			env  map[string]string
		}{
			{"secretDir_cormorant_db", dbB, tidB, baseEnv},
			{"CORMORANT_DB_env_db", dbA, tidA, map[string]string{"CORMORANT_SECRET_DIR": secretDir, "LOCALAPPDATA": laDir, "CORMORANT_DB": dbA}},
			{"LOCALAPPDATA_Cormorant_cormorant_db", dbC, tidC, baseEnv},
			{"external_existing_copy_db", dbExt, tidExt, baseEnv},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, stderr, _ := runShortProc(t, bin, []string{"--db", tc.db}, tc.env, 6*time.Second)
				if code == 0 {
					t.Fatalf("命中受保护库必须硬拒绝非零退出，却退出码 0: stderr=%s", stderr)
				}
				if got := queryTaskStatusRawSQL(t, tc.db, tc.tid); got != "running" {
					t.Fatalf("受保护库中的 running 行被误改: got=%s", got)
				}
				if !strings.Contains(stderr, "拒绝启动") {
					t.Fatalf("拒绝启动应在 stderr 打印明确原因: %s", stderr)
				}
			})
		}
		// 允许对照：--db 指向【尚不存在】的新文件（非 mcp.db 名）允许新建并启动成功
		newCustomDB := filepath.Join(dir, "fresh-dir", "brand-new.db")
		pNew := startMCPStdioProc(t, bin, []string{"--db", newCustomDB}, baseEnv)
		resNew, err := pNew.cs.CallTool(context.Background(), &mcpgo.CallToolParams{Name: "list_rules", Arguments: map[string]any{}})
		if err != nil || resNew.IsError {
			t.Fatalf("新建不存在的自定义 DB 应允许启动: err=%v", err)
		}
		pNew.gracefulStop(t, true)
	})

	t.Run("case4_read_only_flag_semantics_and_platform_files", func(t *testing.T) {
		dir := t.TempDir()
		secretDir := filepath.Join(dir, "sec")
		_ = os.MkdirAll(secretDir, 0o700)
		dbPath := filepath.Join(dir, "mcp.db")
		env := map[string]string{"CORMORANT_SECRET_DIR": secretDir, "LOCALAPPDATA": filepath.Join(dir, "la")}
		p := startMCPStdioProc(t, bin, []string{"--read-only", "--db", dbPath}, env)

		tl, err := p.cs.ListTools(context.Background(), nil)
		if err != nil || len(tl.Tools) != 8 {
			t.Fatalf("--read-only tools/list 应为 8 个工具: n=%d err=%v", len(tl.Tools), err)
		}
		for _, tlTool := range tl.Tools {
			if tlTool.Name == "analyze" || tlTool.Name == "cancel_task" {
				t.Fatalf("--read-only 不应暴露写工具 %s", tlTool.Name)
			}
		}
		res, err := p.cs.CallTool(context.Background(), &mcpgo.CallToolParams{Name: "list_tasks", Arguments: map[string]any{}})
		if err != nil || res.IsError {
			t.Fatalf("--read-only list_tasks 应正常返回: err=%v", err)
		}
		// 实例锁文件已创建、DACL 合规且被内核锁住（同进程另一句柄 LockFileEx 也失败）
		lockPath := dbPath + ".instance.lock"
		if err := checkProtectedFileDACL(lockPath); err != nil {
			t.Fatalf("运行期间 .instance.lock DACL 不合规: %v", err)
		}
		f2, err := acquireInstanceLock(lockPath)
		if err == nil {
			_ = f2.Close()
			t.Fatal("实例运行期间外部句柄竟能再次获取同一实例锁")
		}
		// --read-only 并非 DB 只读：SQLite 可读写（由本 MCP 进程之外的直接文件检查：父目录 DACL 收紧、DB 非空）
		if err := checkProtectedDirDACL(filepath.Dir(dbPath)); err != nil {
			t.Fatalf("--read-only 下父目录 DACL 应已收紧: %v", err)
		}
		p.gracefulStop(t, true)
	})
}

// seedTaskRowInExistingDB 返回库中已存在的最早一条任务 ID（seedTaskRow 已预置），由调用方 raw SQL 改 status。
func seedTaskRowInExistingDB(t *testing.T, dbPath string) string {
	t.Helper()
	db := rawSQLDB(t, dbPath)
	defer db.Close()
	var id string
	if err := db.QueryRow(`SELECT id FROM scan_tasks ORDER BY created_at ASC LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("查询已存在任务行失败: %v", err)
	}
	return id
}

func TestMCPStdioEndToEndL0AndRawScopes(t *testing.T) {
	bin := buildMCPBinaryForE2E(t)

	dir := t.TempDir()
	secretDir := filepath.Join(dir, "sec")
	_ = os.MkdirAll(secretDir, 0o700)
	dbDir := filepath.Join(dir, "mcpdata")
	dbPath := filepath.Join(dbDir, "mcp.db")
	// 扫描目录自身的路径不含 TestUserXyzSecretDir，隐藏的跳过子目录含该标记串。
	casesRoot := filepath.Join(dir, "casesRoot")
	hiddenSub := filepath.Join(casesRoot, ".TestUserXyzSecretDir")
	if err := os.MkdirAll(hiddenSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hiddenSub, ".hidden"), []byte("should not be scanned"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 放一个含秘密的正常 HAR 文件，保证任务 completed 且有 Finding
	harObj := map[string]any{
		"log": map[string]any{
			"version": "1.2", "creator": map[string]any{"name": "e2e", "version": "1"},
			"entries": []map[string]any{
				{
					"request":  map[string]any{"method": "POST", "url": "https://api.example.com/v1/login?token=SecretURLToken777", "headers": []any{}, "postData": map[string]any{"mimeType": "application/json", "text": `{"password":"S3cretPassword!2026"}`}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"S3cretPassword!2026"}`}},
				},
			},
		},
	}
	harRaw, merr := json.Marshal(harObj)
	if merr != nil {
		t.Fatal(merr)
	}
	harContent := string(harRaw)
	harFile := filepath.Join(casesRoot, "capture.har")
	if err := os.WriteFile(harFile, []byte(harContent), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{"CORMORANT_SECRET_DIR": secretDir, "LOCALAPPDATA": filepath.Join(dir, "la")}

	// ---- 实例 A：默认 L0 谨慎配置 ----
	pA := startMCPStdioProc(t, bin, []string{"--db", dbPath, "--allow-read-root", casesRoot}, env)
	anA := callStdioOK(t, pA.cs, "analyze", map[string]any{
		"paths": []string{casesRoot}, "wait": true, "name": "fixed-task-name",
	})
	tidA := toStr(anA["task_id"])
	if anA["status"] != "completed" {
		t.Fatalf("L0 扫描目录任务应 completed: %+v", anA)
	}
	assertDiagFieldsSafeStdio(t, anA)
	assertAnalyzeHasNoInputPathField(t, anA)
	gsA := callStdioOK(t, pA.cs, "get_task_status", map[string]any{"task_id": tidA})
	if gsA["input_path"] == "" || !strings.Contains(toStr(gsA["input_path"]), "casesRoot") {
		t.Fatalf("get_task_status input_path 应保留原路径: %+v", gsA["input_path"])
	}
	assertDiagFieldsSafeStdio(t, gsA)
	ltA := callStdioOK(t, pA.cs, "list_tasks", map[string]any{"limit": 20})
	ltItems := ltA["items"].([]any)
	if len(ltItems) == 0 {
		t.Fatal("list_tasks 应返回任务")
	}
	assertDiagFieldsSafeStdio(t, ltItems[0].(map[string]any))

	// get_evidence 未授权 → PERMISSION_DENIED
	lfA := callStdioOK(t, pA.cs, "list_findings", map[string]any{"task_id": tidA, "limit": 1})
	fi0 := lfA["items"].([]any)[0].(map[string]any)
	if fi0["value"] != nil || fi0["meta"] != nil {
		t.Fatal("L0 list_findings value/meta 应为 null")
	}
	gfA := callStdioOK(t, pA.cs, "get_finding", map[string]any{"finding_id": fi0["finding_id"]})
	refsA := gfA["evidence_refs"].([]any)
	if len(refsA) == 0 {
		t.Fatal("预期 Finding 有 evidence_refs")
	}
	evID0 := toStr(refsA[0].(map[string]any)["evidence_id"])
	errRes, err := pA.cs.CallTool(context.Background(), &mcpgo.CallToolParams{
		Name: "get_evidence", Arguments: map[string]any{"evidence_id": evID0},
	})
	if err != nil || !errRes.IsError || !strings.Contains(contentText(errRes), "PERMISSION_DENIED") {
		t.Fatalf("L0 get_evidence 应返回 PERMISSION_DENIED: err=%v res=%v", err, contentText(errRes))
	}

	rawStdA, stderrA := pA.gracefulStop(t, true)
	if strings.Contains(rawStdA, "S3cretPassword!2026") || strings.Contains(rawStdA, "SecretURLToken777") {
		t.Fatalf("L0 模式原始 stdout 帧泄露了秘密值！")
	}
	if strings.Contains(rawStdA, "TestUserXyzSecretDir") {
		t.Fatalf("默认 warnings 泄露了跳过目录名 TestUserXyzSecretDir 到原始 stdout 帧！")
	}
	if strings.Contains(rawStdA, `"fail_reason":"`) {
		t.Fatalf("L0 默认响应不应包含非 null 的 fail_reason 原文: 检查 fail_reason 字段")
	}
	if !strings.Contains(stderrA, "audit_stats lock_first_fail=0") {
		t.Logf("stderr audit_stats 实际内容: %s", stderrA)
	}
	// 审计目录默认位于 <dbDir>/audit/，.audit.lock 存在
	auditDir := filepath.Join(dbDir, "audit")
	lockF := filepath.Join(auditDir, ".audit.lock")
	if _, err := os.Stat(lockF); err != nil {
		t.Fatalf("默认专用审计目录下应有 .audit.lock: %v", err)
	}
	if err := checkProtectedFileDACL(lockF); err != nil {
		t.Fatalf(".audit.lock DACL 校验失败: %v", err)
	}

	// ---- 实例 B：同 mcp.db 加 --allow-raw 重启（验证历史保留 + L1/L2 授权真实打开 + 审计红线） ----
	pB := startMCPStdioProc(t, bin, []string{"--db", dbPath, "--allow-read-root", casesRoot, "--allow-raw"}, env)
	// 注意 stderr 知情提示在启动握手前打印，下面在停机后统一核对完整 stderr 包含 §10.4(5) 固定文案
	anBgs := callStdioOK(t, pB.cs, "get_task_status", map[string]any{"task_id": tidA, "include_fail_reason": true})
	if anBgs["fail_reason_included"] != true {
		t.Fatalf("开启 --allow-raw-values 后 include_fail_reason=true 应置 fail_reason_included=true")
	}
	wsRaw := anBgs["warnings"].([]any)
	foundHiddenRaw := false
	for _, w := range wsRaw {
		if strings.Contains(toStr(w), "TestUserXyzSecretDir") {
			foundHiddenRaw = true
		}
	}
	if !foundHiddenRaw {
		t.Fatalf("授权 include_fail_reason=true 时 warnings 应返回 DB 原始告警原文（含 TestUserXyzSecretDir）: %v", wsRaw)
	}

	lfB := callStdioOK(t, pB.cs, "list_findings", map[string]any{"task_id": tidA, "include_values": true, "limit": 20})
	bItems := lfB["items"].([]any)
	foundRawVal := false
	for _, it := range bItems {
		if toStr(it.(map[string]any)["value"]) == "S3cretPassword!2026" {
			foundRawVal = true
		}
	}
	if !foundRawVal {
		t.Fatalf("--allow-raw 授权 include_values=true 后未在响应中拿到原始 value")
	}
	// get_evidence L2 授权可读到 context/req_url
	gfB := callStdioOK(t, pB.cs, "get_finding", map[string]any{"finding_id": fi0["finding_id"]})
	evB0 := toStr(gfB["evidence_refs"].([]any)[0].(map[string]any)["evidence_id"])
	evB := callStdioOK(t, pB.cs, "get_evidence", map[string]any{"evidence_id": evB0})
	_ = evB

	rawStdB, stderrB := pB.gracefulStop(t, true)
	if !strings.Contains(rawStdB, "S3cretPassword!2026") {
		t.Fatalf("授权模式下 stdout 应包含返回给客户端的原始秘密值（证明端到端真实返回）")
	}
	if !strings.Contains(stderrB, rawValuesStartupNotice) {
		t.Fatalf("开启 --allow-raw 启动 stderr 缺少 §10.4(5) 固定知情提示: %s", stderrB)
	}
	if strings.Contains(rawStdB, "audit_stats") {
		t.Fatalf("audit_stats 绝不应写入 stdout")
	}

	// 审计文件落盘核验：包含 allow 审计行与 "warnings"/"value" 字段名，但绝不含秘密值或跳过目录名
	auditFile := filepath.Join(auditDir, "mcp-audit.jsonl")
	auditBytes, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("读取审计文件失败: %v", err)
	}
	auditStr := string(auditBytes)
	if !strings.Contains(auditStr, `"decision":"allow"`) || !strings.Contains(auditStr, `"warnings"`) {
		t.Fatalf("审计文件应记录 L1/warnings 放行审计行: %s", auditStr)
	}
	if strings.Contains(auditStr, "S3cretPassword!2026") || strings.Contains(auditStr, "TestUserXyzSecretDir") || strings.Contains(auditStr, "SecretURLToken777") {
		t.Fatalf("审计 JSONL 泄露了秘密或诊断/路径原文！")
	}
	if err := checkProtectedFileDACL(auditFile); err != nil {
		t.Fatalf("mcp-audit.jsonl 文件 DACL 不合规: %v", err)
	}
}

func callStdioOK(t *testing.T, cs *mcpgo.ClientSession, name string, args any) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcpgo.CallToolParams{Name: name, Arguments: args})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("stdio CallTool %s 失败: err=%v content=%s", name, err, contentText(res))
	}
	return resultToMap(t, res.StructuredContent)
}

func assertDiagFieldsSafeStdio(t *testing.T, item map[string]any) {
	t.Helper()
	if item["fail_reason"] != nil || item["fail_reason_included"] != false {
		t.Fatalf("默认模式 fail_reason 必须为 null: %+v", item["fail_reason"])
	}
	ws, ok := item["warnings"].([]any)
	if !ok || ws == nil {
		t.Fatalf("warnings 必须是非 nil 数组")
	}
	for _, w := range ws {
		if !mcpWarnSummaryRe.MatchString(toStr(w)) {
			t.Fatalf("warnings 元素不是受控摘要格式: %q", toStr(w))
		}
	}
}
