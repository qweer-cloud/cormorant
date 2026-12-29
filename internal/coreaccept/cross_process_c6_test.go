package coreaccept_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// TestCoreC6HelperHoldingRunningTask 仅在父测试以 CORMORANT_C6_HELPER=1 启动本测试二进制时运行：
// 在子进程中打开 sqlite.Open（获取写者租约），写入一条 running 任务并 Commit，
// 随后写出 ready 文件并永久驻留直至被父进程强杀（从不调用 Close，模拟真实进程崩溃）。
func TestCoreC6HelperHoldingRunningTask(t *testing.T) {
	if os.Getenv("CORMORANT_C6_HELPER") != "1" {
		t.Skip("仅作为跨进程测试辅助子进程运行")
	}
	dbPath := os.Getenv("CORMORANT_C6_DB")
	readyPath := os.Getenv("CORMORANT_C6_READY")
	if dbPath == "" || readyPath == "" {
		os.Exit(2)
	}
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("helper sqlite.Open: %v", err)
	}
	ctx := context.Background()
	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatalf("helper Begin: %v", err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "cross-proc-live-running", InputType: domain.InputTypeFile, InputPath: "live.txt",
		EngineVersion: "0.3.0", RuleSetVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readyPath, []byte(string(task.ID())), 0o600); err != nil {
		t.Fatalf("helper 写 ready 文件失败: %v", err)
	}
	// 刻意不关闭 st（保持写者租约与 DB 句柄存活），直到被父进程 Process.Kill 强杀。
	// 循环中主动触发 GC：租约句柄不得因局部引用不再使用而被 finalizer 提前关闭。
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(200 * time.Millisecond)
	}
	os.Exit(3)
}

func TestAccept_C6CrossProcessHistoryAndOpenNeverKillRunningTasks(t *testing.T) {
	cliBin, _ := ensureBinaries(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	dir := t.TempDir()
	secDir := filepath.Join(dir, "sec")
	dbPath := filepath.Join(dir, "cormorant.db")
	readyPath := filepath.Join(dir, "helper.ready")
	t.Setenv("CORMORANT_SECRET_DIR", secDir)
	t.Setenv("CORMORANT_DB", dbPath)

	// 先正常打开一次完成建库与密钥初始化，然后干净关闭。
	rtInit, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatalf("初始化数据库失败: %v", err)
	}
	if err := rtInit.Close(); err != nil {
		t.Fatalf("关闭初始化 Runtime 失败: %v", err)
	}

	// 启动辅助子进程模拟另一个正在运行的实例（持有写者租约且 DB 中有 running 任务）。
	cmd := exec.Command(os.Args[0], "-test.run=^TestCoreC6HelperHoldingRunningTask$")
	cmd.Env = append(os.Environ(),
		"CORMORANT_C6_HELPER=1",
		"CORMORANT_C6_DB="+dbPath,
		"CORMORANT_C6_READY="+readyPath,
	)
	var hout, herr bytes.Buffer
	cmd.Stdout = &hout
	cmd.Stderr = &herr
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动辅助子进程失败: %v", err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	var taskID domain.TaskID
	readyDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(readyDeadline) {
		b, rerr := os.ReadFile(readyPath)
		if rerr == nil && len(b) > 0 {
			taskID = domain.TaskID(strings.TrimSpace(string(b)))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if taskID == "" {
		t.Fatalf("辅助子进程未就绪: stdout=%s stderr=%s", hout.String(), herr.String())
	}

	getStatusRO := func() (domain.TaskStatus, string) {
		t.Helper()
		ro, err := app.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatalf("OpenReadOnly 失败: %v", err)
		}
		defer ro.Close()
		d, err := ro.Service().GetTask(ctx, taskID)
		if err != nil {
			t.Fatalf("GetTask 失败: %v", err)
		}
		return d.Status, d.FailReason
	}

	if st, _ := getStatusRO(); st != domain.TaskStatusRunning {
		t.Fatalf("基线任务状态应为 running，实际 %s", st)
	}

	// 1. 在辅助子进程存活运行期间，用真实 CLI 子进程执行 history --json：不得干扰 running 任务。
	histCmd := exec.Command(cliBin, "history", "--json", "-n", "50")
	histCmd.Env = os.Environ()
	hOut, err := histCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("对端存活期间执行 cormorant history 失败: %v\n%s", err, string(hOut))
	}
	var histRows []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(hOut, &histRows); err != nil {
		t.Fatalf("history --json 解析失败: %v\n%s", err, string(hOut))
	}
	foundInCLI := false
	for _, r := range histRows {
		if domain.TaskID(r.ID) == taskID {
			foundInCLI = true
			if r.Status != "running" {
				t.Errorf("真实 CLI history 后任务状态应仍 running，返回 %s", r.Status)
			}
		}
	}
	if !foundInCLI {
		t.Fatalf("history --json 未返回目标 running 任务 %s: %s", taskID, string(hOut))
	}
	if st, reason := getStatusRO(); st != domain.TaskStatusRunning {
		t.Fatalf("真实 CLI history 不得改写对端 running 任务: %s(%s)", st, reason)
	}

	// 2. 包级 app.History / app.HistoryView 只读查询同样不得干扰。
	sumList, err := app.History(ctx, dbPath, 50)
	if err != nil {
		t.Fatalf("app.History 失败: %v", err)
	}
	foundSum := false
	for _, s := range sumList {
		if s.ID == taskID {
			foundSum = true
			if s.Status != domain.TaskStatusRunning {
				t.Errorf("app.History 返回非 running 状态: %s", s.Status)
			}
		}
	}
	if !foundSum {
		t.Fatalf("app.History 未找到任务 %s", taskID)
	}
	viewList, err := app.HistoryView(ctx, dbPath, 50)
	if err != nil {
		t.Fatalf("app.HistoryView 失败: %v", err)
	}
	foundView := false
	for _, v := range viewList {
		if v.ID == taskID {
			foundView = true
			if string(v.Status) != "running" {
				t.Errorf("app.HistoryView 返回非 running 状态: %s", v.Status)
			}
		}
	}
	if !foundView {
		t.Fatalf("app.HistoryView 未找到任务 %s", taskID)
	}

	// 3. 第二个完整 app.Open（模拟第二个 GUI/MCP/CLI 运行时在另一个实例存活时打开同一库）
	//    不得触发 recoverInterrupted 或 Service.Recover 杀死对端 running 任务。
	rtSecond, err := app.Open(app.Options{DBPath: dbPath, Fingerprint: testFingerprint(t)})
	if err != nil {
		t.Fatalf("第二个 app.Open 失败: %v", err)
	}
	dInSecond, err := rtSecond.Service().GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("第二个 Runtime GetTask 失败: %v", err)
	}
	if dInSecond.Status != domain.TaskStatusRunning {
		t.Errorf("第二个 app.Open 不得将存活进程的 running 任务恢复为 %s(%s)", dInSecond.Status, dInSecond.FailReason)
	}
	if err := rtSecond.Close(); err != nil {
		t.Fatal(err)
	}
	if st, reason := getStatusRO(); st != domain.TaskStatusRunning {
		t.Fatalf("关闭第二个 Runtime 后任务仍应 running: %s(%s)", st, reason)
	}

	// 4. 强杀辅助子进程（模拟进程崩溃：从不执行 Close，running 行残留在 DB 中）。
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("强杀辅助子进程失败: %v", err)
	}
	_ = cmd.Wait()
	killed = true

	// 4a. 纯只读查询在崩溃后也只读取持久化事实（不在只读路径上做隐式写恢复）。
	if st, _ := getStatusRO(); st != domain.TaskStatusRunning {
		t.Fatalf("强杀后 OpenReadOnly 应如实返回残留 running（不隐式写库），实际 %s", st)
	}

	// 4b. 原持有进程已死亡、内核释放租约后，下一次正常 app.Open 必须恢复该孤儿任务。
	rtAfter, err := app.Open(app.Options{DBPath: dbPath, Fingerprint: testFingerprint(t)})
	if err != nil {
		t.Fatalf("进程崩溃后重开 app.Open 失败: %v", err)
	}
	defer rtAfter.Close()
	dRecovered, err := rtAfter.Service().GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if dRecovered.Status != domain.TaskStatusFailed || dRecovered.FailReason != domain.FailReasonInterrupted {
		t.Fatalf("进程退出后孤儿 running 应恢复为 failed(interrupted)，实际 %s(%s)", dRecovered.Status, dRecovered.FailReason)
	}
}
