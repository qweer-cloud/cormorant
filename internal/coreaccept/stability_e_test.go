package coreaccept_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/report"
)

// TestAccept_E_ManySmallFilesScaleAndMemory 端到端验证 2,000 个分散在多级子目录的小 JS 文件：
// 每个文件含 1 个独立凭据与 1 个独立 fetch 端点，预期 4,000 条 Finding 全部持久化、零丢失，
// 并记录扫描墙钟耗时、堆内存增量与 GC 次数（预算是契约而非靠压低上限通过）。
func TestAccept_E_ManySmallFilesScaleAndMemory(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "many")
	const nFiles = 2000
	for i := 0; i < nFiles; i++ {
		sub := filepath.Join(rootDir, fmt.Sprintf("d%02d", i/50), fmt.Sprintf("s%02d", (i/10)%5))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		content := fmt.Sprintf("const cfg%d = \"password=ScaleCred%04dAbc!\";\nfetch(\"/api/scale/%d/items\", {method:\"GET\"});\n", i, i, i)
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("m%04d.js", i)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "many.db"), nil)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	_, detail, fs, evs, scanErr := runRuntimeScan(t, rt, app.ScanRequest{
		Name: "scale-2000-files", InputPaths: []string{rootDir},
	})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&m1)

	if scanErr != nil {
		t.Fatalf("2,000 文件扫描返回错误: %v", scanErr)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("2,000 文件任务应 completed，实际 %s fail=%s warns=%v", detail.Status, detail.FailReason, detail.Warnings)
	}
	// 每文件 1 个独立凭据 + 1 个独立 js_api_endpoint，共 4,000 个不同 (rule,value) -> 4,000 行 Finding。
	if len(fs) != 2*nFiles {
		t.Fatalf("Finding 结果丢失或异常膨胀: got=%d want=%d", len(fs), 2*nFiles)
	}
	if detail.TotalFindings != len(fs) {
		t.Fatalf("TotalFindings=%d != 明细行数 %d", detail.TotalFindings, len(fs))
	}
	// TaskReport 报告侧也不能丢行。
	rep, err := rt.TaskReport(t.Context(), detail.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != len(fs) || rep.Stats.Findings != len(fs) {
		t.Fatalf("TaskReport 结果行数不一致: rep.Findings=%d Stats.Findings=%d fs=%d", len(rep.Findings), rep.Stats.Findings, len(fs))
	}
	t.Logf("E-scale measured: files=%d elapsed=%v findings=%d evidence=%d heap_alloc_delta=%.2fMiB total_alloc=%.2fMiB num_gc_delta=%d",
		nFiles, elapsed, len(fs), len(evs), float64(int64(m1.HeapAlloc)-int64(m0.HeapAlloc))/(1024*1024),
		float64(m1.TotalAlloc-m0.TotalAlloc)/(1024*1024), m1.NumGC-m0.NumGC)
}

// TestAccept_E_CancelTimelinessBuiltins 用内置规则扫描密集凭据文本，在 running 后立即取消，
// 测量从 Cancel 到任务落库为 cancelled 终态的时延，并核对已落库 Finding 一条不丢。
func TestAccept_E_CancelTimelinessBuiltins(t *testing.T) {
	dir := t.TempDir()
	// 构造 40 个 512 KiB 文件（共 20 MiB），值高度重复避免 DB 行爆炸但保持正则与上下文计算密集。
	unit := `password="CancelKeepPassw0rd!" token="CancelToken123456" cookie="session_id=AbcdEfgh1234Ijkl7890MNOP" ` + "\n"
	var lineB strings.Builder
	for lineB.Len() < 512*1024 {
		lineB.WriteString(unit)
	}
	chunk := lineB.String()
	for i := 0; i < 40; i++ {
		p := filepath.Join(dir, fmt.Sprintf("f%02d.txt", i))
		if err := os.WriteFile(filepath.Join(p), []byte(chunk), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "cancel.db"), nil)
	run, err := rt.Start(t.Context(), app.ScanRequest{Name: "cancel-timeliness", InputPaths: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	svc := rt.Service()
	// 等到任务真正进入 running（进入扫描而非仍 pending）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		d, gerr := svc.GetTask(t.Context(), run.TaskID)
		if gerr == nil && d.Status == domain.TaskStatusRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cStart := time.Now()
	cerr := svc.Cancel(t.Context(), run.TaskID, "core-acceptance-cancel")
	if cerr != nil {
		t.Fatalf("Cancel 返回错误: %v", cerr)
	}
	wctx, wcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer wcancel()
	_ = svc.Wait(wctx, run.TaskID)
	d, gerr := svc.GetTask(t.Context(), run.TaskID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	cancelElapsed := time.Since(cStart)
	if d.Status != domain.TaskStatusCancelled || !d.Status.IsTerminal() {
		t.Fatalf("取消后应为 cancelled 终态，实际 %s fail=%s", d.Status, d.FailReason)
	}
	fs, _ := svc.ListFindings(t.Context(), domain.FindingFilter{TaskID: run.TaskID})
	if d.TotalFindings != len(fs) {
		t.Fatalf("取消落库一致性破坏: TotalFindings=%d len(fs)=%d", d.TotalFindings, len(fs))
	}
	if cancelElapsed > 5*time.Second {
		t.Fatalf("内置规则取消响应过慢: %v（期望 < 5s）", cancelElapsed)
	}
	t.Logf("E-cancel immediate measured: cancel_to_terminal=%v status=%s persisted_findings=%d total_findings_field=%d",
		cancelElapsed, d.Status, len(fs), d.TotalFindings)

	// 第二轮：先让扫描运行 120ms 落库部分批次，再取消以验证在途工作取消时延与部分结果保留。
	run2, err := rt.Start(t.Context(), app.ScanRequest{Name: "cancel-midflight", InputPaths: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	mStart := time.Now()
	if err := svc.Cancel(t.Context(), run2.TaskID, "midflight-cancel"); err != nil {
		t.Fatalf("midflight Cancel 失败: %v", err)
	}
	_ = svc.Wait(wctx, run2.TaskID)
	d2, gerr := svc.GetTask(t.Context(), run2.TaskID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	mElapsed := time.Since(mStart)
	if d2.Status != domain.TaskStatusCancelled || !d2.Status.IsTerminal() {
		t.Fatalf("中途取消后应为 cancelled 终态，实际 %s fail=%s", d2.Status, d2.FailReason)
	}
	fs2, _ := svc.ListFindings(t.Context(), domain.FindingFilter{TaskID: run2.TaskID})
	if d2.TotalFindings != len(fs2) {
		t.Fatalf("中途取消落库计数不一致: TotalFindings=%d len(fs2)=%d", d2.TotalFindings, len(fs2))
	}
	if mElapsed > 5*time.Second {
		t.Fatalf("中途取消响应过慢: %v", mElapsed)
	}
	t.Logf("E-cancel midflight measured: cancel_to_terminal=%v status=%s persisted_findings=%d", mElapsed, d2.Status, len(fs2))
}

// TestAccept_E_MalformedAndDeepInputsNeverCrashBinary 用真实 cormorant.exe 子进程投喂极端异常输入，
// 断言进程绝不 panic/fatal stack overflow（无 Go runtime 崩溃栈、正常退出码）。
func TestAccept_E_MalformedAndDeepInputsNeverCrashBinary(t *testing.T) {
	cliBin, _ := ensureBinaries(t)
	base := t.TempDir()

	// GBK 编码文本（非 UTF-8 中文前缀 + ASCII 密码），验证转码通道不崩溃且密码完整提取。
	gbkPrefix := []byte{0xc3, 0xdc, 0xc2, 0xeb, 0xa3, 0xba} // “密码：” 的 GBK 编码
	gbkContent := append(append(gbkPrefix, []byte(`password="GbkTranscodePass88!"`)...), []byte("\n")...)

	cases := []struct {
		name        string
		ext         string
		content     []byte
		wantExit    int    // 精确期望退出码：有有效可扫描输入=0；纯不可解析输入按契约失败关闭=1
		mustHaveVal string // 期望在 JSON 报告中出现的精确 Finding Value（可为空表示不断言具体值）
		forbidPanic bool
	}{
		{
			name: "deep_js_50k_parens_and_tail_fetch", ext: ".js",
			content:     []byte("const x = " + strings.Repeat("(", 50000) + "1" + strings.Repeat(")", 50000) + ";\nfetch(\"/api/after/deep50k\");\n"),
			wantExit:    0,
			mustHaveVal: "/api/after/deep50k",
		},
		{
			name: "deep_js_50k_arrays_and_tail_fetch", ext: ".js",
			content:     []byte("const x = " + strings.Repeat("[", 50000) + "1" + strings.Repeat("]", 50000) + ";\nfetch(\"/api/after/deeparr50k\");\n"),
			wantExit:    0,
			mustHaveVal: "/api/after/deeparr50k",
		},
		{
			// 同一 HAR 内 entry 0 正常、entry 1 超深 junk（12,000 层）——单条损坏隔离，好 entry 保留。
			name: "mixed_har_one_good_one_deep12000", ext: ".har",
			content:     []byte(`{"log":{"entries":[{"request":{"method":"POST","url":"https://deep.example.invalid/good"},"response":{"status":200,"content":{"text":"password=GoodEntryBesideDeep99"}}},{"request":{"url":"https://deep.example.invalid/deep"},"junk":` + strings.Repeat("[", 12000) + strings.Repeat("]", 12000) + `}]}}`),
			wantExit:    0,
			mustHaveVal: "GoodEntryBesideDeep99",
		},
		{
			// 整份 HAR 所有 entry 均超深损坏 -> 0 可扫描内容 -> ErrNoInputs 干净失败关闭（退出 1），不降级纯文本。
			name:        "all_entries_deep_har_json_12000_failclosed",
			ext:         ".har",
			content:     []byte(`{"log":{"entries":[{"request":{"url":"https://deep.example.invalid/ok"},"response":{"status":200,"content":{"text":"password=ShouldNotLeakByPlainFallback1"}},"junk":` + strings.Repeat("[", 12000) + strings.Repeat("]", 12000) + `}]}}`),
			wantExit:    1,
			mustHaveVal: "",
		},
		{
			// 纯二进制/NUL 垃圾文件 -> 识别为二进制跳过 -> ErrNoInputs 干净退出 1。
			name:        "binary_nul_only_failclosed",
			ext:         ".bin",
			content:     bytes.Repeat([]byte{0x00, 0xff, 0xfe, 0x80, 0xc0, 0xaf}, 30000),
			wantExit:    1,
			mustHaveVal: "",
		},
		{
			// 截断在半句字符串中间的损坏 HAR（无完整 entry）-> 干净失败关闭退出 1，不 panic、不拿残片伪造扫描。
			name:        "truncated_har_mid_string_failclosed",
			ext:         ".har",
			content:     []byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.example.invalid/1"},"response":{"status":200,"content":{"text":"password="TruncHarPass1"`),
			wantExit:    1,
			mustHaveVal: "",
		},
		{
			name:        "gbk_transcode_password",
			ext:         ".txt",
			content:     gbkContent,
			wantExit:    0,
			mustHaveVal: "GbkTranscodePass88!",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(base, tc.name+tc.ext)
			if err := os.WriteFile(p, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			env := append(os.Environ(),
				"CORMORANT_SECRET_DIR="+filepath.Join(t.TempDir(), "sec"),
				"CORMORANT_DB="+filepath.Join(t.TempDir(), "cli.db"),
			)
			start := time.Now()
			cmd := exec.Command(cliBin, "scan", "--show-full-values", p, "--format", "json")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			elapsed := time.Since(start)
			s := string(out)
			for _, bad := range []string{"panic:", "fatal error:", "goroutine stack exceeds", "stack overflow", "goroutine 1 [running]"} {
				if strings.Contains(strings.ToLower(s), strings.ToLower(bad)) {
					t.Fatalf("输入 %s 触发进程崩溃特征 %q:\n%.1500s", tc.name, bad, s)
				}
			}
			gotExit := 0
			if err != nil {
				var ee *exec.ExitError
				if ok := errors.As(err, &ee); ok {
					gotExit = ee.ExitCode()
				} else {
					t.Fatalf("CLI 启动/运行异常: %v", err)
				}
			}
			if gotExit != tc.wantExit {
				t.Fatalf("退出码不符合故障隔离/失败关闭契约: got=%d want=%d out=%.1000s", gotExit, tc.wantExit, s)
			}
			if tc.wantExit == 1 {
				if !strings.Contains(s, "扫描失败") {
					t.Fatalf("退出码 1 时应输出明确失败原因: %s", s)
				}
				for _, never := range []string{"ShouldNotLeakByPlainFallback1", "TruncHarPass1"} {
					if strings.Contains(s, never) {
						t.Fatalf("失败关闭任务输出中泄露了已损坏输入的残片 %q: %s", never, s)
					}
				}
				t.Logf("E-abnormal %s: fail-closed clean exit=%d elapsed=%v（无崩溃、无降级伪造提取）", tc.name, gotExit, elapsed)
				return
			}
			trimmed := strings.TrimSpace(s)
			idx := strings.IndexByte(trimmed, '{')
			if idx < 0 {
				t.Fatalf("CLI 未输出 JSON 报告: %s", trimmed)
			}
			var rep report.Report
			if err := json.Unmarshal([]byte(trimmed[idx:]), &rep); err != nil {
				t.Fatalf("CLI JSON 报告不合法: %v\n%.800s", err, trimmed)
			}
			if rep.Findings == nil {
				t.Fatalf("报告 findings 数组不得为 null")
			}
			if tc.mustHaveVal != "" {
				found := false
				for _, f := range rep.Findings {
					if f.Value == tc.mustHaveVal {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("期望保留/提取的 Value %q 未出现在报告中: %+v", tc.mustHaveVal, rep.Findings)
				}
			}
			t.Logf("E-abnormal %s: exit=%d elapsed=%v findings=%d stats_findings=%d must_have=%s OK",
				tc.name, gotExit, elapsed, len(rep.Findings), rep.Stats.Findings, tc.mustHaveVal)
		})
	}
}
