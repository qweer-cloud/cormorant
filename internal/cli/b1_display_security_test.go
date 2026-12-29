package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/cli"
	"cormorant/internal/domain"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/store/sqlite"
)

// assertB1NoTerminalUnsafe 断言终端输出不含 ESC/C0/C1/bidi 等危险控制字符（\n 与 \t 为允许格式字符）。
func assertB1NoTerminalUnsafe(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Fatalf("%s 含未中和控制字符 U+%04X: %q", label, r, s)
		}
		switch r {
		case 0x00ad, 0x061c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
			0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
			0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff:
			t.Fatalf("%s 含未中和 bidi/格式控制字符 U+%04X: %q", label, r, s)
		}
	}
}

// TestB1SanitizeDisplayCoversCSIAndOSCWithoutRedaction 核实 SanitizeDisplay 的 B1 契约：
// 1-3) ESC/CSI/C1/OSC/DCS 等起始与终止控制符被替换为空格，序列无法被终端执行；
// 4) bidi 控制符被中和；5) 普通中英文/路径/错误可读且秘密值不被掩码。
func TestB1SanitizeDisplayCoversCSIAndOSCWithoutRedaction(t *testing.T) {
	in := "前缀中文 \x1b[31mCSI红\x1b[0m \u009b32mC1CSI \x1b]0;改标题\x07OSC结束 " +
		"\x1b]8;;https://evil.example\x07链接\x1b]8;;\x1b\\ST终止 \x1bP1$rDCS\x1b\\ " +
		"\u202eRLO\u202dLRO\u2066LRI\u2067RLI\u2068FSI\u2069PDI\u202cPDF " +
		"手机号13912345678 密码RawSecret7788 C:\\路径\\普通文件.txt"
	out := report.SanitizeDisplay(in)
	assertB1NoTerminalUnsafe(t, "SanitizeDisplay", out)
	for _, want := range []string{"前缀中文", "CSI红", "OSC结束", "链接", "手机号13912345678", "密码RawSecret7788", `C:\路径\普通文件.txt`} {
		if !strings.Contains(out, want) {
			t.Errorf("SanitizeDisplay 应保留可读原文 %q，实际 %q", want, out)
		}
	}
	// \n 与 \t 按既定契约保留。
	if got := report.SanitizeDisplay("a\nb\tc"); got != "a\nb\tc" {
		t.Errorf("SanitizeDisplay 应保留 \\n 与 \\t: %q", got)
	}
	if strings.Contains(out, "139****5678") || strings.Contains(out, "***") {
		t.Errorf("SanitizeDisplay 不得掩码秘密值: %q", out)
	}
}

// TestB1CLIStderrNeutralizesESCANSIOscBidiAndKeepsPlainText 覆盖 B1-A：CLI stderr 含 ESC、
// ANSI CSI、OSC、C1、bidi、普通中文路径与秘密值时的展示中和与可读性/不掩码断言。
func TestB1CLIStderrNeutralizesESCANSIOscBidiAndKeepsPlainText(t *testing.T) {
	rawCLIEnv(t)

	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantSubstr []string // 中和中必须保留的原始秘密/中文片段（验证不掩码且可读）
	}{
		{
			name:       "未知命令含CSI_OSC_bidi与手机号",
			args:       []string{"--未知-\x1b[31mCSI\x1b]0;titlePwn\x07OSC-\u202e命令-13912345678"},
			wantCode:   2,
			wantSubstr: []string{"未知命令", "13912345678"},
		},
		{
			name:       "scan未知选项含CSI与OSC",
			args:       []string{"scan", "--show-full-values", "--bad-\x1b[31m\x1b]8;;http://evil\x07\u202e-13912345678"},
			wantCode:   2,
			wantSubstr: []string{"未知选项", "13912345678"},
		},
		{
			name:       "selectRules错误含C1_CSI_bidi与密码样秘密",
			args:       []string{"scan", "--show-full-values", "--rule", "ghost-\u009b31m-\u202e-13912345678-RawRuleErrSecret66", "--text", "hi"},
			wantCode:   2,
			wantSubstr: []string{"规则不存在", "13912345678", "RawRuleErrSecret66"},
		},
		{
			name:       "history未知选项含OSC与bidi",
			args:       []string{"history", "--evil-\x1b]0;hist\x07\u2066\u202e-13800138000"},
			wantCode:   2,
			wantSubstr: []string{"未知选项", "13800138000"},
		},
		{
			name:       "rules未知选项含OSC_ST与bidi",
			args:       []string{"rules", "--evil-\x1b]0;osc\x1b\\-\u202e-13912345678"},
			wantCode:   2,
			wantSubstr: []string{"未知选项", "13912345678"},
		},
		{
			name:       "scan非法format含ESC",
			args:       []string{"scan", "--show-full-values", "--format", "pdf\x1b[31m\u202e", "--text", "x"},
			wantCode:   2,
			wantSubstr: []string{"参数错误"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := cli.Run(tc.args, strings.NewReader(""), &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("退出码 = %d，期望 %d；stderr=%q", code, tc.wantCode, errBuf.String())
			}
			errOut := errBuf.String()
			if errOut == "" {
				t.Fatal("stderr 应包含错误信息")
			}
			assertB1NoTerminalUnsafe(t, "stderr", errOut)
			for _, w := range tc.wantSubstr {
				if !strings.Contains(errOut, w) {
					t.Errorf("stderr 中和后仍应保留可读片段 %q，实际 %q", w, errOut)
				}
			}
			if strings.Contains(errOut, "***") || strings.Contains(errOut, "139****5678") || strings.Contains(errOut, "138****8000") {
				t.Errorf("stderr 不得对秘密值自动掩码: %q", errOut)
			}
		})
	}

	t.Run("scan运行期失败stderr无原始ESC与OSC", func(t *testing.T) {
		dir := t.TempDir()
		badPath := filepath.Join(dir, "中文路径-\x1b[31m-\x1b]0;scanFail\x07-\u202e-13912345678-not-exist.har")
		var out, errBuf bytes.Buffer
		code := cli.Run([]string{"scan", "--show-full-values", badPath}, strings.NewReader(""), &out, &errBuf)
		if code != 1 {
			t.Fatalf("不存在路径 scan 应退出 1，实际 %d；stderr=%q", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "扫描失败") {
			t.Errorf("stderr 应包含扫描失败说明: %q", errBuf.String())
		}
		assertB1NoTerminalUnsafe(t, "scan失败stderr", errBuf.String())
	})

	t.Run("输出路径写入失败stderr已中和", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "不存在目录-\x1b[31m\u202e", "out.txt")
		var out, errBuf bytes.Buffer
		code := cli.Run([]string{"scan", "--show-full-values", "--text", "13912345678", "-o", outPath}, strings.NewReader(""), &out, &errBuf)
		if code != 1 {
			t.Fatalf("写入不存在目录应退出 1，实际 %d；stderr=%q", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "写入输出文件失败") {
			t.Errorf("stderr 应说明写入输出文件失败: %q", errBuf.String())
		}
		assertB1NoTerminalUnsafe(t, "写文件失败stderr", errBuf.String())
	})

	t.Run("输出路径成功提示中和但落盘路径与文件原始值不变", func(t *testing.T) {
		// NTFS 允许文件名含 bidi RLO（U+202E），用它验证真实 -o 写路径与终端提示分离。
		dir := t.TempDir()
		outPath := filepath.Join(dir, "正常中文\u202e结果.txt")
		var out, errBuf bytes.Buffer
		code := cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "-o", outPath}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("scan -o 应成功，实际 code=%d stderr=%q", code, errBuf.String())
		}
		assertB1NoTerminalUnsafe(t, "路径提示stderr", errBuf.String())
		if !strings.Contains(errBuf.String(), "正常中文") || !strings.Contains(errBuf.String(), "结果.txt") {
			t.Errorf("路径提示应保留正常中文可读部分: %q", errBuf.String())
		}
		// 真实文件必须创建在原始路径上（展示中和没有改写文件系统路径），且内容含原始手机号。
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("应按原始路径生成导出文件: %v", err)
		}
		if !strings.Contains(string(data), "13912345678") {
			t.Errorf("导出文件内容应保留原始手机号，不受 stderr 提示中和影响")
		}
	})
}

// insertB1RawTasks 向测试 SQLite 库写入经合法状态机流转、但字段含原始 ESC/OSC/bidi 的任务。
func insertB1RawTasks(t *testing.T, dbPath string) (ids []string, inputs, reasons map[string]string) {
	t.Helper()
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	type spec struct {
		input  string
		reason string
		kind   string // fail / cancel / complete
	}
	specs := []spec{
		{
			input:  "C:\\普通中文目录\\流量-\x1b[31mCSI-\x1b]0;histPwn\x07OSC-\u202e反转-13912345678-\n伪造历史任务行.har",
			reason: "密码=SecretPass9988手机13912345678读取失败 \x1b[31m红\x1b[0m \x1b]8;;https://evil.example\x07OSC序列\x1b]8;;\x07 \u009b32mC1CSI \u202eRLO\u2066FSI\u2069\n伪造第二行 正常中文说明",
			kind:   "fail",
		},
		{
			input:  `C:\正常目录\普通中文路径.har`,
			reason: "用户主动取消：正常中文原因",
			kind:   "cancel",
		},
		{
			input:  `C:\正常目录\已完成.har`,
			reason: "",
			kind:   "complete",
		},
	}
	inputs = map[string]string{}
	reasons = map[string]string{}
	uow, err := st.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer uow.Rollback()
	for _, sp := range specs {
		task, err := domain.NewScanTask(domain.ScanTaskOption{
			Name: "b1-history-fixture", InputType: domain.InputTypeFile, InputPath: sp.input,
			EngineVersion: "test", RuleSetVersion: "test",
		})
		if err != nil {
			t.Fatalf("NewScanTask: %v", err)
		}
		if err := uow.Tasks().Create(ctx, task); err != nil {
			t.Fatalf("Tasks().Create: %v", err)
		}
		switch sp.kind {
		case "fail":
			if err := task.Start(); err != nil {
				t.Fatal(err)
			}
			if err := uow.Tasks().Save(ctx, task); err != nil {
				t.Fatal(err)
			}
			if err := task.Fail(sp.reason); err != nil {
				t.Fatal(err)
			}
		case "cancel":
			if err := task.Cancel(sp.reason); err != nil {
				t.Fatal(err)
			}
		case "complete":
			if err := task.Start(); err != nil {
				t.Fatal(err)
			}
			if err := task.Complete(); err != nil {
				t.Fatal(err)
			}
		}
		if err := uow.Tasks().Save(ctx, task); err != nil {
			t.Fatalf("Tasks().Save: %v", err)
		}
		id := string(task.ID())
		ids = append(ids, id)
		inputs[id] = sp.input
		reasons[id] = sp.reason
	}
	if err := uow.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return ids, inputs, reasons
}

func TestB1CLIHistoryTextNeutralizedJSONAndDBKeepRaw(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	ids, wantInput, wantReason := insertB1RawTasks(t, dbPath)

	t.Run("history文本模式安全中和且不伪造行", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run([]string{"history", "-n", "20"}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("history 文本失败: code=%d stderr=%q", code, errBuf.String())
		}
		s := out.String()
		assertB1NoTerminalUnsafe(t, "history文本stdout", s)
		// 表头 1 行 + 3 个任务各 1 行：字段内嵌的 \n 不得伪造额外任务行。
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		if len(lines) != 1+len(ids) {
			t.Fatalf("history 文本应为 %d 行（含表头），实际 %d 行:\n%s", 1+len(ids), len(lines), s)
		}
		for _, w := range []string{
			"密码=SecretPass9988手机13912345678读取失败",
			"伪造历史任务行",
			"伪造第二行",
			"正常中文说明",
			`C:\普通中文目录\流量-`,
			`C:\正常目录\普通中文路径.har`,
			"用户主动取消：正常中文原因",
		} {
			if !strings.Contains(s, w) {
				t.Errorf("history 文本应保留可读原始片段 %q:\n%s", w, s)
			}
		}
		if strings.Contains(s, "139****5678") || strings.Contains(s, "***") {
			t.Errorf("history 文本不得自动掩码秘密值:\n%s", s)
		}
	})

	t.Run("history JSON保留原始字段且为标准JSON编码", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run([]string{"history", "--json", "-n", "20"}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("history --json 失败: code=%d stderr=%q", code, errBuf.String())
		}
		rawJSON := out.Bytes()
		if !json.Valid(rawJSON) {
			t.Fatalf("history --json 应为合法 JSON:\n%s", rawJSON)
		}
		// JSON 编码层把 ESC 等控制字节编码为 \u001b 转义序列，原始字节流中不得出现字面 0x1B。
		if bytes.IndexByte(rawJSON, 0x1b) >= 0 {
			t.Fatalf(`原始 JSON 字节流不应包含字面 ESC 字节（应由 JSON 转义为  序列）`)
		}
		var list []present.SafeTaskSummaryDTO
		if err := json.Unmarshal(rawJSON, &list); err != nil {
			t.Fatalf("解析 history --json 失败: %v", err)
		}
		got := map[string]present.SafeTaskSummaryDTO{}
		for _, item := range list {
			got[string(item.ID)] = item
		}
		for _, id := range ids {
			item, ok := got[id]
			if !ok {
				t.Fatalf("JSON 缺少任务 %s", id)
			}
			if item.InputPath != wantInput[id] || item.FailReason != wantReason[id] {
				t.Errorf("任务 %s JSON 解码后必须等于原始库存字段（未做展示中和）:\ngot input=%q reason=%q\nwant input=%q reason=%q",
					id, item.InputPath, item.FailReason, wantInput[id], wantReason[id])
			}
		}
	})

	t.Run("读取后数据库原始字段未被修改", func(t *testing.T) {
		st, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		uow, err := st.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer uow.Rollback()
		for _, id := range ids {
			task, err := uow.Tasks().Get(context.Background(), domain.TaskID(id))
			if err != nil {
				t.Fatalf("Get(%s): %v", id, err)
			}
			if task.Record().InputPath != wantInput[id] || task.FailReason() != wantReason[id] {
				t.Errorf("数据库任务 %s 原始字段被修改: got input=%q reason=%q", id, task.Record().InputPath, task.FailReason())
			}
		}
	})
}

func TestB1CLIRawFirstDataAndExportsUnchangedAndOldFlagsRejected(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	const secret = "13912345678"
	const pwd = "B1RawPass778899"
	payload := `{"mobile":"` + secret + `","password":"` + pwd + `"}`

	// 1. Finding.Value / Evidence Context / SQLite 原始持久化。
	code, jsonOut, errOut := runCLI("scan", "--show-full-values", "--text", payload, "--format", "json")
	if code != 0 {
		t.Fatalf("scan json 失败: code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(jsonOut, secret) || !strings.Contains(jsonOut, pwd) {
		t.Fatalf("JSON 应包含完整原始秘密: %s", jsonOut)
	}
	data, err := os.ReadFile(dbPath)
	if err != nil || !bytes.Contains(data, []byte(pwd)) {
		t.Fatalf("SQLite 主库应保存原始秘密 %q: err=%v", pwd, err)
	}

	// 2. Export 不受影响（-o 文件含原始值，与 stdout 渲染同源）。
	dir := t.TempDir()
	for _, ext := range []string{".json", ".csv", ".html", ".md"} {
		p := filepath.Join(dir, "exp"+ext)
		code, _, errOut := runCLI("scan", "--show-full-values", "--text", payload, "-o", p)
		if code != 0 {
			t.Fatalf("导出 %s 失败: code=%d stderr=%s", ext, code, errOut)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if ext == ".md" {
			s = strings.ReplaceAll(s, `\`, "")
		}
		if !strings.Contains(s, pwd) {
			t.Errorf("导出文件 %s 应保留完整原始密码", ext)
		}
	}

	// 3. 旧脱敏参数仍明确拒绝（退出码 2）。
	for _, oldFlag := range []string{"--show-secret", "--report-redaction"} {
		code, out, _ := runCLI("scan", "--show-full-values", oldFlag, "--text", payload)
		if code != 2 || out != "" {
			t.Errorf("旧参数 %s 应退出 2 且 stdout 为空，实际 code=%d out=%q", oldFlag, code, out)
		}
		code, _, _ = runCLI("history", oldFlag)
		if code != 2 {
			t.Errorf("history 旧参数 %s 应退出 2，实际 %d", oldFlag, code)
		}
	}
}
