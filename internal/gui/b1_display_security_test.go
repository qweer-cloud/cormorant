//go:build windows

package gui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

func assertB1GUINoUnsafeRunes(t *testing.T, label, s string) {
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
			t.Fatalf("%s 含未中和 bidi/格式控制符 U+%04X: %q", label, r, s)
		}
	}
}

// TestB1GUIScanErrorNeutralizedAndUnderlyingRawUntouched 覆盖 B1-C：
// Scan 初始化失败与扫描失败返回的错误文本经展示中和、不掩码秘密值，且不修改底层原始内容。
func TestB1GUIScanErrorNeutralizedAndUnderlyingRawUntouched(t *testing.T) {
	t.Run("扫描失败路径含ESC_CSI_OSC_bidi时错误已中和且落库InputPath保持原文", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
		dbPath := filepath.Join(dir, "gui-b1.db")
		t.Setenv("CORMORANT_DB", dbPath)

		badPath := filepath.Join(dir, "中文不存在路径-\x1b[31mRED\x1b]0;guiTitle\x07-\u009b31m-\u202e反转-13912345678.har")
		rep, err := Scan([]string{badPath}, ScanOptions{})
		if err == nil {
			t.Fatalf("不存在路径 Scan 应返回错误，实际 rep=%v", rep)
		}
		assertB1GUINoUnsafeRunes(t, "Scan 返回 error", err.Error())
		if strings.Contains(err.Error(), "***") {
			t.Errorf("Scan 错误文本不得把秘密掩码为 ***: %q", err.Error())
		}

		// 底层持久化字段未被展示中和改写：scan_tasks.input_path 仍等于原始 badPath（含原始 ESC/bidi）。
		st, serr := sqlite.Open(dbPath)
		if serr != nil {
			t.Fatalf("sqlite.Open: %v", serr)
		}
		defer st.Close()
		uow, berr := st.Begin(context.Background())
		if berr != nil {
			t.Fatalf("Begin: %v", berr)
		}
		defer uow.Rollback()
		tasks, lerr := uow.Tasks().List(context.Background(), domain.TaskFilter{Limit: 50})
		if lerr != nil {
			t.Fatalf("Tasks().List: %v", lerr)
		}
		foundRaw := false
		for _, task := range tasks {
			rec := task.Record()
			if strings.Contains(rec.InputPath, "13912345678") {
				if rec.InputPath == badPath {
					foundRaw = true
				} else {
					t.Errorf("落库 InputPath 被展示中和改写:\ngot  %q\nwant %q", rec.InputPath, badPath)
				}
			}
		}
		if !foundRaw {
			t.Fatalf("数据库中应存在 InputPath 完全等于原始 badPath 的任务记录（共 %d 个任务）", len(tasks))
		}
	})

	t.Run("初始化失败分支错误经中和且原始环境变量不被修改", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec2"))
		rawDB := filepath.Join(dir, "非法\x1b[31m\u202e库名?mode=memory.db")
		t.Setenv("CORMORANT_DB", rawDB)

		_, err := Scan([]string{"testdata"}, ScanOptions{})
		if err == nil {
			t.Fatal("非法 CORMORANT_DB 路径应使 Scan 初始化失败")
		}
		assertB1GUINoUnsafeRunes(t, "Scan 初始化失败 error", err.Error())
		if got := os.Getenv("CORMORANT_DB"); got != rawDB {
			t.Errorf("底层原始输入不应被展示中和改写: got %q want %q", got, rawDB)
		}
	})
}

// TestB1GUICancelFailureAndAuxStatusNeutralized 覆盖取消失败状态与进度/终态失败原因展示。
func TestB1GUICancelFailureAndAuxStatusNeutralized(t *testing.T) {
	rawMsg := "底层取消错误：\x1b[31mRED\x1b[0m \x1b]0;cancelTitle\x07 \u009b31mC1CSI \u202e反转\u2066隔离 " +
		"手机号13912345678 密码RawGUICancelPass88 正常中文说明"
	origErr := errors.New(rawMsg)

	got := cancelFailureStatusText(origErr)
	if !strings.HasPrefix(got, "取消失败：") {
		t.Errorf("取消失败状态应保留提示前缀: %q", got)
	}
	assertB1GUINoUnsafeRunes(t, "cancelFailureStatusText", got)
	for _, w := range []string{"13912345678", "RawGUICancelPass88", "底层取消错误", "正常中文说明"} {
		if !strings.Contains(got, w) {
			t.Errorf("取消失败展示文本应保留原始秘密与可读文本 %q: %q", w, got)
		}
	}
	if origErr.Error() != rawMsg {
		t.Errorf("展示中和不得修改底层原始 error 内容: got %q want %q", origErr.Error(), rawMsg)
	}

	// 进度/终态事件状态栏同样经 safeAuxDisplay 中和 FailReason。
	ev := service.Event{Type: service.EventStatus, TaskID: domain.TaskID("t-b1"), Status: domain.TaskStatusFailed, FailReason: rawMsg}
	prog := progressStatusText(ev, "fallback")
	assertB1GUINoUnsafeRunes(t, "progressStatusText", prog)
	if !strings.Contains(prog, "13912345678") || !strings.Contains(prog, "RawGUICancelPass88") {
		t.Errorf("进度状态栏 FailReason 应中和控制字符但保留秘密原文: %q", prog)
	}

	// 普通中文/路径/错误文本完全不变。
	normal := `普通中文错误：无法打开文件 C:\测试目录\a.txt`
	if s := safeAuxDisplay(normal); s != normal {
		t.Errorf("普通文本不应被改变: got %q want %q", s, normal)
	}

	// 静态守卫：确保 onCancel 真实调用 cancelFailureStatusText，不再直接拼接未中和的 cerr.Error()。
	src, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatalf("读取 gui/app.go 失败: %v", err)
	}
	code := string(src)
	if !strings.Contains(code, "s.status = cancelFailureStatusText(cerr)") {
		t.Error("onCancel 必须通过 cancelFailureStatusText(cerr) 设置取消失败状态")
	}
	if strings.Contains(code, `s.status = "取消失败：" + cerr.Error()`) {
		t.Error("onCancel 不得再直接拼接未中和的 cerr.Error()")
	}
	// Scan 包同样静态确认所有错误构造经过 report.SanitizeDisplay。
	sScan, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatalf("读取 gui/scan.go 失败: %v", err)
	}
	if strings.Contains(string(sScan), "err.Error())") && strings.Contains(string(sScan), "%s\", err.Error())") {
		t.Error("gui/scan.go 不应再把未中和的 err.Error() 直接放进展示错误")
	}
}

// TestB1GUIRawFirstValuesContextAndExportUnaffected 覆盖 B1-D 的 GUI 侧：
// Scan 返回的 Finding.Value / Evidence Context 原始不变，SQLite 存原始值，Export 4 格式正常。
func TestB1GUIRawFirstValuesContextAndExportUnaffected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "raw.db"))

	const phone = "13912345678"
	const pwd = "B1GUIRawPass998877"
	inFile := filepath.Join(dir, "raw-sample.txt")
	if err := os.WriteFile(inFile, []byte(`{"mobile":"`+phone+`","password":"`+pwd+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Scan([]string{inFile}, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan 正常文件失败: %v", err)
	}
	if rep == nil || len(rep.Findings) == 0 {
		t.Fatal("Scan 应有原始命中")
	}
	foundPhone, foundPwd, hasRawContext := false, false, false
	for _, f := range rep.Findings {
		if f.Value == phone {
			foundPhone = true
		}
		if strings.Contains(f.Value, pwd) {
			foundPwd = true
		}
		for _, loc := range f.Locations {
			if strings.Contains(loc.Context, pwd) || strings.Contains(loc.Context, phone) {
				hasRawContext = true
			}
		}
	}
	if !foundPhone || !foundPwd || !hasRawContext {
		t.Fatalf("Scan 应返回原始手机号、原始密码及原始上下文: phone=%v pwd=%v ctx=%v", foundPhone, foundPwd, hasRawContext)
	}

	// 落库物理列存原始密码。
	rawDB, err := os.ReadFile(filepath.Join(dir, "raw.db"))
	if err != nil || !strings.Contains(string(rawDB), pwd) {
		t.Fatalf("SQLite 主库应持久化原始密码: err=%v", err)
	}

	// GUI 4 种导出格式保留原始值。
	for format := 0; format < 4; format++ {
		out := filepath.Join(dir, []string{"r.csv", "r.json", "r.md", "r.html"}[format])
		if err := writeReportFile(out, format, rep); err != nil {
			t.Fatalf("writeReportFile format=%d: %v", format, err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if format == 2 {
			s = strings.ReplaceAll(s, `\`, "")
		}
		if !strings.Contains(s, phone) {
			t.Errorf("格式 %d 导出应包含原始手机号", format)
		}
	}
}
