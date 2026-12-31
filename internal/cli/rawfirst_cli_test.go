package cli_test

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/report"
)

func rawCLIEnv(t *testing.T) (dir, dbPath string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath = filepath.Join(dir, "cli-raw.db")
	t.Setenv("CORMORANT_DB", dbPath)
	return dir, dbPath
}

func TestCLIRawFirstDefaultAllFormatsAndJSONParity(t *testing.T) {
	rawCLIEnv(t)
	const pw = "RawCLISecret99"
	const phone = "13912345678"
	input := `{"password":"` + pw + `","mobile":"` + phone + `","email":"cli.raw@corp-mail.cn","refresh_token":"RfCLITok887766"}`

	code, defOut, errOut := runCLI("scan", "--show-full-values", "--text", input)
	if code != 0 {
		t.Fatalf("默认 scan 失败: code=%d stderr=%s", code, errOut)
	}
	for _, w := range []string{pw, phone, "cli.raw@corp-mail.cn", "RfCLITok887766"} {
		if !strings.Contains(defOut, w) {
			t.Errorf("默认文本输出应包含原始值 %q:\n%s", w, defOut)
		}
	}
	if strings.Contains(defOut, "139****5678") {
		t.Errorf("默认文本输出不应含掩码手机号:\n%s", defOut)
	}

	// --json 与普通 --format text 基于相同原始数据。
	code, jsOut, errOut := runCLI("scan", "--show-full-values", "--text", input, "--json")
	if code != 0 {
		t.Fatalf("--json 失败: code=%d stderr=%s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(jsOut), &rep); err != nil {
		t.Fatalf("JSON 输出不合法: %v\n%s", err, jsOut)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("JSON 应包含 findings")
	}
	repVals := map[string]bool{}
	for _, f := range rep.Findings {
		repVals[f.Value] = true
		for _, l := range f.Locations {
			if l.Context == "" || strings.Contains(l.Context, "****") {
				t.Errorf("JSON Location.Context 应为原始上下文: %q", l.Context)
			}
		}
	}
	for _, w := range []string{pw, phone} {
		if !repVals[w] {
			t.Errorf("JSON Finding.value 应包含原始值 %q，实际 %v", w, repVals)
		}
		if !strings.Contains(defOut, w) {
			t.Errorf("普通文本输出应与 JSON 一样包含原始值 %q", w)
		}
	}

	// 其余现有导出格式均包含原始值。
	for _, format := range []string{"csv", "html", "md", "table", "text"} {
		code, out, errOut := runCLI("scan", "--show-full-values", "--text", input, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: code=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, pw) || !strings.Contains(out, phone) {
			t.Errorf("format=%s 输出缺少原始密码/手机号", format)
		}
		if format == "csv" {
			// 验证 CSV 结构合法可解析。
			r := csv.NewReader(strings.NewReader(out))
			rows, rerr := r.ReadAll()
			if rerr != nil || len(rows) < 2 {
				t.Errorf("CSV 解析失败: rows=%d err=%v", len(rows), rerr)
			}
		}
	}

	// -o 导出文件内容同样为原始值。
	outDir := t.TempDir()
	for _, ext := range []string{".json", ".csv", ".md", ".html"} {
		target := filepath.Join(outDir, "report"+ext)
		code, _, errOut := runCLI("scan", "--show-full-values", "--text", input, "-o", target)
		if code != 0 {
			t.Fatalf("-o %s 失败: %s", ext, errOut)
		}
		b, err := os.ReadFile(target)
		if err != nil || !strings.Contains(string(b), pw) || !strings.Contains(string(b), phone) {
			t.Errorf("导出文件 %s 应包含完整原始值: err=%v", ext, err)
		}
		if ext == ".json" {
			var fmap map[string]any
			if err := json.Unmarshal(b, &fmap); err != nil {
				t.Errorf("导出 JSON 不合法: %v", err)
			}
			if strings.Contains(string(b), `"value_masked"`) {
				t.Errorf("导出 JSON 不应含废弃 value_masked 字段")
			}
		}
	}
}

func TestCLIRawFirstHelpHasNoRemovedFlagsAndOldFlagsRejected(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	// help 中绝不出现旧参数。
	for _, args := range [][]string{{"help"}, {"--help"}, {"scan", "--help"}, {"history", "--help"}, {"rules", "--help"}} {
		code, out, errOut := runCLI(args...)
		if code != 0 {
			t.Errorf("help 命令 %v 应返回 0，实际 %d", args, code)
		}
		both := out + errOut
		for _, bad := range []string{"--show-secret", "report-redaction", "report-types", "report-keep", "db sanitize"} {
			if strings.Contains(both, bad) {
				t.Errorf("help(%v) 不应出现 %q", args, bad)
			}
		}
	}
	_, out, _ := runCLI("help")
	if !strings.Contains(out, "--format") || !strings.Contains(out, "scan") {
		t.Errorf("help 应保留正常扫描选项说明: %s", out)
	}

	// 旧参数必须明确拒绝：退出码 2、stderr 报错、stdout 无报告、且不产生新扫描任务。
	rejected := [][]string{
		{"scan", "--show-full-values", "--show-secret", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-redaction", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-redaction=true", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-redaction=false", "--text", "13912345678"},
		{"scan", "--show-full-values", "--no-report-redaction", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-types", "phone", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-keep-types", "phone", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-keep-phone", "--text", "13912345678"},
		{"history", "--show-secret"},
		{"history", "--report-redaction"},
		{"history", "--report-types", "phone"},
		{"rules", "--report-redaction"},
		{"rules", "--show-secret"},
	}
	for _, args := range rejected {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("旧参数必须明确拒绝（退出码 2）: args=%v got code=%d out=%s", args, code, out)
		}
		if errOut == "" || out != "" {
			t.Errorf("旧参数拒绝时应有 stderr 错误且不输出报告: args=%v out=%q err=%q", args, out, errOut)
		}
	}

	// 已移除的离线库净化子命令明确拒绝且不修改数据库。
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()
	for _, args := range [][]string{{"db", "sanitize", "--db", dbPath}, {"sanitize", "--db", dbPath}} {
		code, _, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("已移除命令应返回 2: args=%v code=%d err=%s", args, code, errOut)
		}
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		// 被拒绝的旧参数扫描不得创建新数据库文件。
		t.Errorf("被拒绝的命令不得创建 SQLite 数据库文件: %v", err)
	}
}

func TestCLIRawFirstHistoryShowsActualStoredContentAndOtherCommandsWork(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	code, _, errOut := runCLI("scan", "--show-full-values", "--text", "password=\"HistSeedPass123\" phone=13912345678")
	if code != 0 {
		t.Fatalf("seed scan 失败: %s", errOut)
	}
	// 直接写入包含敏感样式的任务元数据，验证 history 返回数据库实际存储内容而不脱敏。
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	const wantPath = "C:/logs/13800138000-token=HistPathTok99.log"
	const wantFail = "connect token=HistFailTok88 password=DbFailPwd77 failed"
	_, err = rawDB.Exec(`UPDATE scan_tasks SET input_path=?, fail_reason=?`, wantPath, wantFail)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	code, jsOut, errOut := runCLI("history", "--json")
	if code != 0 {
		t.Fatalf("history --json 失败: %s", errOut)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(jsOut), &rows); err != nil || len(rows) == 0 {
		t.Fatalf("history --json 解析失败: n=%d err=%v", len(rows), err)
	}
	foundPath, foundFail := false, false
	for _, r := range rows {
		if r["input_path"] == wantPath {
			foundPath = true
		}
		if r["fail_reason"] == wantFail {
			foundFail = true
		}
	}
	if !foundPath || !foundFail {
		t.Errorf("history --json 应原样展示数据库存储的 input_path/fail_reason: path=%v fail=%v\n%s", foundPath, foundFail, jsOut)
	}
	code, txtOut, _ := runCLI("history")
	if code != 0 || !strings.Contains(txtOut, "13800138000") || !strings.Contains(txtOut, "任务ID") {
		t.Errorf("history 文本输出应包含存储的原始输入路径: code=%d\n%s", code, txtOut)
	}

	// rules 与 version 无关功能不破坏。
	code, rulesOut, _ := runCLI("rules")
	if code != 0 || !strings.Contains(rulesOut, "hardcoded_cred") || strings.Contains(rulesOut, "--show-secret") {
		t.Errorf("rules 命令异常: code=%d", code)
	}
	code, rulesJS, _ := runCLI("rules", "--json")
	var rlist []map[string]any
	if code != 0 || json.Unmarshal([]byte(rulesJS), &rlist) != nil || len(rlist) == 0 {
		t.Errorf("rules --json 异常: code=%d", code)
	}
	code, verOut, _ := runCLI("version")
	if code != 0 || !strings.Contains(verOut, "0.3.4") {
		t.Errorf("version 命令异常: code=%d out=%s", code, verOut)
	}
}
