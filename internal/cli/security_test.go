package cli_test

import (
	"bytes"
	"cormorant/internal/cli"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type secZeroReader struct{ remaining int64 }

func (z *secZeroReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	for i := range p {
		p[i] = 'a'
	}
	z.remaining -= int64(len(p))
	return len(p), nil
}

// TestCLIStdinOverLimitRejected 标准输入有界读取（SEC-4）：超过 64MB 明确报错退出，
// 不无界读入/扫描。
func TestCLIStdinOverLimitRejected(t *testing.T) {
	const limit = 64 << 20
	for _, args := range [][]string{{"scan", "--show-full-values", "-"}, {"scan"}} {
		var out, errBuf bytes.Buffer
		code := cli.Run(args, &secZeroReader{remaining: limit + 1}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("args=%v 超限 stdin 应返回 1，实际 code=%d stderr=%s", args, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "上限") {
			t.Fatalf("args=%v 错误信息应说明超过上限: %s", args, errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("args=%v 超限 stdin 不应产生输出", args)
		}
	}
}

func TestCLITerminalNeutralizesAnsiBidi(t *testing.T) {
	text := "\x1b]0;pwned-title\x07\u202e手机 13912345678\u2066\u2069"
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", "--show-full-values", "--text", text}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("scan 失败: code=%d stderr=%s", code, errBuf.String())
	}
	s := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u2066", "\u2069"} {
		if strings.Contains(s, bad) {
			t.Errorf("终端输出含未中和字符 %q:\n%q", bad, s)
		}
	}
	if !strings.Contains(s, "13912345678") || strings.Contains(s, "139****5678") {
		t.Errorf("终端输出应展示原始手机号且不含掩码:\n%s", s)
	}
}

func TestCLIReportFilesHardened(t *testing.T) {
	rawCLIEnv(t)
	dir := t.TempDir()
	payload := "\x1b[31m\u202e<script>alert(1)</script> 13912345678"
	cases := []struct {
		name string
		args []string
	}{
		{"html", []string{"scan", "--show-full-values", "--text", payload, "--format", "html", "-o", filepath.Join(dir, "r.html")}},
		{"md", []string{"scan", "--show-full-values", "--text", payload, "--format", "md", "-o", filepath.Join(dir, "r.md")}},
		{"txt", []string{"scan", "--show-full-values", "--text", payload, "--format", "text", "-o", filepath.Join(dir, "r.txt")}},
		{"json", []string{"scan", "--show-full-values", "--text", payload, "--format", "json", "-o", filepath.Join(dir, "r.json")}},
	}
	for _, tc := range cases {
		outPath := tc.args[len(tc.args)-1]
		if err := os.WriteFile(outPath, []byte("old"), 0o666); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := cli.Run(tc.args, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s: scan 失败 code=%d stderr=%s", tc.name, code, errBuf.String())
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if !strings.Contains(s, "13912345678") {
			t.Errorf("%s Raw-First 报告应包含原始手机号", tc.name)
		}
		// 所有格式文件里都不应出现字面量 ESC；终端/文本/Markdown/HTML 额外中和 bidi 控制符。
		if strings.Contains(s, "\x1b") {
			t.Errorf("%s 报告含未中和 ESC 字符", tc.name)
		}
		if tc.name != "json" {
			for _, bad := range []string{"\u202e"} {
				if strings.Contains(s, bad) {
					t.Errorf("%s 报告含未中和字符 %q", tc.name, bad)
				}
			}
		}
		switch tc.name {
		case "html":
			for _, want := range []string{"Content-Security-Policy", "default-src 'none'", "UNSAFE_DISPLAY_RE", "Object.create(null)"} {
				if !strings.Contains(s, want) {
					t.Errorf("HTML 报告缺少 %q", want)
				}
			}
			if strings.Contains(strings.ToLower(s), "</script><script") {
				t.Error("HTML 报告出现脚本逃逸")
			}
		case "md":
			if strings.Contains(s, "<script>") || strings.Contains(s, "alert(1)</script>") {
				t.Error("Markdown 报告含未转义 <script>")
			}
		}
		if runtime.GOOS != "windows" {
			st, err := os.Stat(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if perm := st.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s 导出文件权限应为 0600，实际 %o", tc.name, perm)
			}
		}
	}
}
