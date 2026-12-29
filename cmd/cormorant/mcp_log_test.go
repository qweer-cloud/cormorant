package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractMCPLogArg(t *testing.T) {
	cases := []struct {
		args     []string
		want     []string
		wantPath string
		wantOff  bool
	}{
		{[]string{"--mcp-profile=standard"}, []string{"--mcp-profile=standard"}, "", false},
		{[]string{"--log", "D:\\x\\m.log", "--mcp-profile=readonly"}, []string{"--mcp-profile=readonly"}, `D:\x\m.log`, false},
		{[]string{"--log=D:\\x\\m.log"}, []string{}, `D:\x\m.log`, false},
		{[]string{"--log=off", "--read-only"}, []string{"--read-only"}, "", true},
		{[]string{"--log"}, []string{"--log"}, "", false},
	}
	for _, c := range cases {
		clean, path, off := extractMCPLogArg(c.args)
		if strings.Join(clean, " ") != strings.Join(c.want, " ") || path != c.wantPath || off != c.wantOff {
			t.Errorf("extractMCPLogArg(%v) = %v,%q,%v want %v,%q,%v", c.args, clean, path, off, c.want, c.wantPath, c.wantOff)
		}
	}
}

func TestDiagBufferCap(t *testing.T) {
	d := &diagBuffer{}
	big := strings.Repeat("x", mcpDiagCap+100)
	n, err := d.Write([]byte(big))
	if err != nil || n != len(big) {
		t.Fatalf("Write = %d,%v", n, err)
	}
	if d.buf.Len() != mcpDiagCap {
		t.Fatalf("buffer len = %d, want cap %d", d.buf.Len(), mcpDiagCap)
	}
}

func TestWriteMCPStartupLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cormorant-mcp.log")
	writeMCPStartupLog(path, 1, "拒绝启动：测试原因\n")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "退出码 1") || !strings.Contains(string(b), "拒绝启动：测试原因") {
		t.Fatalf("log = %q", b)
	}
}

func TestFailMCPStartupWritesLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.log")
	if code := failMCPStartup([]string{"--log=" + path}, "标准输入句柄无效"); code != 1 {
		t.Fatalf("code = %d", code)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "标准输入句柄无效") {
		t.Fatalf("log = %q err=%v", b, err)
	}
	// --log=off 不写文件
	off := filepath.Join(t.TempDir(), "off.log")
	_ = failMCPStartup([]string{"--log=off"}, "x")
	if _, err := os.Stat(off); !os.IsNotExist(err) {
		t.Fatalf("off log should not exist, err=%v", err)
	}
}
