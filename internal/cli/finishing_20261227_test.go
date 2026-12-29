package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Ctrl-C（注入信号）应走服务层取消：退出码 130、渲染部分报告、
// 历史任务状态 cancelled 而非滞留 running。
func TestFinishingCLIInterruptCancelsTask(t *testing.T) {
	dir := round7CLIEnv(t)
	scanDir := filepath.Join(dir, "many")
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 足够多的文件保证信号到达时扫描仍在进行（加载或扫描阶段均可取消）。
	for i := 0; i < 20000; i++ {
		p := filepath.Join(scanDir, fmt.Sprintf("f%05d.txt", i))
		if err := os.WriteFile(p, []byte(fmt.Sprintf("password=InterruptSecret%05d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sigCh := make(chan os.Signal, 2)
	go func() {
		time.Sleep(2500 * time.Millisecond)
		sigCh <- os.Interrupt
	}()
	var out, errb bytes.Buffer
	code := runScanSignals([]string{"--format", "json", scanDir}, strings.NewReader(""), &out, &errb, sigCh)
	if code != 130 {
		t.Fatalf("中断退出码应为 130, got %d stderr=%q stdout-head=%.200q", code, errb.String(), out.String())
	}
	if !strings.Contains(errb.String(), "中断") {
		t.Fatalf("stderr 应说明中断: %q", errb.String())
	}
	if !strings.Contains(out.String(), "findings") {
		t.Fatalf("中断后应仍渲染部分报告: stdout=%.300q stderr=%q", out.String(), errb.String())
	}
	// 历史状态必须收尾为 cancelled，不得滞留 running。
	var hout, herr bytes.Buffer
	hcode := Run([]string{"history", "--json", "-n", "5"}, strings.NewReader(""), &hout, &herr)
	if hcode != 0 {
		t.Fatalf("history 失败 code=%d err=%q", hcode, herr.String())
	}
	if strings.Contains(hout.String(), `"running"`) {
		t.Fatalf("任务滞留 running: %s", hout.String())
	}
	if !strings.Contains(hout.String(), `"cancelled"`) {
		t.Fatalf("历史应为 cancelled: %s", hout.String())
	}
}

// 第二次信号强制退出 130。
func TestFinishingSecondSignalForceExit(t *testing.T) {
	orig := cliForceExit
	defer func() { cliForceExit = orig }()
	exited := make(chan int, 1)
	cliForceExit = func(code int) { exited <- code }
	sigCh := make(chan os.Signal, 2)
	st := &interruptState{}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := watchSignals(sigCh, cancel, st, &bytes.Buffer{})
	defer stop()
	sigCh <- os.Interrupt
	deadline := time.Now().Add(2 * time.Second)
	for !st.isInterrupted() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !st.isInterrupted() {
		t.Fatal("首次信号未记录中断状态")
	}
	sigCh <- os.Interrupt
	select {
	case code := <-exited:
		if code != 130 {
			t.Fatalf("强制退出码应为 130, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("第二次信号未触发强制退出")
	}
}
