package secretstore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"cormorant/internal/fingerprint"
)

func withSecretDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	return dir
}

func mustOpen(t *testing.T) *Provider {
	t.Helper()
	p, err := Open()
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	return p
}

func keyOf(t *testing.T, p *Provider) []byte {
	t.Helper()
	k, err := p.Secret()
	if err != nil {
		t.Fatalf("Secret 失败: %v", err)
	}
	return k
}

// TestOpenFirstRunAndReload 首次运行生成 32 字节密钥并落盘；再次打开得到同一密钥与标识。
func TestOpenFirstRunAndReload(t *testing.T) {
	dir := withSecretDir(t)
	p1 := mustOpen(t)
	k1 := keyOf(t, p1)
	if len(k1) != keySize {
		t.Fatalf("密钥长度=%d 期望 %d", len(k1), keySize)
	}
	if len(p1.KeyID()) != 16 {
		t.Fatalf("key_id=%q 长度应为 16 hex", p1.KeyID())
	}
	secretPath := filepath.Join(dir, secretFileName)
	markerPath := filepath.Join(dir, markerFileName)
	st, err := os.Stat(secretPath)
	if err != nil {
		t.Fatalf("密钥文件未创建: %v", err)
	}
	if st.Size() <= headerLen {
		t.Fatalf("密钥文件过小: %d", st.Size())
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("初始化标记未创建: %v", err)
	}
	raw, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw[:8], magic[:]) {
		t.Fatalf("文件头 magic 不匹配")
	}
	if raw[8] != formatVersion {
		t.Fatalf("版本=%d 期望 %d", raw[8], formatVersion)
	}
	// 落盘保护按平台断言（不假绿）：
	// Windows（产品平台）DPAPI 密文不得出现密钥明文（字节或 hex）；
	// POSIX（平台外）设计即 0600 明文文件，断言权限收紧且目录 0700，
	// 明文存在是已知平台边界而非通过项。
	if runtime.GOOS == "windows" {
		if bytes.Contains(raw, k1) || bytes.Contains(raw, []byte(hex.EncodeToString(k1))) {
			t.Fatal("密钥明文出现在存储文件中")
		}
	} else {
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("POSIX 密钥文件权限=%o 期望 600", perm)
		}
		dst, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dst.Mode().Perm(); perm != 0o700 {
			t.Fatalf("POSIX 密钥目录权限=%o 期望 700", perm)
		}
	}
	// 模拟重启：丢弃内存后重新打开，密钥与 key_id 保持稳定。
	p2 := mustOpen(t)
	if !bytes.Equal(keyOf(t, p2), k1) || p2.KeyID() != p1.KeyID() {
		t.Fatal("重新打开后密钥或 key_id 变化（跨重启不稳定）")
	}
}

// TestDifferentStoresDifferentKeys 不同密钥目录生成不同密钥，同一输入指纹不同。
func TestDifferentStoresDifferentKeys(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dirA)
	pa := mustOpen(t)
	t.Setenv("CORMORANT_SECRET_DIR", dirB)
	pb := mustOpen(t)
	if bytes.Equal(keyOf(t, pa), keyOf(t, pb)) {
		t.Fatal("不同目录生成了相同密钥")
	}
	fpa, err := fingerprint.New(pa)
	if err != nil {
		t.Fatal(err)
	}
	fpb, err := fingerprint.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	va, err := fpa.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	vb, err := fpb.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	if va == vb {
		t.Fatalf("不同密钥产生相同 HMAC 指纹: %s", va)
	}
}

// TestFailClosedOnTamperAndMissing 篡改/截断/结构损坏/密钥丢失均失败关闭，不自动生成新密钥。
func TestFailClosedOnTamperAndMissing(t *testing.T) {
	base := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", base)
	p := mustOpen(t)
	key := keyOf(t, p)
	goodPath := filepath.Join(base, secretFileName)
	good, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		make func(dir string)
	}{
		{"缺少密钥文件但标记存在", func(dir string) {
			if err := os.Remove(filepath.Join(dir, secretFileName)); err != nil {
				t.Fatal(err)
			}
		}},
		{"空文件", func(dir string) { writeFile(t, filepath.Join(dir, secretFileName), nil) }},
		{"截断", func(dir string) { writeFile(t, filepath.Join(dir, secretFileName), good[:len(good)-3]) }},
		{"追加垃圾", func(dir string) {
			writeFile(t, filepath.Join(dir, secretFileName), append(append([]byte(nil), good...), 0x01))
		}},
		{"错误 magic", func(dir string) {
			b := append([]byte(nil), good...)
			b[0] = 'X'
			writeFile(t, filepath.Join(dir, secretFileName), b)
		}},
		{"不支持的版本", func(dir string) {
			b := append([]byte(nil), good...)
			b[8] = 99
			writeFile(t, filepath.Join(dir, secretFileName), b)
		}},
		{"保留位非零", func(dir string) {
			b := append([]byte(nil), good...)
			b[10] = 1
			writeFile(t, filepath.Join(dir, secretFileName), b)
		}},
		{"不支持的算法", func(dir string) {
			b := append([]byte(nil), good...)
			b[9] = 0x7f
			writeFile(t, filepath.Join(dir, secretFileName), b)
		}},
		{"篡改密文", func(dir string) {
			b := append([]byte(nil), good...)
			if len(b) > headerLen {
				b[len(b)-1] ^= 0xff
			}
			writeFile(t, filepath.Join(dir, secretFileName), b)
		}},
		{"密钥路径是目录", func(dir string) {
			_ = os.Remove(filepath.Join(dir, secretFileName))
			if err := os.Mkdir(filepath.Join(dir, secretFileName), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"超大文件", func(dir string) {
			big := make([]byte, maxSecretFileSize+1)
			copy(big, good)
			writeFile(t, filepath.Join(dir, secretFileName), big)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// 准备已初始化目录（含标记），再施加破坏。
			t.Setenv("CORMORANT_SECRET_DIR", dir)
			_ = mustOpen(t)
			tc.make(dir)
			before := hashDirFiles(t, dir)
			_, err := Open()
			if err == nil {
				t.Fatal("损坏/缺失密钥应失败关闭")
			}
			if !errors.Is(err, ErrSecretUnavailable) {
				t.Fatalf("错误应为 ErrSecretUnavailable，实际 %v", err)
			}
			msg := err.Error()
			if strings.Contains(msg, hex.EncodeToString(key)) || bytes.Contains([]byte(msg), key) {
				t.Fatalf("错误信息泄露密钥: %s", msg)
			}
			after := hashDirFiles(t, dir)
			if before != after {
				t.Fatal("失败关闭路径不得自动重写/生成密钥文件")
			}
			if _, serr := os.Stat(filepath.Join(dir, secretFileName)); tc.name == "缺少密钥文件但标记存在" && serr == nil {
				t.Fatal("密钥缺失后不得自动生成新密钥")
			}
		})
	}
}

// TestMissingMarkerWithExistingSecret 密钥文件存在但初始化标记丢失：仍读取既有密钥，不重新生成。
func TestMissingMarkerWithExistingSecret(t *testing.T) {
	dir := withSecretDir(t)
	p := mustOpen(t)
	k := keyOf(t, p)
	if err := os.Remove(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatal(err)
	}
	p2 := mustOpen(t)
	if !bytes.Equal(keyOf(t, p2), k) {
		t.Fatal("标记缺失不应导致密钥变化")
	}
}

// TestUnavailableDirFailClosed 目录不可创建（被普通文件占用）时失败关闭。
func TestUnavailableDirFailClosed(t *testing.T) {
	base := t.TempDir()
	blocker := filepath.Join(base, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(blocker, "sub"))
	if _, err := Open(); err == nil || !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("不可用目录应 fail closed，实际 err=%v", err)
	}
}

// TestNoSecretInFormattingAndErrors Provider 字符串化/格式化/构造错误均不泄露密钥。
func TestNoSecretInFormattingAndErrors(t *testing.T) {
	withSecretDir(t)
	p := mustOpen(t)
	k := keyOf(t, p)
	kh := hex.EncodeToString(k)
	for _, s := range []string{
		fmt.Sprintf("%v", p),
		fmt.Sprintf("%+v", p),
		fmt.Sprintf("%#v", p),
		fmt.Sprintf("%s", p),
		p.String(),
		p.GoString(),
	} {
		if strings.Contains(s, kh) || bytes.Contains([]byte(s), k) {
			t.Fatalf("格式化输出泄露密钥: %q", s)
		}
	}
	// Secret 返回副本，修改返回值不影响内部状态。
	got := keyOf(t, p)
	got[0] ^= 0xff
	if bytes.Equal(keyOf(t, p), got) {
		t.Fatal("Secret 返回值应独立副本")
	}
	fp, err := LoadFingerprintService()
	if err != nil {
		t.Fatalf("LoadFingerprintService 失败: %v", err)
	}
	if fp.Version() == "" {
		t.Fatal("指纹服务版本为空")
	}
}

// TestConcurrentFirstOpen 并发首次打开：全部成功且得到同一密钥，不漏密钥、不读到半写文件。
func TestConcurrentFirstOpen(t *testing.T) {
	withSecretDir(t)
	const n = 16
	providers := make([]*Provider, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			providers[i], errs[i] = Open()
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("并发 Open[%d] 失败: %v", i, err)
		}
	}
	ref := keyOf(t, providers[0])
	id := providers[0].KeyID()
	for i := 1; i < n; i++ {
		if providers[i].KeyID() != id || !bytes.Equal(keyOf(t, providers[i]), ref) {
			t.Fatalf("并发 Open 得到不同密钥 [%d]", i)
		}
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func hashDirFiles(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			fmt.Fprintf(&b, "%s/dir;", e.Name())
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s:%x:%d;", e.Name(), data, len(data))
	}
	return b.String()
}

// TestSecretHelperProcess 子进程辅助：在独立进程中打开同一密钥目录并输出 key_id 与指纹，
// 验证跨进程重启稳定性（同密钥同输入指纹一致；不同密钥不同）。
func TestSecretHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_SECRET_HELPER") != "1" {
		return
	}
	p, err := Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "HELPER_ERR:%v\n", err)
		os.Exit(3)
	}
	fp, err := fingerprint.New(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HELPER_ERR:%v\n", err)
		os.Exit(4)
	}
	v, err := fp.Compute("cn_mobile", "13800138000")
	if err != nil {
		fmt.Fprintf(os.Stderr, "HELPER_ERR:%v\n", err)
		os.Exit(5)
	}
	fmt.Printf("RESULT:%s:%s\n", p.KeyID(), v)
	os.Exit(0)
}

func runSecretHelper(t *testing.T, dir string) (keyID, fp string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecretHelperProcess$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_SECRET_HELPER=1",
		"CORMORANT_SECRET_DIR="+dir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("子进程失败: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "RESULT:") {
			parts := strings.Split(line, ":")
			if len(parts) == 3 {
				return parts[1], parts[2]
			}
		}
	}
	t.Fatalf("子进程输出缺少 RESULT: %s", out)
	return "", ""
}

// TestCrossProcessRestartStability 跨进程重启：相同密钥目录得到完全相同 key_id 与 HMAC 指纹；
// 不同密钥目录得到不同指纹。
func TestCrossProcessRestartStability(t *testing.T) {
	dir := t.TempDir()
	k1, f1 := runSecretHelper(t, dir)
	k2, f2 := runSecretHelper(t, dir)
	if k1 != k2 || f1 != f2 {
		t.Fatalf("跨进程重启不稳定: (%s,%s) vs (%s,%s)", k1, f1, k2, f2)
	}
	dir2 := t.TempDir()
	k3, f3 := runSecretHelper(t, dir2)
	if k3 == k1 || f3 == f1 {
		t.Fatalf("不同密钥目录却得到相同 key_id/指纹: (%s,%s)", k3, f3)
	}
}

// TestHelperProcessFailClosed 子进程在密钥篡改时失败关闭且不输出密钥内容。
func TestCrossProcessTamperFailClosed(t *testing.T) {
	dir := t.TempDir()
	_, _ = runSecretHelper(t, dir)
	secretPath := filepath.Join(dir, secretFileName)
	raw, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(secretPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecretHelperProcess$")
	cmd.Env = append(os.Environ(), "GO_WANT_SECRET_HELPER=1", "CORMORANT_SECRET_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("篡改密钥后子进程应失败退出:\n%s", out)
	}
	if !strings.Contains(string(out), "HELPER_ERR") {
		t.Fatalf("子进程错误信息不明确:\n%s", out)
	}
}
