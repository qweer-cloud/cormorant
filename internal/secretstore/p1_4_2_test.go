package secretstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/fingerprint"
)

func resetFaultHooks() {
	testHookAfterKeyPublish = nil
	testHookBeforeCommit = nil
	testHookFailLedgerAppend = false
	testHookFailMarkerWrite = false
}

func fpOf(t *testing.T, p *Provider) string {
	t.Helper()
	svc, err := fingerprint.New(p)
	if err != nil {
		t.Fatalf("fingerprint.New: %v", err)
	}
	v, err := svc.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	return string(v)
}

func mustOpenPair(t *testing.T) (*Provider, string, string) {
	t.Helper()
	p := mustOpen(t)
	return p, p.KeyID(), fpOf(t, p)
}

// 1. 全新目录首次初始化成功。
func TestP142FreshDirFirstInit(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	p, id, fp := mustOpenPair(t)
	if len(id) != 16 {
		t.Fatalf("keyID=%q", id)
	}
	if len(fp) != 32 {
		t.Fatalf("HMAC 指纹应为 32 hex，实际 %q", fp)
	}
	if _, err := os.Stat(filepath.Join(dir, secretFileName)); err != nil {
		t.Fatalf("secret.bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatalf("marker: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ledgerFileName))
	if !strings.Contains(string(raw), "CORMSEC1-START") || !strings.Contains(string(raw), "CORMSEC1-COMMIT") {
		t.Fatalf("账本缺少 START/COMMIT: %s", raw)
	}
	_ = p
}

// 2. 已初始化目录重启后密钥与 HMAC 指纹保持一致。
func TestP142RestartKeepsKeyAndHMAC(t *testing.T) {
	resetFaultHooks()
	withSecretDir(t)
	p1, id1, fp1 := mustOpenPair(t)
	p2, id2, fp2 := mustOpenPair(t)
	if id1 != id2 || fp1 != fp2 {
		t.Fatalf("重启不稳定: %s/%s vs %s/%s", id1, fp1, id2, fp2)
	}
	if !bytes.Equal(keyOf(t, p1), keyOf(t, p2)) {
		t.Fatal("重启后密钥字节变化")
	}
}

// 3. secret.bin 存在、标记缺失：使用既有密钥，不生成新密钥；补齐账本/标记后仍同一 keyID。
func TestP142SecretWithoutMarkerUsesExistingKey(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	p1, id1, fp1 := mustOpenPair(t)
	if err := os.Remove(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatal(err)
	}
	// 同时清空账本，模拟旧版无账本 + 标记丢失
	if err := os.Remove(filepath.Join(dir, ledgerFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	p2, id2, fp2 := mustOpenPair(t)
	if id1 != id2 || fp1 != fp2 || !bytes.Equal(keyOf(t, p1), keyOf(t, p2)) {
		t.Fatalf("标记缺失导致密钥/指纹变化: %s/%s vs %s/%s", id1, fp1, id2, fp2)
	}
	// 簿记应已补齐，之后密钥丢失不得再当首次初始化
	if err := os.Remove(filepath.Join(dir, secretFileName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatal(err)
	}
	_, err := Open()
	if err == nil {
		t.Fatal("补齐账本后丢失密钥不得自动生成新密钥")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("期望 ErrSecretUnavailable，实际 %v", err)
	}
}

// 4. 标记存在、secret.bin 缺失：fail closed，不生成新密钥。
func TestP142MarkerWithoutSecretFailsClosed(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	_, id0, _ := mustOpenPair(t)
	if err := os.Remove(filepath.Join(dir, secretFileName)); err != nil {
		t.Fatal(err)
	}
	before := hashDirFiles(t, dir)
	_, err := Open()
	if err == nil {
		t.Fatal("应 fail closed")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
	after := hashDirFiles(t, dir)
	if before != after {
		t.Fatal("fail closed 不得改写目录")
	}
	// 不得出现新 secret.bin
	if _, serr := os.Stat(filepath.Join(dir, secretFileName)); serr == nil {
		t.Fatal("不得自动生成密钥文件")
	}
	_ = id0
}

// 5. 两者均缺失，但目录存在历史初始化痕迹（账本 COMMIT）：不得当首次初始化。
func TestP142BothMissingWithHistoryTraceFailsClosed(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	_, id0, fp0 := mustOpenPair(t)
	// 删除密钥与标记，保留账本
	if err := os.Remove(filepath.Join(dir, secretFileName)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, markerFileName))
	_, err := Open()
	if err == nil {
		t.Fatal("有历史痕迹时不得自动生成新密钥")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
	// 残留临时文件也算痕迹
	dir2 := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir2)
	if err := os.WriteFile(filepath.Join(dir2, secretTmpPrefix+"deadbeef"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open()
	if err == nil || (!errors.Is(err, ErrNotFreshWithTraces) && !errors.Is(err, ErrSecretUnavailable)) {
		t.Fatalf("tmp 残留应拒绝生成，err=%v", err)
	}
	_ = id0
	_ = fp0
}

// 6. 密钥文件内容损坏：fail closed，不生成替代密钥。
func TestP142CorruptKeyFailsClosed(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	p, id1, _ := mustOpenPair(t)
	path := filepath.Join(dir, secretFileName)
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 0xff
	writeFile(t, path, raw)
	_, err := Open()
	if err == nil {
		t.Fatal("损坏密钥应 fail closed")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
	if _, serr := os.Stat(path); serr != nil {
		t.Fatal("不得删除密钥文件")
	}
	_ = p
	_ = id1
}

// 7. DPAPI/平台解密失败（算法标识被改）：明确错误。
func TestP142DecryptFailureFailsClosed(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	_, _, _ = mustOpenPair(t)
	path := filepath.Join(dir, secretFileName)
	raw, _ := os.ReadFile(path)
	raw[9] = 0x7f // 不支持的算法
	writeFile(t, path, raw)
	_, err := Open()
	if err == nil {
		t.Fatal("解密失败应 fail closed")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
}

// 8. 文件权限不足/无法读取：fail closed。
func TestP142UnreadableKeyFailsClosed(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	mustOpen(t)
	// 把 secret.bin 换成目录，触发“不是普通文件/无法读取”
	path := filepath.Join(dir, secretFileName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Open()
	if err == nil {
		t.Fatal("非普通文件应 fail closed")
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
}

// 9. 初始化写入中途失败（账本 START 后、发布前）：重启不得生成新密钥。
func TestP142InitFailBeforePublishThenNoRegen(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	testHookBeforeCommit = func() error { return errors.New("injected fail before commit") }
	// 用 beforeCommit 在发布后失败；另测发布前：直接写 START 再 Open
	_, err := Open()
	// 发布前失败：这里 beforeCommit 在 publish 后。改为手动构造 START-only。
	_ = err
	resetFaultHooks()
	dir2 := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir2)
	startLine, serr := ledgerStartLine()
	if serr != nil {
		t.Fatal(serr)
	}
	if err := appendLedger(filepath.Join(dir2, ledgerFileName), startLine); err != nil {
		t.Fatal(err)
	}
	_, err = Open()
	if err == nil {
		t.Fatal("START-only 不得自动生成新密钥")
	}
	if !errors.Is(err, ErrInitIncomplete) && !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir2, secretFileName)); serr == nil {
		t.Fatal("不得生成密钥文件")
	}
	_ = dir
}

// 10. 初始化标记写入中途失败：密钥已提交则下次启动仍同一 keyID/指纹。
func TestP142MarkerWriteFailKeepsCommittedKey(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	testHookFailMarkerWrite = true
	p1, id1, fp1, err := func() (*Provider, string, string, error) {
		p, e := Open()
		if e != nil {
			return nil, "", "", e
		}
		return p, p.KeyID(), fpOf(t, p), nil
	}()
	if err != nil {
		// 允许 Open 因标记失败而报错，但密钥应已提交
		t.Logf("首次 Open 结果: %v", err)
	}
	resetFaultHooks()
	_, id2, fp2 := mustOpenPair(t)
	if p1 != nil {
		if id1 != id2 || fp1 != fp2 {
			t.Fatalf("标记失败后重启指纹变化: %s/%s vs %s/%s", id1, fp1, id2, fp2)
		}
	}
	// 至少第二次应稳定
	_, id3, fp3 := mustOpenPair(t)
	if id2 != id3 || fp2 != fp3 {
		t.Fatal("再次打开不稳定")
	}
	_ = dir
}

// 11. 密钥写入后、状态提交前模拟进程崩溃（真实进程退出）。
func TestCrashAfterKeyPublishHelper(t *testing.T) {
	if os.Getenv("GO_WANT_SECRET_CRASH") != "after_key" {
		return
	}
	testHookAfterKeyPublish = func() { os.Exit(9) }
	_, err := Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "HELPER_ERR:%v\n", err)
		os.Exit(3)
	}
	os.Exit(0)
}

func TestP142CrashAfterKeyPublishRealProcess(t *testing.T) {
	resetFaultHooks()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashAfterKeyPublishHelper$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_SECRET_CRASH=after_key",
		"CORMORANT_SECRET_DIR="+dir,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("应在 COMMIT 前崩溃退出:\n%s", out)
	}
	// 密钥已发布但无 COMMIT：下次启动必须同一密钥恢复或 fail closed，绝不生成第二把钥匙
	if _, serr := os.Stat(filepath.Join(dir, secretFileName)); serr != nil {
		t.Fatalf("崩溃前应已发布密钥文件: %v", serr)
	}
	p1, id1, fp1, err := func() (*Provider, string, string, error) {
		p, e := Open()
		if e != nil {
			return nil, "", "", e
		}
		return p, p.KeyID(), fpOf(t, p), nil
	}()
	if err != nil {
		// 若恢复策略为 fail closed（人工恢复），也必须不生成新密钥
		if _, serr := os.Stat(filepath.Join(dir, secretFileName)); serr != nil {
			t.Fatal("不得删除已有密钥文件")
		}
		raw, _ := os.ReadFile(filepath.Join(dir, ledgerFileName))
		if strings.Count(string(raw), "CORMSEC1-START") > 1 {
			t.Fatalf("不得重复 START 生成新密钥: %s", raw)
		}
		t.Logf("崩溃后 Open fail closed（可接受）: %v", err)
		return
	}
	p2, id2, fp2 := mustOpenPair(t)
	if id1 != id2 || fp1 != fp2 || !bytes.Equal(keyOf(t, p1), keyOf(t, p2)) {
		t.Fatalf("崩溃恢复后密钥不稳定: %s/%s vs %s/%s", id1, fp1, id2, fp2)
	}
	_ = p2
}

// 12. 状态提交后模拟进程崩溃：下次启动密钥与指纹完全一致。
func TestP142CrashAfterCommitThenStable(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	// 模拟：正常初始化成功后进程消失（不调用进一步逻辑），再启动
	p1, id1, fp1 := mustOpenPair(t)
	_ = dir
	// 崩溃后状态：目录已有 COMMIT；新进程
	_, id2, fp2 := mustOpenPair(t)
	if id1 != id2 || fp1 != fp2 {
		t.Fatalf("提交后重启不稳定: %s/%s vs %s/%s", id1, fp1, id2, fp2)
	}
	_ = p1
}

// 13. 两个独立进程同时首次初始化：结果唯一。
func TestTwoProcessesConcurrentFirstInit(t *testing.T) {
	resetFaultHooks()
	dir := t.TempDir()
	const n = 4
	type res struct {
		id, fp string
		err    error
	}
	out := make([]res, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestSecretHelperProcess$")
			cmd.Env = append(os.Environ(),
				"GO_WANT_SECRET_HELPER=1",
				"CORMORANT_SECRET_DIR="+dir,
			)
			b, err := cmd.CombinedOutput()
			if err != nil {
				out[i] = res{err: fmt.Errorf("%v: %s", err, b)}
				return
			}
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "RESULT:") {
					parts := strings.Split(line, ":")
					if len(parts) == 3 {
						out[i] = res{id: parts[1], fp: parts[2]}
						return
					}
				}
			}
			out[i] = res{err: fmt.Errorf("no RESULT: %s", b)}
		}(i)
	}
	wg.Wait()
	var first res
	for i, r := range out {
		if r.err != nil {
			t.Fatalf("进程 %d 失败: %v", i, r.err)
		}
		if i == 0 {
			first = r
			continue
		}
		if r.id != first.id || r.fp != first.fp {
			t.Fatalf("并发初始化得到不同密钥: %v vs %v", r, first)
		}
	}
}

// 14. 多个独立进程同时读取已初始化密钥。
func TestManyProcessesReadInitialized(t *testing.T) {
	resetFaultHooks()
	dir := t.TempDir()
	id0, fp0 := runSecretHelper(t, dir)
	var wg sync.WaitGroup
	const n = 6
	ids := make([]string, n)
	fps := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestSecretHelperProcess$")
			cmd.Env = append(os.Environ(),
				"GO_WANT_SECRET_HELPER=1",
				"CORMORANT_SECRET_DIR="+dir,
			)
			b, err := cmd.CombinedOutput()
			if err != nil {
				errs[i] = fmt.Errorf("%v: %s", err, b)
				return
			}
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "RESULT:") {
					parts := strings.Split(strings.TrimSpace(line), ":")
					if len(parts) == 3 {
						ids[i], fps[i] = parts[1], parts[2]
					}
				}
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("读取进程 %d 失败: %v", i, errs[i])
		}
		if ids[i] != id0 || fps[i] != fp0 {
			t.Fatalf("读取进程 %d 得到不同身份: %s/%s vs %s/%s", i, ids[i], fps[i], id0, fp0)
		}
	}
}

// 15. 初始化失败后重启，不能生成新密钥。
func TestInitFailureThenRestartNoNewKey(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	testHookFailLedgerAppend = true // COMMIT 失败
	_, err := Open()
	if err == nil {
		t.Fatal("COMMIT 注入失败时 Open 应报错")
	}
	resetFaultHooks()
	// 若已发布密钥：恢复为同一密钥；若未发布：fail closed
	p, err := Open()
	if err != nil {
		if _, serr := os.Stat(filepath.Join(dir, secretFileName)); serr == nil {
			t.Fatal("存在密钥文件时不应 fail closed 而不恢复")
		}
		// START-only：再 Open 仍不得生成
		_, err2 := Open()
		if err2 == nil {
			t.Fatal("失败后不得自动生成新密钥")
		}
		return
	}
	id, fp := p.KeyID(), fpOf(t, p)
	_, id2, fp2 := mustOpenPair(t)
	if id != id2 || fp != fp2 {
		t.Fatalf("失败后重启身份变化: %s/%s vs %s/%s", id, fp, id2, fp2)
	}
}

// 16. 旧密钥与历史 HMAC Fingerprint 保持兼容（旧布局：仅 secret.bin + marker）。
func TestLegacyLayoutHMACCompatible(t *testing.T) {
	resetFaultHooks()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	p0, id0, fp0 := mustOpenPair(t)
	// 模拟旧布局：删除账本（旧版本没有），保留 secret.bin + marker
	if err := os.Remove(filepath.Join(dir, ledgerFileName)); err != nil {
		t.Fatal(err)
	}
	p1, id1, fp1 := mustOpenPair(t)
	if id0 != id1 || fp0 != fp1 || !bytes.Equal(keyOf(t, p0), keyOf(t, p1)) {
		t.Fatalf("旧布局兼容失败: %s/%s vs %s/%s", id0, fp0, id1, fp1)
	}
	// HMAC 公式未变：同密钥同输入同指纹
	svc, err := fingerprint.New(p1)
	if err != nil {
		t.Fatal(err)
	}
	v, err := svc.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	if string(v) != fp0 {
		t.Fatalf("指纹公式/截断变化: %s vs %s", v, fp0)
	}
	if len(v) != 32 {
		t.Fatalf("指纹长度=%d", len(v))
	}
}

// 附加：账本元数据损坏不得当首次初始化。
func TestP142CorruptLedgerNotFresh(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	mustOpen(t)
	// 删密钥与标记，写入垃圾账本
	_ = os.Remove(filepath.Join(dir, secretFileName))
	_ = os.Remove(filepath.Join(dir, markerFileName))
	writeFile(t, filepath.Join(dir, ledgerFileName), []byte("garbage-not-a-record\n"))
	_, err := Open()
	if err == nil {
		t.Fatal("损坏账本不得自动生成")
	}
}

// 附加：F-1 完整复现路径 —— 标记删除后密钥丢失，不得生成新密钥。
func TestP142F1ReproNoSilentRegen(t *testing.T) {
	resetFaultHooks()
	dir := withSecretDir(t)
	p1, id1, fp1 := mustOpenPair(t)
	// F-1 步骤 2：删除标记
	if err := os.Remove(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatal(err)
	}
	// 步骤 3：此时仍同一密钥（合法）
	p2, id2, fp2 := mustOpenPair(t)
	if id1 != id2 || fp1 != fp2 {
		t.Fatal("标记删除不应改变密钥")
	}
	// 步骤 4（原缺陷）：再删除密钥 → 原实现会生成新密钥
	if err := os.Remove(filepath.Join(dir, secretFileName)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, markerFileName))
	_, err := Open()
	if err == nil {
		t.Fatalf("F-1 回归：仍会静默生成新密钥（旧 keyID=%s）", id1)
	}
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("err=%v", err)
	}
	_ = p1
	_ = p2
	_ = time.Now
}
