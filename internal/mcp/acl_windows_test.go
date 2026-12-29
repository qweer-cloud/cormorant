//go:build windows

package mcp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func testCurrentSID(t *testing.T) string {
	t.Helper()
	sid, err := aclCurrentUserSID()
	if err != nil {
		t.Fatalf("读取当前用户 SID 失败: %v", err)
	}
	return sid
}

func applyTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("测试 SDDL 解析失败 %q: %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("测试 DACL 读取失败: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatalf("设置测试 DACL 失败: %v", err)
	}
	runtime.KeepAlive(sd)
}

func readTestSDString(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		t.Fatalf("读取安全描述符失败: %v", err)
	}
	return sd.String()
}

func readTestOwnerSID(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		t.Fatalf("读取 Owner 安全描述符失败: %v", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		t.Fatalf("读取 Owner 失败: %v", err)
	}
	return owner.String()
}

func makeJunction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("创建 junction 失败 link=%s target=%s out=%s err=%v", link, target, string(out), err)
	}
}

func TestACLApplyAndCheckProtected(t *testing.T) {
	curSID := testCurrentSID(t)
	dir := filepath.Join(t.TempDir(), "protDir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applyProtectedDirDACL(dir); err != nil {
		t.Fatalf("applyProtectedDirDACL 失败: %v", err)
	}
	if err := checkProtectedDirDACL(dir); err != nil {
		t.Fatalf("checkProtectedDirDACL 失败: %v", err)
	}
	sddl := readTestSDString(t, dir)
	if !strings.Contains(sddl, "D:P") || !strings.Contains(sddl, "OICI") {
		t.Fatalf("目录 SDDL 未符合 D:P OICI 预期: %s", sddl)
	}

	file := filepath.Join(dir, "a.log")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applyProtectedFileDACL(file); err != nil {
		t.Fatalf("applyProtectedFileDACL 失败: %v", err)
	}
	if err := checkProtectedFileDACL(file); err != nil {
		t.Fatalf("checkProtectedFileDACL 失败: %v", err)
	}
	if !strings.Contains(readTestSDString(t, file), "D:P") {
		t.Fatal("文件未置 D:P")
	}
	_ = curSID
}

func TestMoveFileNoReplaceAndExistsErr(t *testing.T) {
	dir := t.TempDir()
	oldP := filepath.Join(dir, "old.jsonl")
	dstP := filepath.Join(dir, "dst.jsonl")
	if err := os.WriteFile(oldP, []byte("new-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstP, []byte("orig-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := moveFileNoReplace(oldP, dstP)
	if err == nil || !isTargetExistsErr(err) {
		t.Fatalf("目标已存在时应返回 80/183 错误，实际 err=%v", err)
	}
	b, rerr := os.ReadFile(dstP)
	if rerr != nil || string(b) != "orig-content" {
		t.Fatalf("已存在目标被覆盖！content=%q err=%v", string(b), rerr)
	}
	if _, serr := os.Lstat(oldP); serr != nil {
		t.Fatal("移动失败后源文件不应消失")
	}

	if err := os.Remove(dstP); err != nil {
		t.Fatal(err)
	}
	if err := moveFileNoReplace(oldP, dstP); err != nil {
		t.Fatalf("目标不存在时移动应成功: %v", err)
	}
	b, rerr = os.ReadFile(dstP)
	if rerr != nil || string(b) != "new-content" {
		t.Fatalf("移动后内容不正确: %q %v", string(b), rerr)
	}

	for _, base := range []error{windows.ERROR_FILE_EXISTS, windows.ERROR_ALREADY_EXISTS} {
		if !isTargetExistsErr(base) {
			t.Fatalf("isTargetExistsErr(%v) 应为 true", base)
		}
		if !isTargetExistsErr(fmt.Errorf("wrapped move: %w", base)) {
			t.Fatalf("包装后的 isTargetExistsErr(%v) 应为 true", base)
		}
	}
	for _, notExist := range []error{nil, errors.New("other"), windows.ERROR_ACCESS_DENIED} {
		if isTargetExistsErr(notExist) {
			t.Fatalf("isTargetExistsErr(%v) 应为 false", notExist)
		}
	}
}

func TestInstanceLockAndAuditLocks(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), ".instance.lock")
	f1, err := acquireInstanceLock(lockPath)
	if err != nil {
		t.Fatalf("首次 acquireInstanceLock 失败: %v", err)
	}
	if err := checkProtectedFileDACL(lockPath); err != nil {
		t.Fatalf("实例锁文件 DACL 校验失败: %v", err)
	}

	start := time.Now()
	f2, err2 := acquireInstanceLock(lockPath)
	elapsed := time.Since(start)
	if err2 == nil || f2 != nil {
		if f2 != nil {
			_ = f2.Close()
		}
		t.Fatal("第二实例获取同一实例锁应立即失败")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("第二实例加锁拒绝耗时过长: %v", elapsed)
	}
	if !isLockConflictErr(err2) {
		t.Logf("锁冲突错误包装情况（供诊断）: %v", err2)
	}

	// 审计启动锁的有界重试与解锁后恢复。
	auditLock := filepath.Join(filepath.Dir(lockPath), ".audit.lock")
	af1, err := os.OpenFile(auditLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer af1.Close()
	if err := lockAuditHandle(af1); err != nil {
		t.Fatalf("lockAuditHandle 失败: %v", err)
	}
	af2, err := os.OpenFile(auditLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer af2.Close()
	if err := lockAuditStartupHandle(af2, 120*time.Millisecond); err == nil {
		t.Fatal("持锁期间 lockAuditStartupHandle 超时窗口内不应成功")
	}
	if err := unlockAuditHandle(af1); err != nil {
		t.Fatalf("unlockAuditHandle 失败: %v", err)
	}
	if err := lockAuditStartupHandle(af2, 2*time.Second); err != nil {
		t.Fatalf("释放后 lockAuditStartupHandle 应成功: %v", err)
	}
	if err := unlockAuditHandle(af2); err != nil {
		t.Fatalf("unlockAuditHandle(af2) 失败: %v", err)
	}

	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	f3, err := acquireInstanceLock(lockPath)
	if err != nil {
		t.Fatalf("关闭原句柄后应能重新获取实例锁: %v", err)
	}
	_ = f3.Close()
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatal("锁文件应永久保留不删除")
	}
}

func TestCustomDirSecurityAndNoReparse(t *testing.T) {
	curSID := testCurrentSID(t)
	base := t.TempDir()
	dir1 := filepath.Join(base, "customProtected")
	if err := os.MkdirAll(dir1, 0o700); err != nil {
		t.Fatal(err)
	}
	applyTestDACL(t, dir1, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
	beforeSDDL := readTestSDString(t, dir1)
	beforeOwner := readTestOwnerSID(t, dir1)
	if err := checkCustomDirSecurity(dir1); err != nil {
		t.Fatalf("合规受保护自定义目录应通过: %v", err)
	}
	if after := readTestSDString(t, dir1); after != beforeSDDL {
		t.Fatalf("checkCustomDirSecurity 修改了目录 DACL！before=%s after=%s", beforeSDDL, after)
	}
	if afterOwner := readTestOwnerSID(t, dir1); afterOwner != beforeOwner {
		t.Fatal("checkCustomDirSecurity 修改了目录 Owner")
	}

	// 放在仅授予 {SYSTEM, 当前用户} 的干净父目录下继承（不带 P，仅 ID 继承 ACE），确保无外部 BU/BA 继承混入。
	cleanParent := filepath.Join(base, "cleanParent")
	if err := os.MkdirAll(cleanParent, 0o700); err != nil {
		t.Fatal(err)
	}
	applyTestDACL(t, cleanParent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
	dir2 := filepath.Join(cleanParent, "customInheritAllowed")
	if err := os.Mkdir(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkCustomDirSecurity(dir2); err != nil {
		t.Fatalf("未强制 D:P 且继承 SID 合规的自定义目录应通过: %v (SDDL=%s)", err, readTestSDString(t, dir2))
	}

	// junction 目录本身与祖先 reparse 检测。
	outside := filepath.Join(base, "realTarget")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	applyTestDACL(t, outside, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
	junc := filepath.Join(base, "juncDir")
	makeJunction(t, junc, outside)
	if err := checkCustomDirSecurity(junc); err == nil {
		t.Fatal("junction 目录应被 checkCustomDirSecurity 拒绝")
	}
	if err := checkNoReparseAncestors(outside); err != nil {
		t.Fatalf("真实目录 checkNoReparseAncestors 不应报错: %v", err)
	}
	if err := checkNoReparseAncestors(filepath.Join(junc, "sub")); err == nil {
		t.Fatal("经过 junction 祖先的 checkNoReparseAncestors 应报错")
	}
}

func TestACL_D7_OwnerWhitelist(t *testing.T) {
	curSID := testCurrentSID(t)
	t.Run("D7_pure_owner_decision_no_skip", func(t *testing.T) {
		cases := []struct {
			owner string
			want  bool
		}{
			{curSID, true},
			{"S-1-5-18", true},
			{"S-1-5-32-544", true},
			{"S-1-5-21-1234-5678-1002", false},
			{"S-1-1-0", false},
			{"S-1-5-32-545", false},
			{"", false},
		}
		for _, tc := range cases {
			if got := isAllowedOwnerSID(tc.owner, curSID); got != tc.want {
				t.Errorf("isAllowedOwnerSID(%q) = %v, want %v", tc.owner, got, tc.want)
			}
		}
	})

	t.Run("D7_real_nonwhitelist_owner", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "ownedDir")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		origOwner := readTestOwnerSID(t, dir)
		defer func() {
			sd, err := windows.SecurityDescriptorFromString("O:" + origOwner)
			if err == nil {
				o, _, _ := sd.Owner()
				_ = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, o, nil, nil, nil)
			}
		}()

		sd, err := windows.SecurityDescriptorFromString("O:S-1-5-32-545")
		if err != nil {
			t.Fatal(err)
		}
		osid, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		setErr := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, osid, nil, nil, nil)
		runtime.KeepAlive(sd)
		if setErr != nil {
			t.Skipf("当前进程令牌无 SeRestorePrivilege 权限设置非白名单 Owner，纯函数负向断言已全部执行通过（OS 拒绝: %v）", setErr)
		}

		applyTestDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
		if err := checkCustomDirSecurity(dir); err == nil {
			t.Fatal("Owner 为非白名单 Users 组时 checkCustomDirSecurity 必须拒绝")
		}
		if got := readTestOwnerSID(t, dir); got != "S-1-5-32-545" {
			t.Fatalf("MCP 不得修改目录 Owner，期望保持 S-1-5-32-545，实际 %s", got)
		}

		file := filepath.Join(t.TempDir(), "owned.lock")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, osid, nil, nil, nil); err != nil {
			t.Fatalf("设置文件非白名单 Owner 失败: %v", err)
		}
		err = applyProtectedFileDACL(file)
		if err == nil {
			t.Fatal("文件 Owner 非白名单时 applyProtectedFileDACL 回读校验必须失败（Owner 不改）")
		}
		if got := readTestOwnerSID(t, file); got != "S-1-5-32-545" {
			t.Fatalf("applyProtectedFileDACL 不得改 Owner，实际 %s", got)
		}
	})
}

func TestACL_D8_SpecialACERejected(t *testing.T) {
	curSID := testCurrentSID(t)
	guid := "11111111-2222-3333-4444-555555555555"
	cases := []struct {
		name     string
		aceSDDL  string
		optional bool
	}{
		{"object_allow_OA", "OA;OICI;FA;" + guid + ";;S-1-5-18", false},
		{"object_deny_OD", "OD;;FR;" + guid + ";;S-1-5-18", false},
		{"callback_XA", "XA;;FA;;;" + "SY", true},
	}
	for _, tc := range cases {
		t.Run("D8_"+tc.name, func(t *testing.T) {
			// 先验证模板可解析性（XA 在部分系统 SDDL 解析器不支持时仅记录跳过该子项）。
			if _, err := windows.SecurityDescriptorFromString("D:(" + tc.aceSDDL + ")"); err != nil {
				if tc.optional {
					t.Skipf("系统 SecurityDescriptorFromString 不支持解析 %s（%v），OA/OD 已覆盖特殊 ACE 内核类型拦截", tc.name, err)
				}
				t.Fatalf("必须支持的特殊 ACE 测试模板解析失败: %v", err)
			}

			dir := filepath.Join(t.TempDir(), "dir")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			dirSDDL := "D:(" + tc.aceSDDL + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;" + curSID + ")"
			applyTestDACL(t, dir, dirSDDL)
			if err := checkCustomDirSecurity(dir); err == nil {
				t.Fatalf("特殊 ACE %s 未被自定义目录校验拒绝", tc.name)
			}

			file := filepath.Join(t.TempDir(), "f.lock")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			fileAce := strings.Replace(tc.aceSDDL, ";OICI;", ";;", 1)
			fileSDDL := "D:P(" + fileAce + ")(A;;FA;;;SY)(A;;FA;;;" + curSID + ")"
			applyTestDACL(t, file, fileSDDL)
			if err := checkProtectedFileDACL(file); err == nil {
				t.Fatalf("特殊 ACE %s 未被文件 DACL 校验拒绝", tc.name)
			}
			if err := applyProtectedFileDACL(file); err != nil {
				t.Fatalf("applyProtectedFileDACL 应能重设干净模板恢复合规: %v", err)
			}
		})
	}
}

func TestACL_D9_DenyAndUnexpectedAllowRejected(t *testing.T) {
	curSID := testCurrentSID(t)

	t.Run("D9_deny_ACE_on_custom_dir", func(t *testing.T) {
		for _, sddl := range []string{
			"D:(D;;FR;;;SY)(A;;FA;;;SY)(A;;FA;;;" + curSID + ")",
			"D:(D;OICI;FR;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;" + curSID + ")",
		} {
			dir := filepath.Join(t.TempDir(), "d")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			applyTestDACL(t, dir, sddl)
			if err := checkCustomDirSecurity(dir); err == nil {
				t.Fatalf("含 Deny ACE 的自定义目录应被拒绝: %s", sddl)
			}
		}
	})

	t.Run("D9_deny_ACE_on_file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "deny.lock")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		applyTestDACL(t, file, "D:P(D;;FR;;;SY)(A;;FA;;;SY)(A;;FA;;;"+curSID+")")
		if err := checkProtectedFileDACL(file); err == nil {
			t.Fatal("含 Deny ACE 的文件应被拒绝")
		}
	})

	t.Run("D9_nonwhitelist_allow_SID_on_file", func(t *testing.T) {
		for _, extra := range []string{"BA", "BU", "WD"} {
			// 共 3 条 Allow（多一条非预期 SID）。
			file := filepath.Join(t.TempDir(), "f3.lock")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			applyTestDACL(t, file, "D:P(A;;FA;;;SY)(A;;FA;;;"+curSID+")(A;;FA;;;"+extra+")")
			if err := checkProtectedFileDACL(file); err == nil {
				t.Fatalf("含额外 Allow %s 的文件应被拒绝", extra)
			}
			// 恰好 2 条 Allow 但其中一条是 BA/WD（证明非只数数量，SID 白名单生效）。
			applyTestDACL(t, file, "D:P(A;;FA;;;"+extra+")(A;;FA;;;"+curSID+")")
			if err := checkProtectedFileDACL(file); err == nil {
				t.Fatalf("Allow 对象替换为 %s（共2条）也必须被拒绝", extra)
			}
		}
	})

	// 注：Windows SetNamedSecurityInfo 会规范化合并重复 ACE 并剥离文件上的 OICI 位，
	// 因此 3 条重复 Allow 与文件 AceFlags 非 0 负向规则直接对内核解析后的纯判定入口做精确断言（100% 执行不跳过）。
	t.Run("D9_three_duplicate_allow_ACEs_pure", func(t *testing.T) {
		faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
		if err != nil {
			t.Fatal(err)
		}
		dacl := &windows.ACL{AceCount: 3}
		ctrl := uint32(windows.SE_DACL_PRESENT | windows.SE_DACL_PROTECTED)
		aces3 := []aclAllowEntry{
			{sid: "S-1-5-18", flags: 0, mask: faMask},
			{sid: curSID, flags: 0, mask: faMask},
			{sid: curSID, flags: 0, mask: faMask},
		}
		if err := validateProtectedFileACL(curSID, ctrl, dacl, aces3, curSID); err == nil {
			t.Fatal("3 条 Allow（即使都是重复合法 SID）也应因 AceCount!=2 拒绝")
		}
		// 对照：恰好 2 条合法 ACE 必须通过（证明纯入口不误杀正常模板）。
		dacl2 := &windows.ACL{AceCount: 2}
		if err := validateProtectedFileACL(curSID, ctrl, dacl2, aces3[:2], curSID); err != nil {
			t.Fatalf("标准 2 条 Allow 纯判定应通过: %v", err)
		}
	})

	t.Run("D9_file_ACE_residual_OICI_flags_pure", func(t *testing.T) {
		faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
		if err != nil {
			t.Fatal(err)
		}
		dacl := &windows.ACL{AceCount: 2}
		ctrl := uint32(windows.SE_DACL_PRESENT | windows.SE_DACL_PROTECTED)
		aces := []aclAllowEntry{
			{sid: "S-1-5-18", flags: 0x03, mask: faMask}, // 残留 OICI
			{sid: curSID, flags: 0x10, mask: faMask},     // 或 INHERITED_ACE
		}
		if err := validateProtectedFileACL(curSID, ctrl, dacl, aces, curSID); err == nil {
			t.Fatal("文件自身 ACE 带 OICI/INHERITED 标志必须拒绝（AceFlags 必须为 0）")
		}
	})
}

func TestACL_D10_InheritanceAndProtectedRules(t *testing.T) {
	curSID := testCurrentSID(t)

	t.Run("D10_custom_dir_inherited_allow_whitelist_OK", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "parent")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		applyTestDACL(t, parent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
		child := filepath.Join(parent, "child")
		if err := os.Mkdir(child, 0o700); err != nil {
			t.Fatal(err)
		}
		sddl := readTestSDString(t, child)
		if !strings.Contains(sddl, "ID") {
			t.Logf("子目录继承 SDDL（供诊断）: %s", sddl)
		}
		if err := checkCustomDirSecurity(child); err != nil {
			t.Fatalf("继承 Allow 全属于 {SYSTEM, 当前用户} 的自定义目录应通过: %v (SDDL=%s)", err, sddl)
		}
	})

	t.Run("D10_custom_dir_inherited_outside_SID_rejected", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "parentBad")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		applyTestDACL(t, parent, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")(A;OICI;FA;;;BU)")
		child := filepath.Join(parent, "child")
		if err := os.Mkdir(child, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := checkCustomDirSecurity(child); err == nil {
			t.Fatalf("继承 ACE 含 Users(BU) 不得豁免，应拒绝（SDDL=%s）", readTestSDString(t, child))
		}
	})

	t.Run("D10_custom_dir_flag_mask_boundaries", func(t *testing.T) {
		faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
		if err != nil {
			t.Fatal(err)
		}
		ctrl := uint32(windows.SE_DACL_PRESENT) // 不要求 PROTECTED
		// IO(0x8) 超出允许掩码 {OI,CI,NP,ID}(0x17) → 拒绝。
		dacl := &windows.ACL{AceCount: 2}
		if err := validateCustomDirACL(curSID, ctrl, dacl, []aclAllowEntry{
			{sid: "S-1-5-18", flags: 0x08, mask: faMask},
			{sid: curSID, flags: 0, mask: faMask},
		}, curSID); err == nil {
			t.Fatal("AceFlags 含 INHERIT_ONLY(0x8) 超出允许掩码应拒绝")
		}
		// 合法组合 OI|CI|NP|ID 全组合（0x17）与 ID（继承 ACE 0x10）→ 允许。
		if err := validateCustomDirACL(curSID, ctrl, dacl, []aclAllowEntry{
			{sid: "S-1-5-18", flags: 0x17, mask: faMask},
			{sid: curSID, flags: 0x10, mask: faMask},
		}, curSID); err != nil {
			t.Fatalf("OI/CI/NP/ID 合法组合及继承 ID 标志不应被拒绝: %v", err)
		}
		// 真实 NP(0x4) 非传播继承标志在自定义目录允许。
		dir := filepath.Join(t.TempDir(), "npFlag")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		applyTestDACL(t, dir, "D:P(A;OINP;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
		if err := checkCustomDirSecurity(dir); err != nil {
			t.Fatalf("自定义目录 NP 继承标志应允许: %v", err)
		}
	})

	t.Run("D10_file_unprotected_inherited_reject_then_reset", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "fparent")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		applyTestDACL(t, parent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+curSID+")")
		file := filepath.Join(parent, "active.jsonl")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkProtectedFileDACL(file); err == nil {
			t.Fatal("未关继承（非 D:P 且带继承 ACE）的文件应判不合规")
		}
		ownerBefore := readTestOwnerSID(t, file)
		if err := applyProtectedFileDACL(file); err != nil {
			t.Fatalf("重设标准文件 DACL 失败: %v", err)
		}
		if err := checkProtectedFileDACL(file); err != nil {
			t.Fatalf("重设后文件校验应通过: %v", err)
		}
		sd, err := windows.GetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		ctrl, _, err := sd.Control()
		if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatal("重设后 SE_DACL_PROTECTED 必须置位")
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil {
			t.Fatal("读取 DACL 失败")
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			if ace.Header.AceFlags != 0 || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				t.Fatalf("重设后文件 ACE 仍带继承标志或类型异常: flags=%d type=%d", ace.Header.AceFlags, ace.Header.AceType)
			}
		}
		if ownerAfter := readTestOwnerSID(t, file); ownerAfter != ownerBefore {
			t.Fatalf("重设文件 DACL 不得改变 Owner: before=%s after=%s", ownerBefore, ownerAfter)
		}
	})
}
