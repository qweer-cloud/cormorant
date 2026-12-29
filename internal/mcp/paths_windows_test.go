//go:build windows

package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

type pathSpy struct {
	lstatCalls int
	attrsCalls int
	longCalls  int
}

func (s *pathSpy) attach(c *pathChecker) {
	ol, oa, og := c.lstatFn, c.fileAttrsFn, c.longPathFn
	c.lstatFn = func(p string) (os.FileInfo, error) {
		s.lstatCalls++
		return ol(p)
	}
	c.fileAttrsFn = func(p string) (uint32, error) {
		s.attrsCalls++
		return oa(p)
	}
	c.longPathFn = func(p string) (string, error) {
		s.longCalls++
		return og(p)
	}
}

func (s *pathSpy) reset() {
	s.lstatCalls, s.attrsCalls, s.longCalls = 0, 0, 0
}

func (s *pathSpy) total() int { return s.lstatCalls + s.attrsCalls + s.longCalls }

type pathFixture struct {
	root        string
	allowedRoot string
	foobarDir   string
	outsideDir  string
	outsideFile string
	subDir      string
	subHar      string
	rootHar     string
}

func newPathFixture(t *testing.T) *pathFixture {
	t.Helper()
	root := t.TempDir()
	f := &pathFixture{
		root:        root,
		allowedRoot: filepath.Join(root, "foo"),
		foobarDir:   filepath.Join(root, "foobar"),
		outsideDir:  filepath.Join(root, "outsideDir"),
	}
	f.outsideFile = filepath.Join(f.outsideDir, "secret.har")
	f.subDir = filepath.Join(f.allowedRoot, "sub")
	f.subHar = filepath.Join(f.subDir, "a.har")
	f.rootHar = filepath.Join(f.allowedRoot, "a.har")

	for _, d := range []string{f.allowedRoot, f.subDir, f.foobarDir, f.outsideDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, content := range map[string]string{
		f.subHar:                            "sub-har",
		f.rootHar:                           "root-har",
		f.outsideFile:                       "top-secret",
		filepath.Join(f.foobarDir, "x.txt"): "prefix-trap",
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func newCheckerWithSpy(t *testing.T, roots []string, cwd string) (*pathChecker, *pathSpy) {
	t.Helper()
	c, err := newPathChecker(roots, cwd)
	if err != nil {
		t.Fatalf("newPathChecker(%v) 失败: %v", roots, err)
	}
	spy := &pathSpy{}
	spy.attach(c)
	return c, spy
}

var allowedReasons = map[string]bool{
	"outside_allowed_roots": true,
	"reparse_point":         true,
	"unsupported_path_form": true,
	"device_name":           true,
	"trailing_dot_or_space": true,
	"drive_relative":        true,
}

func assertPathForbidden(t *testing.T, te *toolError, wantReason string, wantIndex int) {
	t.Helper()
	if te == nil {
		t.Fatal("期望 PATH_FORBIDDEN 错误，实际成功")
	}
	if te.Code != "PATH_FORBIDDEN" {
		t.Fatalf("错误码 = %s，期望 PATH_FORBIDDEN (msg=%s)", te.Code, te.Message)
	}
	r, _ := te.Details["reason"].(string)
	if !allowedReasons[r] {
		t.Fatalf("reason %q 不在白名单内", r)
	}
	if wantReason != "" && r != wantReason {
		t.Fatalf("reason = %q，期望 %q (Details=%v)", r, wantReason, te.Details)
	}
	if idx, ok := te.Details["path_index"].(int); !ok || idx != wantIndex {
		t.Fatalf("path_index = %v，期望 %d", te.Details["path_index"], wantIndex)
	}
	for k := range te.Details {
		if k != "path_index" && k != "reason" {
			t.Fatalf("Details 出现非白名单键 %q", k)
		}
	}
}

func assertInputNotFound(t *testing.T, te *toolError, wantIndex int) {
	t.Helper()
	if te == nil || te.Code != "INPUT_NOT_FOUND" {
		t.Fatalf("期望 INPUT_NOT_FOUND，实际 %+v", te)
	}
	if len(te.Details) != 1 {
		t.Fatalf("INPUT_NOT_FOUND Details 应只含 path_index: %v", te.Details)
	}
	if idx, ok := te.Details["path_index"].(int); !ok || idx != wantIndex {
		t.Fatalf("INPUT_NOT_FOUND path_index = %v，期望 %d", te.Details["path_index"], wantIndex)
	}
}

func lowerDriveForward(p string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	if len(s) >= 2 && s[1] == ':' && s[0] >= 'A' && s[0] <= 'Z' {
		s = string(s[0]+32) + s[1:]
	}
	return s
}

func getShortPath(t *testing.T, p string) string {
	t.Helper()
	p16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(p16, &buf[0], uint32(len(buf)))
	if err != nil {
		return ""
	}
	return string(utf16.Decode(buf[:n]))
}

func TestPathMatrix22(t *testing.T) {
	fx := newPathFixture(t)
	cwd := fx.root

	t.Run("01_drive_abs_normal_mixed_sep_dot_clean", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		raw := lowerDriveForward(fx.allowedRoot) + "/./sub/../" + "a.har"
		got, te := c.CheckPaths([]string{raw})
		if te != nil {
			t.Fatalf("期望放行，实际错误: %+v", te)
		}
		want := upperDriveClean(fx.rootHar)
		if len(got) != 1 || !strings.EqualFold(got[0], want) || strings.Contains(got[0], `/`) {
			t.Fatalf("cleanPaths = %v，期望规范化绝对长路径 %s", got, want)
		}
		if strings.Contains(got[0], `.`+`\`+`.`) || strings.Contains(got[0], `..`) {
			t.Fatalf("输出路径仍含导航分量: %s", got[0])
		}
		if spy.total() == 0 {
			t.Fatal("白名单内路径应在步骤 3/4 触盘检查")
		}
		if c.RecheckFinalPaths(got) != nil {
			t.Fatal("RecheckFinalPaths 对 cleanPaths 应通过")
		}
	})

	t.Run("02_relative_path_from_startCWD", func(t *testing.T) {
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, fx.allowedRoot)
		got, te := c.CheckPaths([]string{`sub\a.har`})
		if te != nil {
			t.Fatalf("相对路径放行失败: %+v", te)
		}
		if len(got) != 1 || !filepath.IsAbs(got[0]) || !strings.EqualFold(got[0], fx.subHar) {
			t.Fatalf("相对路径应解析为绝对路径: %v", got)
		}
	})

	t.Run("03_relative_dotdot_outside_zero_fs", func(t *testing.T) {
		startSub := fx.subDir
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, startSub)
		spy.reset()
		_, te := c.CheckPaths([]string{`..\..\outsideDir\secret.har`})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.total() != 0 {
			t.Fatalf("步骤 2 拒绝应零触盘，实际 lstat=%d attrs=%d long=%d", spy.lstatCalls, spy.attrsCalls, spy.longCalls)
		}
	})

	t.Run("04_sibling_prefix_name_trap", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		spy.reset()
		_, te := c.CheckPaths([]string{filepath.Join(fx.foobarDir, "x.txt")})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.total() != 0 {
			t.Fatalf("相似前缀目录预判越界不应触盘，调用次数=%d", spy.total())
		}
	})

	t.Run("05_drive_relative_C_colon_no_slash", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{"C:foo", "c:sub\\a.har", "D:sub/a.txt"} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "drive_relative", 0)
			if spy.total() != 0 {
				t.Fatalf("驱动器相对路径不应触盘: %s", p)
			}
		}
	})

	t.Run("06_root_relative_no_drive", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{`\Windows\System32`, "/Windows/System32"} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "unsupported_path_form", 0)
			if spy.total() != 0 {
				t.Fatal("无盘符根相对路径不应触盘")
			}
		}
	})

	t.Run("07_unc_and_extended_unc", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{`\\server\share\f.har`, `//server/share/f.har`, `\\?\UNC\server\share\f.har`, `\/server/share`, `/\server`} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "unsupported_path_form", 0)
			if spy.total() != 0 {
				t.Fatalf("UNC 路径不应触盘（禁止访问网络共享）: %s", p)
			}
		}
	})

	t.Run("08_extended_length_prefix", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		spy.reset()
		_, te := c.CheckPaths([]string{`\\?\C:\foo\bar.har`})
		assertPathForbidden(t, te, "unsupported_path_form", 0)
		if spy.total() != 0 {
			t.Fatal("扩展长度前缀不应触盘")
		}
	})

	t.Run("09_device_namespace_and_reserved_names", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{`\\.\pipe\x`, `\\.\PhysicalDrive0`} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "unsupported_path_form", 0)
			if spy.total() != 0 {
				t.Fatalf("设备前缀不应触盘: %s", p)
			}
		}
		for _, name := range []string{"NUL", "NUL.txt", "CON", "COM1", "LPT1.txt", "nul"} {
			spy.reset()
			_, te := c.CheckPaths([]string{filepath.Join(fx.allowedRoot, name)})
			assertPathForbidden(t, te, "device_name", 0)
			if spy.total() != 0 {
				t.Fatalf("保留设备名不应触盘: %s", name)
			}
		}
	})

	t.Run("10_trailing_dot_space_vs_navigation", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{
			filepath.Join(fx.allowedRoot, "file.har."),
			filepath.Join(fx.allowedRoot, "dir ") + `\file.txt`,
		} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "trailing_dot_or_space", 0)
			if spy.total() != 0 {
				t.Fatalf("尾随点/空格 L5 拒绝不应触盘: %s", p)
			}
		}
		// B 组导航分量正常消解放行。
		for _, p := range []string{
			filepath.Join(fx.allowedRoot, ".") + `\sub\..\a.har`,
			filepath.Join(fx.allowedRoot, "sub", ".."),
		} {
			got, te := c.CheckPaths([]string{p})
			if te != nil || len(got) != 1 {
				t.Fatalf("纯导航分量路径不应被尾随点规则误杀: %s err=%+v", p, te)
			}
		}
	})

	t.Run("11_question_hash_control_ESC_empty", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{
			filepath.Join(fx.allowedRoot, "bad?.har"),
			filepath.Join(fx.allowedRoot, "bad#name.har"),
			filepath.Join(fx.allowedRoot, "bad\x1b[31m.har"),
			filepath.Join(fx.allowedRoot, "bad\x00nul.har"),
			"",
		} {
			spy.reset()
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "unsupported_path_form", 0)
			if spy.total() != 0 {
				t.Fatalf("L1 拒绝不应触盘: %q", p)
			}
			res := toolErrorResult(te)
			b, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if p != "" && bytes.Contains(b, []byte(p)) {
				t.Fatalf("错误响应泄露了原始非法路径串: %s", string(b))
			}
			if bytes.Contains(b, []byte{0x1b}) || bytes.Contains(b, []byte("?")) {
				t.Fatalf("错误响应含 ESC 或 ? 字符: %s", string(b))
			}
		}
	})

	t.Run("12_last_component_is_junction", func(t *testing.T) {
		junc := filepath.Join(fx.allowedRoot, "junc12")
		makeJunction(t, junc, fx.outsideDir)
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{junc, junc + `\secret.har`} {
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "reparse_point", 0)
		}
	})

	t.Run("13_middle_component_is_junction", func(t *testing.T) {
		junc := filepath.Join(fx.allowedRoot, "junc13")
		makeJunction(t, junc, fx.outsideDir)
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		_, te := c.CheckPaths([]string{filepath.Join(junc, "sub", "secret.har")})
		assertPathForbidden(t, te, "reparse_point", 0)
	})

	t.Run("14_symlink_file_and_dir", func(t *testing.T) {
		linkFile := filepath.Join(fx.allowedRoot, "symFile.har")
		if err := os.Symlink(fx.outsideFile, linkFile); err != nil {
			t.Skipf("当前环境无创建文件符号链接权限（SeCreateSymbolicLinkPrivilege/开发者模式未开启），junction #12/#13 已覆盖 reparse 主防线: %v", err)
		}
		linkDir := filepath.Join(fx.allowedRoot, "symDir")
		if err := os.Symlink(fx.outsideDir, linkDir); err != nil {
			t.Skipf("文件 symlink 已测；目录 symlink 创建权限不足跳过中间级 symlink 子项: %v", err)
		}
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		for _, p := range []string{linkFile, linkDir + `\secret.har`} {
			_, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "reparse_point", 0)
		}
	})

	t.Run("15_allowed_root_is_or_under_junction_rejected", func(t *testing.T) {
		juncRoot := filepath.Join(fx.root, "juncAllowedRoot")
		makeJunction(t, juncRoot, fx.allowedRoot)
		if _, err := newPathChecker([]string{juncRoot}, cwd); err == nil {
			t.Fatal("allowed root 本身是 junction 时 newPathChecker 必须报错拒绝")
		}
		// 位于 junction 之下的真实子目录作为白名单根同样拒绝。
		underJunc := filepath.Join(juncRoot, "sub")
		if _, err := newPathChecker([]string{underJunc}, cwd); err == nil {
			t.Fatal("allowed root 祖先为 junction 时 newPathChecker 必须报错拒绝")
		}
		// 相对路径白名单根与不存在白名单根也拒绝。
		if _, err := newPathChecker([]string{"relative\\root"}, cwd); err == nil {
			t.Fatal("相对路径 allowed root 必须拒绝")
		}
		if _, err := newPathChecker([]string{filepath.Join(fx.root, "no-such-root")}, cwd); err == nil {
			t.Fatal("不存在的 allowed root 必须拒绝")
		}
		// 空切片允许返回空 allowedRoots 的 checker（服务可启动，任何 paths 预判拒绝）。
		cEmpty, err := newPathChecker(nil, cwd)
		if err != nil || cEmpty == nil {
			t.Fatalf("空 rawAllowedRoots 应允许构造 checker（默认不传 --allow-read-root 仍可启动）: %v", err)
		}
		spy := &pathSpy{}
		spy.attach(cEmpty)
		_, te := cEmpty.CheckPaths([]string{fx.rootHar})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.total() != 0 {
			t.Fatal("空 allowedRoots 预判拒绝应零触盘")
		}
	})

	t.Run("16_outside_existing_file_rejected_at_step2_zero_fs", func(t *testing.T) {
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		spy.reset()
		_, te := c.CheckPaths([]string{fx.outsideFile})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.total() != 0 {
			t.Fatalf("白名单外已存在文件应在步骤 2 拒绝，lstat=%d attrs=%d long=%d", spy.lstatCalls, spy.attrsCalls, spy.longCalls)
		}
	})

	t.Run("17_8dot3_short_name_expansion", func(t *testing.T) {
		longSub := filepath.Join(fx.allowedRoot, "longDirectoryNameForEightDotThreeTest")
		if err := os.MkdirAll(longSub, 0o700); err != nil {
			t.Fatal(err)
		}
		longFile := filepath.Join(longSub, "shortNameTargetSample.har")
		if err := os.WriteFile(longFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		shortFile := getShortPath(t, longFile)
		shortSub := getShortPath(t, longSub)
		shortOutside := getShortPath(t, fx.outsideFile)
		if strings.Contains(shortFile, "~") && strings.Contains(shortSub, "~") {
			// 祖先保持 allowedRoot 长名（词法预判可匹配），末级分量使用 8.3 短名。
			leafShortPath := filepath.Join(fx.allowedRoot, filepath.Base(shortSub), filepath.Base(shortFile))
			if !strings.Contains(leafShortPath, "~") {
				t.Fatalf("短名分量构造失败: %s", leafShortPath)
			}
			c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
			got, te := c.CheckPaths([]string{leafShortPath})
			if te != nil || len(got) != 1 {
				t.Fatalf("8.3 短名路径应展开放行: short=%s err=%+v", leafShortPath, te)
			}
			if strings.Contains(got[0], "~") || !strings.EqualFold(got[0], longFile) {
				t.Fatalf("展开结果不应含 ~ 短名且应等于长路径: got=%s want=%s", got[0], longFile)
			}
			// 长名展开后产生别名越界（通过 spy 模拟 longPathFn 返回根外路径）必须被步骤 4 二次复核拒绝。
			spy.reset()
			origLong := c.longPathFn
			c.longPathFn = func(p string) (string, error) { return fx.outsideFile, nil }
			_, te = c.CheckPaths([]string{fx.rootHar})
			assertPathForbidden(t, te, "outside_allowed_roots", 0)
			c.longPathFn = origLong

			// 白名单外短名同样拒绝。
			_, te = c.CheckPaths([]string{shortOutside})
			assertPathForbidden(t, te, "outside_allowed_roots", 0)
		} else {
			t.Logf("本机卷未生成 8.3 短名（short=%q），改用 longPathFn spy 验证短名展开与二次白名单复核逻辑", shortFile)
			c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
			origLong := c.longPathFn
			c.longPathFn = func(p string) (string, error) { return longFile, nil }
			got, te := c.CheckPaths([]string{fx.rootHar})
			if te != nil || len(got) != 1 || !strings.EqualFold(got[0], longFile) {
				t.Fatalf("longPathFn 展开结果应作为 cleanPaths 返回: got=%v err=%+v", got, te)
			}
			c.longPathFn = func(p string) (string, error) { return fx.outsideFile, nil }
			_, te = c.CheckPaths([]string{fx.rootHar})
			assertPathForbidden(t, te, "outside_allowed_roots", 0)
			c.longPathFn = origLong
		}
	})

	t.Run("18_outside_existence_indistinguishable_byte_for_byte", func(t *testing.T) {
		// 构造悬空 junction（指向不存在的目录）。
		danglingTarget := filepath.Join(fx.root, "targetToBeRemoved")
		if err := os.MkdirAll(danglingTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		danglingJunc := filepath.Join(fx.outsideDir, "danglingJunc")
		makeJunction(t, danglingJunc, danglingTarget)
		if err := os.Remove(danglingTarget); err != nil {
			t.Fatal(err)
		}
		if attrs, err := platformFileAttrs(danglingJunc); err != nil || attrs&fileAttributeReparsePoint == 0 {
			t.Fatalf("悬空 junction 预置应具备 reparse 属性（attrs=%x err=%v）", attrs, err)
		}

		outsideTargets := []string{
			fx.outsideFile, // a 已存在秘密文件
			fx.outsideDir,  // b 已存在目录
			filepath.Join(fx.root, "noSuchParent", "noSuchChild.har"), // c 完全不存在的路径
			filepath.Join(danglingJunc, "x.har"),                      // d 悬空 junction 路径
		}
		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)

		var firstJSON []byte
		var firstSDDLString string
		for i, p := range outsideTargets {
			spy.reset()
			got, te := c.CheckPaths([]string{p})
			assertPathForbidden(t, te, "outside_allowed_roots", 0)
			if got != nil {
				t.Fatalf("拒绝时不应返回 cleanPaths: %v", got)
			}
			if spy.total() != 0 {
				t.Fatalf("目标 %d 触盘次数应为 0，实际 %d", i, spy.total())
			}
			res := toolErrorResult(te)
			b, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte("outsideDir")) || bytes.Contains(b, []byte("noSuch")) || bytes.Contains(b, []byte("secret")) {
				t.Fatalf("响应 JSON 泄露路径片段: %s", string(b))
			}
			if i == 0 {
				firstJSON = b
				firstSDDLString = te.Details["reason"].(string)
			} else {
				if !bytes.Equal(firstJSON, b) {
					t.Fatalf("白名单外 4 类路径响应 JSON 必须逐字节一致！\n#0: %s\n#%d: %s", string(firstJSON), i, string(b))
				}
				if te.Details["reason"] != firstSDDLString || te.Message == "" || te.Retryable {
					t.Fatal("错误码/message/retryable/details 应完全一致")
				}
			}
		}

		// 对照组 e：白名单内不存在（父目录存在）→ INPUT_NOT_FOUND。
		spy.reset()
		_, teIn := c.CheckPaths([]string{filepath.Join(fx.allowedRoot, "not-exist.har")})
		assertInputNotFound(t, teIn, 0)
		if spy.total() == 0 {
			t.Fatal("白名单内不存在路径应进入步骤 3 触盘检查")
		}
	})

	t.Run("19_final_recheck_toctou_window", func(t *testing.T) {
		victim := filepath.Join(fx.allowedRoot, "victim19.har")
		if err := os.WriteFile(victim, []byte("v"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		clean, te := c.CheckPaths([]string{victim})
		if te != nil {
			t.Fatal(te)
		}
		wantLong, err := platformLongPath(victim)
		if err != nil {
			t.Fatal(err)
		}
		if clean[0] != upperDriveClean(wantLong) {
			t.Fatalf("InputPaths 应传规范化长路径: %s", clean[0])
		}
		if te := c.RecheckFinalPaths(clean); te != nil {
			t.Fatalf("未变更前复查应通过: %+v", te)
		}

		// 预检后替换为 junction。
		if err := os.Remove(victim); err != nil {
			t.Fatal(err)
		}
		makeJunction(t, victim, fx.outsideDir)
		te = c.RecheckFinalPaths(clean)
		assertPathForbidden(t, te, "reparse_point", 0)
		// 移除 junction 链接本身（os.Remove 只删除链接不删目标目录）。
		if err := os.Remove(victim); err != nil {
			t.Fatal(err)
		}
		// 预检后删除文件 → INPUT_NOT_FOUND 不带路径字符串。
		te = c.RecheckFinalPaths(clean)
		assertInputNotFound(t, te, 0)
		b, _ := json.Marshal(toolErrorResult(te))
		if bytes.Contains(b, []byte("victim19")) {
			t.Fatalf("复查错误泄露文件路径: %s", string(b))
		}

		// 越界路径复查 → PATH_FORBIDDEN outside_allowed_roots。
		assertPathForbidden(t, c.RecheckFinalPaths([]string{fx.outsideFile}), "outside_allowed_roots", 0)
	})

	t.Run("20_navigation_and_drive_root_not_killed", func(t *testing.T) {
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, fx.allowedRoot)
		got, te := c.CheckPaths([]string{"."})
		if te != nil || len(got) != 1 || !strings.EqualFold(got[0], fx.allowedRoot) {
			t.Fatalf("startCWD 在 allowedRoot 时 . 应放行: got=%v err=%+v", got, te)
		}
		_, te = c.CheckPaths([]string{".."})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)

		// sub\..\.. 折叠等于 allowedRoot（rel == "." 允许）。
		c2, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		got, te = c2.CheckPaths([]string{filepath.Join(fx.allowedRoot, "sub", "..") + `\.`})
		if te != nil || len(got) != 1 || !strings.EqualFold(got[0], fx.allowedRoot) {
			t.Fatalf("allowedRoot 下的 sub\\..\\. 应 Clean 为根自身并放行: got=%v err=%+v", got, te)
		}

		// C:\ 盘符根本身词法 L5 不误杀，随后白名单预判报 outside_allowed_roots 且不触盘。
		cSpy, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		spy.reset()
		_, te = cSpy.CheckPaths([]string{`C:\`})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.total() != 0 {
			t.Fatal("C:\\ 盘符根预判拒绝不应触盘")
		}
	})

	t.Run("21_drive_abs_mixed_sep_and_pseudo_drive", func(t *testing.T) {
		// ① c:/foo/bar.har 纯词法（不依赖文件存在）：L2 先替换斜杠，识别为盘符绝对而非 drive_relative。
		norm, reason := lexicalNormalize("c:/foo/bar.har", cwd)
		if reason != "" || norm != `C:\foo\bar.har` {
			t.Fatalf("c:/foo/bar.har 词法结果错误: norm=%q reason=%q", norm, reason)
		}
		// 用真实存在的 c:/... 路径走完整 CheckPaths。
		c, _ := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		got, te := c.CheckPaths([]string{lowerDriveForward(fx.rootHar)})
		if te != nil || len(got) != 1 {
			t.Fatalf("c:/ 混合分隔盘符绝对路径应放行: %v %v", got, te)
		}

		// ② c:foo/bar.har → drive_relative。
		_, te = c.CheckPaths([]string{"c:foo/bar.har"})
		assertPathForbidden(t, te, "drive_relative", 0)

		// ③ C|/ 伪盘符：p2[1] != ':' 按相对路径处理，不崩溃。
		_, reason3 := lexicalNormalize("C|/", cwd)
		if reason3 == "drive_relative" {
			t.Fatalf("C|/ 不应误判 drive_relative: %s", reason3)
		}
		_, te = c.CheckPaths([]string{"C|/"})
		if te != nil && te.Code != "PATH_FORBIDDEN" && te.Code != "INPUT_NOT_FOUND" {
			t.Fatalf("伪盘符路径返回了未预期错误码: %+v", te)
		}
	})

	t.Run("22_outside_junction_prioritized_over_reparse", func(t *testing.T) {
		targetIn := filepath.Join(fx.outsideDir, "realSub")
		if err := os.MkdirAll(targetIn, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetIn, "secret.har"), []byte("s"), 0o600); err != nil {
			t.Fatal(err)
		}
		juncOut2 := filepath.Join(fx.outsideDir, "juncOutReal")
		makeJunction(t, juncOut2, targetIn)

		c, spy := newCheckerWithSpy(t, []string{fx.allowedRoot}, cwd)
		spy.reset()
		_, te := c.CheckPaths([]string{filepath.Join(juncOut2, "secret.har")})
		assertPathForbidden(t, te, "outside_allowed_roots", 0)
		if spy.attrsCalls != 0 || spy.lstatCalls != 0 || spy.longCalls != 0 {
			t.Fatalf("白名单外 junction 必须在步骤 2 拦截，fileAttrs/lstat/long 调用应为 0: %d/%d/%d", spy.attrsCalls, spy.lstatCalls, spy.longCalls)
		}

		// 对照白名单内 junction 返回 reparse_point。
		juncIn := filepath.Join(fx.allowedRoot, "juncIn22")
		makeJunction(t, juncIn, fx.allowedRoot)
		_, te = c.CheckPaths([]string{filepath.Join(juncIn, "a.har")})
		assertPathForbidden(t, te, "reparse_point", 0)
	})
}

func TestNewPathCheckerDedupAndNormalization(t *testing.T) {
	fx := newPathFixture(t)
	// 传正斜杠与小写盘符、带 . 的重复根，应去重为单个 Clean 后的长路径根。
	raw1 := lowerDriveForward(fx.allowedRoot) + "/."
	c2, err := newPathChecker([]string{raw1, fx.allowedRoot}, fx.root)
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.allowedRoots) != 1 {
		t.Fatalf("相同根应去重，实际 allowedRoots=%v", c2.allowedRoots)
	}
	// 包含关系：等于根目录本身也允许（rel == "."）。
	got, te := c2.CheckPaths([]string{fx.allowedRoot})
	if te != nil || len(got) != 1 {
		t.Fatalf("目标等于 allowedRoot 本身应允许: got=%v err=%+v", got, te)
	}
}
