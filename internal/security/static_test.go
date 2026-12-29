package security

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// prodGoFiles 返回仓库内所有非测试 Go 源文件（相对路径 -> 源码）。
func prodGoFiles(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "docs") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		out[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("未找到生产 Go 源文件")
	}
	return out
}

// syscallAllowlist syscall 精确白名单：文件 -> 允许引用的符号集合。
// syscall 包整体仍禁止；仅下列文件可导入，且只能引用清单内符号，
// 新增文件或新增符号都会被 TestStaticSyscallOnlyInFlockLock 报警，
// 须逐符号审查（只读查询/常量）后才能加入。审查结论（2026-12-27 F3）：
//   - lock_other.go：flock 跨进程文件锁（既有例外）。
//   - mcp/run.go：仅 SIGTERM 常量，传给 signal.NotifyContext 监听退出信号；
//     不发送信号、不操作进程。os 包无 SIGTERM 等价常量，故需 syscall。
//   - mcp/fileidentity_other.go、service/fileidentity_other.go：仅 *Stat_t
//     类型断言，读 Dev/Ino/Nlink 做文件身份与硬链接检测；只读，不发起
//     任何系统调用（数据来自 os.Stat 的 Sys()）。均为 !windows 文件，
//     供云端逻辑测试；生产 Windows 路径不依赖。
var syscallAllowlist = map[string]map[string]bool{
	"internal/secretstore/lock_other.go":     {"Flock": true, "LOCK_EX": true, "LOCK_UN": true, "LOCK_NB": true},
	"internal/mcp/run.go":                    {"SIGTERM": true},
	"internal/mcp/fileidentity_other.go":     {"Stat_t": true},
	"internal/service/fileidentity_other.go": {"Stat_t": true},
	// gui/dialog.go：IFileOpenDialog COM vtable 调用（原生文件/目录选择框），
	// 仅 SyscallN 调系统 COM 接口选路径，不执行进程、不写内存。审查 2026-12-28。
	"internal/gui/dialog.go": {"SyscallN": true},
}

// TestStaticNoDynamicExecutionImports 本机执行安全（INV-1.1/1.4/6.4）：
// 生产代码不得导入命令执行、动态加载、原生系统调用、HTTP 服务/客户端、模板引擎。
func TestStaticNoDynamicExecutionImports(t *testing.T) {
	forbidden := map[string]bool{
		"os/exec":           true,
		"plugin":            true,
		"unsafe":            true,
		"syscall":           true,
		"C":                 true,
		"net/http":          true,
		"net/http/httptest": true,
		"net/http/httputil": true,
		"net":               true,
		"html/template":     true,
		"text/template":     true,
		"log":               true,
		"log/slog":          true,
	}
	files := prodGoFiles(t)
	for path, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
		if err != nil {
			t.Errorf("解析 %s 失败: %v", path, err)
			continue
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			// 唯一例外（P1.4.1 SEC-11）：Windows DPAPI 必须经 *byte 指针/unsafe.Slice
			// 转换 windows.DataBlob；仅允许 secretstore 的 Windows 平台保护文件导入 unsafe，
			// 其余生产代码仍禁止 unsafe/syscall 等（见 TestStaticUnsafeOnlyInDPAPI）。
			if path == "internal/secretstore/protect_windows.go" && p == "unsafe" {
				continue
			}
			// 例外（2026-12-28 GUI 改造）：gui/dialog.go 的 unsafe 仅用于
			// IFileOpenDialog COM 指针传递选路径；gui/frame_windows.go 的
			// unsafe 仅用于 WM_NCCALCSIZE/DWM 结构体指针转换（无边框窗口）。
			// 均不执行进程、不写内存。
			if (path == "internal/gui/dialog.go" || path == "internal/gui/frame_windows.go") && p == "unsafe" {
				continue
			}
			// 例外：syscallAllowlist 中的文件可导入 syscall，但只准引用清单内
			// 符号（逐符号审查，见 TestStaticSyscallOnlyInFlockLock 的 AST 检查）。
			if p == "syscall" {
				if _, ok := syscallAllowlist[path]; ok {
					continue
				}
			}
			if forbidden[p] {
				t.Errorf("%s 导入了禁止的包 %q（本机执行/网络/模板边界）", path, p)
			}
		}
	}
}

// TestStaticUnsafeOnlyInDPAPI unsafe 仅允许出现在 Windows DPAPI 密钥保护文件与
// GUI 原生文件选择框 COM 指针传递中（不得作为通用绕过口子）。
func TestStaticUnsafeOnlyInDPAPI(t *testing.T) {
	files := prodGoFiles(t)
	const allowed = "internal/secretstore/protect_windows.go"
	const allowedGUI = "internal/gui/dialog.go"
	const allowedFrame = "internal/gui/frame_windows.go"
	for path, src := range files {
		if !strings.Contains(src, "\"unsafe\"") {
			continue
		}
		if path != allowed && path != allowedGUI && path != allowedFrame {
			t.Errorf("%s 出现 unsafe 导入，仅 %s 与 %s 允许", path, allowed, allowedGUI)
		}
	}
	src, ok := files[allowed]
	if !ok {
		t.Fatal("缺少 Windows DPAPI 保护文件")
	}
	for _, want := range []string{"windows.CryptProtectData", "windows.CryptUnprotectData", "CRYPTPROTECT_UI_FORBIDDEN", "unsafe.Slice", "unsafe.Pointer"} {
		if !strings.Contains(src, want) {
			t.Errorf("DPAPI 文件缺少 %q", want)
		}
	}
	for _, bad := range []string{"exec.Command", "os.StartProcess", "syscall.", "//go:linkname"} {
		if strings.Contains(src, bad) {
			t.Errorf("DPAPI 文件出现禁止模式 %q", bad)
		}
	}
}

// TestStaticSyscallOnlyInFlockLock syscall 仅允许出现在 syscallAllowlist
// 的文件中，且每个文件只能引用其清单内符号（AST 逐符号核对，别名感知；
// dot/blank import 无法逐符号核对，一律禁止）。实际引用集合必须与清单
// 完全一致：新增符号报警，用不到的清单项也报警（防白名单腐烂）。
func TestStaticSyscallOnlyInFlockLock(t *testing.T) {
	files := prodGoFiles(t)
	for path := range syscallAllowlist {
		if _, ok := files[path]; !ok {
			t.Errorf("syscall 白名单文件 %s 不存在，应移除清单项", path)
		}
	}
	for path, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Errorf("解析 %s 失败: %v", path, err)
			continue
		}
		alias := ""
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil || p != "syscall" {
				continue
			}
			if imp.Name != nil && (imp.Name.Name == "." || imp.Name.Name == "_") {
				t.Errorf("%s 以 %s 形式导入 syscall，无法逐符号核对，禁止", path, imp.Name.Name)
				alias = "\x00"
				continue
			}
			alias = "syscall"
			if imp.Name != nil {
				alias = imp.Name.Name
			}
		}
		if alias == "" {
			continue
		}
		allowed, ok := syscallAllowlist[path]
		if !ok {
			t.Errorf("%s 导入 syscall 不在白名单（syscall 包整体禁止，新增须逐符号审查）", path)
			continue
		}
		used := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == alias {
				used[sel.Sel.Name] = true
			}
			return true
		})
		for sym := range used {
			if !allowed[sym] {
				t.Errorf("%s 引用 syscall.%s 不在其白名单内（新增符号须逐符号审查后加入 syscallAllowlist）", path, sym)
			}
		}
		for sym := range allowed {
			if !used[sym] {
				t.Errorf("%s 白名单符号 syscall.%s 未被引用，应从 syscallAllowlist 移除", path, sym)
			}
		}
		for _, bad := range []string{"exec.Command", "os.StartProcess", "//go:linkname"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s 出现禁止模式 %q", path, bad)
			}
		}
	}
}

// TestStaticNoHTTPServerOrOutboundNetwork 当前实现不监听端口、不外联网络。
func TestStaticNoHTTPServerOrOutboundNetwork(t *testing.T) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\bnet\.Listen\b`),
		regexp.MustCompile(`\bhttp\.ListenAndServe`),
		regexp.MustCompile(`\bhttp\.Server\b`),
		regexp.MustCompile(`\bnet\.Dial\b`),
		regexp.MustCompile(`\bhttp\.Get\(`),
		regexp.MustCompile(`\bhttp\.Post\(`),
		regexp.MustCompile(`\bhttp\.Client\b`),
		regexp.MustCompile(`\bexec\.Command\(`),
		regexp.MustCompile(`\bos\.StartProcess\(`),
		regexp.MustCompile(`//go:linkname`),
	}
	files := prodGoFiles(t)
	for path, src := range files {
		// 去掉注释再检查，避免文档注释误报；仅做粗粒度行检查足够。
		for _, re := range patterns {
			if re.MatchString(src) {
				t.Errorf("%s 命中禁止模式 %s", path, re.String())
			}
		}
	}
}

// TestStaticHTMLNoDangerousSinks HTML 报告只能以 textContent 渲染数据，带 CSP，
// 无危险 DOM sink、无外部资源（INV-1.7 / SEC-6）。
func TestStaticHTMLNoDangerousSinks(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "internal", "report", "html.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		"textContent",
		"Object.create(null)",
		"UNSAFE_DISPLAY_RE",
		"Content-Security-Policy",
		"default-src 'none'",
		"escapeJSONUnsafe",
		"json.Marshal(rep)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("html.go 缺少安全控制 %q", want)
		}
	}
	for _, bad := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
		"eval(", "new Function", "Function(", "srcdoc", "javascript:",
		"<script src", "<link", `href=`, `src=`, "http://", "https://",
	} {
		if strings.Contains(src, bad) {
			t.Errorf("html.go 出现危险模式 %q", bad)
		}
	}
}

// TestStaticSQLParameterized SQLite 全部 SQL 参数化：格式化字符串只允许 %d
// （用于 LIMIT 与计数），不得把 SQL 标识符/用户值拼进格式串（INV-3.4）。
func TestStaticSQLParameterized(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "store", "sqlite")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	verbRe := regexp.MustCompile(`%%|%[-+# 0-9]*([a-zA-Z])`)
	sqlRe := regexp.MustCompile(`(?i)\b(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER\s+BY|FROM)\b`)
	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("解析 %s: %v", path, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Sprintf" {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != "fmt" {
				return true
			}
			checked++
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Errorf("%s: fmt.Sprintf 格式串必须是常量字面量", path)
				return true
			}
			format, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("%s: 无法解析格式串: %v", path, err)
				return true
			}
			for _, m := range verbRe.FindAllStringSubmatch(format, -1) {
				if m[0] == "%%" {
					continue
				}
				if m[1] != "d" {
					t.Errorf("%s: fmt.Sprintf 只允许 %%d，发现 %q（format=%q）", path, m[0], format)
				}
			}
			if sqlRe.MatchString(format) {
				t.Errorf("%s: SQL 语句不得经 fmt.Sprintf 拼接: %q", path, format)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("未发现任何 fmt.Sprintf 检查点，静态测试失效")
	}
}

// TestStaticExportFilesPrivate 报告导出文件以 0600 创建（POSIX），不得使用
// os.Create 默认权限（SEC-10）。
func TestStaticExportFilesPrivate(t *testing.T) {
	files := prodGoFiles(t)
	for path, src := range files {
		if strings.Contains(src, "os.Create(") {
			t.Errorf("%s 使用了 os.Create（权限受 umask 影响），应使用 0600 OpenFile", path)
		}
	}
	for _, rel := range []string{"internal/cli/cli.go", "internal/gui/export.go"} {
		src, ok := files[rel]
		if !ok {
			t.Fatalf("缺少文件 %s", rel)
		}
		if !strings.Contains(src, "0o600") || !strings.Contains(src, "os.OpenFile(") {
			t.Errorf("%s 导出文件应以 0600 创建", rel)
		}
	}
	// SQLite 库文件同样最小权限：POSIX 预创建 0600，Windows 受保护 DACL。
	if src := files["internal/store/sqlite/harden_other.go"]; !strings.Contains(src, "0o600") {
		t.Error("harden_other.go 数据库文件应以 0600 创建/收紧")
	}
	if src := files["internal/store/sqlite/harden_windows.go"]; !strings.Contains(src, "PROTECTED_DACL_SECURITY_INFORMATION") {
		t.Error("harden_windows.go 数据库文件应设置受保护 DACL")
	}
}

// TestStaticSupplyChainPinned 供应链约束：禁止引入浏览器自动化/JS 运行时依赖，
// 禁止本地 replace；Go 工具链与 brotli 必须为已修复版本（SEC-1/SEC-13）。
// 例外（2026-12-28 mei 批准 GUI 改造）：jchv/go-webview2 为系统 WebView2
// Runtime 的纯 Go 绑定（界面本地内嵌、不联网），版本必须精确钉死。
func TestStaticSupplyChainPinned(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	mod := string(b)
	// replace 指令结构化检查（任意空白变体，含 tab/行首）。
	for _, line := range strings.Split(mod, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "replace" {
			t.Errorf("go.mod 出现 replace 指令: %q", line)
		}
	}
	for _, bad := range []string{
		"wails", "electron", "chromedp", "playwright",
		"goja", "otto", "quickjs", "rod", "selenium",
		"andybalholm/brotli v1.1.1",
	} {
		if strings.Contains(strings.ToLower(mod), strings.ToLower(bad)) {
			t.Errorf("go.mod 出现受禁依赖/版本或 replace: %q", bad)
		}
	}
	if !strings.Contains(mod, "go 1.26.12") {
		t.Errorf("go.mod 应升级到 go 1.26.12（SEC-13 工具链公告），实际:\n%s", mod)
	}
	if !strings.Contains(mod, "github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808") {
		t.Errorf("go-webview2 必须精确钉死已审查版本，实际:\n%s", mod)
	}
	if !strings.Contains(mod, "github.com/andybalholm/brotli v1.2.7") {
		t.Errorf("brotli 应升级到 v1.2.7（GO-2026-6888），实际:\n%s", mod)
	}
	// go.sum 必须含每个直接依赖的校验条目（防删 go.sum 绕过校验）。
	sumBytes, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatalf("缺少 go.sum: %v", err)
	}
	sum := string(sumBytes)
	inRequire := false
	for _, line := range strings.Split(mod, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "require (" {
			inRequire = true
			continue
		}
		if inRequire && trimmed == ")" {
			inRequire = false
			continue
		}
		if !inRequire || strings.Contains(trimmed, "// indirect") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && !strings.Contains(sum, fields[0]+" "+fields[1]+" ") {
			t.Errorf("go.sum 缺少直接依赖 %s %s 的校验条目", fields[0], fields[1])
		}
	}
}

// TestStaticFingerprintNoKeyExport 指纹服务不导出密钥：无 JSON/文本序列化、
// 无文件/日志输出；Service 仅暴露计算与版本方法（INV-3.3）。
func TestStaticFingerprintNoKeyExport(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "fingerprint")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, bad := range []string{"MarshalJSON", "MarshalText", "GobEncode", "os.WriteFile", "os.OpenFile", "os.Create", "log.", "fmt.Print", "println("} {
			if strings.Contains(src, bad) {
				t.Errorf("%s 出现禁止的密钥导出/输出模式 %q", e.Name(), bad)
			}
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 {
				return true
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			id, ok := recv.(*ast.Ident)
			if !ok || id.Name != "Service" {
				return true
			}
			if !ast.IsExported(fn.Name.Name) {
				return true
			}
			switch fn.Name.Name {
			// Compute/Candidates 只输出 HMAC 指纹；KeyID/RetiredKeyIDs 只输出
			// key_id（非密钥材料）；String/GoString 必须脱敏（见下断言）；
			// Close 清零。任何新导出方法仍须显式加入白名单审查。
			case "Version", "Compute", "ComputeRaw", "ComputeExact", "Candidates",
				"KeyID", "RetiredKeyIDs", "Close", "String", "GoString":
				return true
			}
			t.Errorf("%s: Service 出现未预期的导出方法 %s（防止密钥导出通道）", e.Name(), fn.Name.Name)
			return true
		})
	}
}

// ---- C-20 加强：别名/dot import、AST 危险调用、SQL 拼接、文件权限、
// StaticSecret 生产引用、unix 导入范围 ----

// importAliases 返回 localName -> importPath（处理别名；dot/blank 特殊标记）。
func importAliases(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		} else {
			parts := strings.Split(p, "/")
			name = parts[len(parts)-1]
			// x/sys/unix、x/sys/windows 等包名即末段；go-sqlite 等无此形态。
			name = strings.ReplaceAll(name, "-", "_")
		}
		out[name] = p
	}
	return out
}

// TestStaticNoAliasBypass 别名导入不得绕过禁止包；dot import 仅允许既有
// walk declarative（GUI 声明式 UI）；reflect 禁止（可绕过未导出字段保护）。
func TestStaticNoAliasBypass(t *testing.T) {
	forbidden := map[string]bool{
		"os/exec": true, "plugin": true, "unsafe": true, "syscall": true,
		"C": true, "net": true, "net/http": true, "reflect": true,
		"html/template": true, "text/template": true,
	}
	allowedUnsafe := "internal/secretstore/protect_windows.go"
	// gui/dialog.go 的 unsafe 仅用于 COM 指针传递；gui/frame_windows.go
	// 的 unsafe 仅用于 WM_NCCALCSIZE/DWM 结构体指针转换（无边框窗口）。
	allowedUnsafeGUI := "internal/gui/dialog.go"
	allowedUnsafeFrame := "internal/gui/frame_windows.go"

	allowedDot := map[string]string{}
	// x/sys/unix 仅允许平台文件（锁/权限/renameat2/硬链接计数）。
	allowedUnix := map[string]bool{
		"internal/store/sqlite/harden_other.go":       true,
		"internal/store/sqlite/writer_lease_other.go": true,
		"internal/secretstore/protect_other.go":       true,
		"internal/secretstore/publish_linux.go":       true,
		"internal/atomicfile/replace_other.go":        true,
	}
	files := prodGoFiles(t)
	for path, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
		if err != nil {
			t.Errorf("解析 %s 失败: %v", path, err)
			continue
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if imp.Name != nil && imp.Name.Name == "." && allowedDot[path] != p {
				t.Errorf("%s dot import %q（可绕过包名检查）", path, p)
			}
			if p == "unsafe" && (path == allowedUnsafe || path == allowedUnsafeGUI || path == allowedUnsafeFrame) {
				continue
			}
			if p == "syscall" {
				if _, ok := syscallAllowlist[path]; ok {
					continue
				}
			}
			if forbidden[p] {
				t.Errorf("%s 导入禁止包 %q（别名不豁免）", path, p)
			}
			if p == "golang.org/x/sys/unix" && !allowedUnix[path] {
				t.Errorf("%s 导入 x/sys/unix 不在允许清单", path)
			}
		}
	}
}

// TestStaticDangerousCallsAST 按解析后的导入路径检查危险调用，
// 别名导入 os/exec/windows 等无法绕过。
func TestStaticDangerousCallsAST(t *testing.T) {
	type rule struct {
		pkg   string
		names map[string]bool // nil = 全部禁止
	}
	rules := []rule{
		{"os", map[string]bool{"StartProcess": true}},
		{"os/exec", nil},
		{"syscall", map[string]bool{"Exec": true, "StartProcess": true, "ForkExec": true}},
		{"golang.org/x/sys/windows", map[string]bool{
			"CreateProcess": true, "CreateProcessAsUser": true,
			"ShellExecute": true, "WinExec": true, "VirtualAlloc": true,
			"VirtualProtect": true, "WriteProcessMemory": true,
			"CreateRemoteThread": true,
		}},
		{"golang.org/x/sys/unix", map[string]bool{
			"Exec": true, "ForkExec": true, "PtraceAttach": true,
		}},
	}
	files := prodGoFiles(t)
	for path, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Errorf("解析 %s 失败: %v", path, err)
			continue
		}
		aliases := importAliases(f)
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkgPath, ok := aliases[id.Name]
			if !ok {
				return true
			}
			for _, r := range rules {
				if pkgPath == r.pkg && (r.names == nil || r.names[sel.Sel.Name]) {
					t.Errorf("%s 调用危险 API %s.%s", path, pkgPath, sel.Sel.Name)
				}
			}
			return true
		})
	}
}

// TestStaticSQLConcat SQL 字符串拼接只允许：字符串字面量、quoteIdent(...)
// （标识符引用转义）、strconv.Itoa(...)（整数）、*Cols 常量、joined
// （quoteIdent 列表 Join）、*.addDDL（内部常量 DDL 片段）。
// strings.Builder 写入 SQL 关键字时同样受限。
func TestStaticSQLConcat(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "store", "sqlite")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sqlRe := regexp.MustCompile(`(?i)\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|CREATE TABLE|ALTER TABLE|DROP TABLE|PRAGMA)\b`)
	var allowedOperand func(e ast.Expr) bool
	allowedOperand = func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.BasicLit:
			return v.Kind == token.STRING
		case *ast.Ident:
			return strings.HasSuffix(v.Name, "Cols") || v.Name == "joined"
		case *ast.SelectorExpr:
			return v.Sel.Name == "addDDL"
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "quoteIdent" {
				return true
			}
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Itoa" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "strconv" {
					return true
				}
			}
			return false
		case *ast.BinaryExpr:
			return v.Op == token.ADD && allowedOperand(v.X) && allowedOperand(v.Y)
		case *ast.ParenExpr:
			return allowedOperand(v.X)
		}
		return false
	}
	concatHasSQL := func(e ast.Expr) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && sqlRe.MatchString(s) {
					found = true
				}
			}
			return true
		})
		return found
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("解析 %s: %v", path, err)
		}
		aliases := importAliases(f)
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.BinaryExpr:
				if v.Op == token.ADD && concatHasSQL(v) && !allowedOperand(v) {
					t.Errorf("%s: SQL 拼接含不允许的操作数（仅字面量/quoteIdent/Itoa/*Cols/joined/addDDL）", e.Name())
					return false
				}
			case *ast.CallExpr:
				// fmt 别名 Sprintf 含 SQL 关键字禁止（%d LIMIT 片段不含关键字）。
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" {
					if id, ok := sel.X.(*ast.Ident); ok && aliases[id.Name] == "fmt" && len(v.Args) > 0 {
						if lit, ok := v.Args[0].(*ast.BasicLit); ok {
							if s, err := strconv.Unquote(lit.Value); err == nil && sqlRe.MatchString(s) {
								t.Errorf("%s: Sprintf 拼接 SQL: %q", e.Name(), s)
							}
						} else {
							t.Errorf("%s: Sprintf 格式串必须是常量字面量", e.Name())
						}
					}
				}
				// strings.Builder.WriteString(SQL...) 非字面量禁止。
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok &&
					(sel.Sel.Name == "WriteString" || sel.Sel.Name == "Write") && len(v.Args) == 1 {
					if concatHasSQL(v.Args[0]) && !allowedOperand(v.Args[0]) {
						t.Errorf("%s: Builder 写入 SQL 含不允许操作数", e.Name())
					}
				}
			}
			return true
		})
	}
}

// evalPermExpr 求值权限字面量表达式（八进制字面量或 | 组合）。
func evalPermExpr(e ast.Expr) (int64, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		n, err := strconv.ParseInt(v.Value, 0, 64)
		return n, err == nil
	case *ast.BinaryExpr:
		if v.Op != token.OR {
			return 0, false
		}
		a, ok1 := evalPermExpr(v.X)
		b, ok2 := evalPermExpr(v.Y)
		return a | b, ok1 && ok2
	case *ast.ParenExpr:
		return evalPermExpr(v.X)
	}
	return 0, false
}

// TestStaticFilePermsAST 生产代码创建文件/目录权限上限：
// WriteFile/OpenFile ≤0600，Mkdir/MkdirAll ≤0700（别名感知，AST 求值）。
func TestStaticFilePermsAST(t *testing.T) {
	files := prodGoFiles(t)
	limits := map[string]struct {
		argIdx int
		max    int64
	}{
		"WriteFile": {2, 0o600},
		"OpenFile":  {2, 0o600},
		"Mkdir":     {1, 0o700},
		"MkdirAll":  {1, 0o700},
	}
	for path, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			continue
		}
		aliases := importAliases(f)
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || aliases[id.Name] != "os" {
				return true
			}
			lim, ok := limits[sel.Sel.Name]
			if !ok || len(call.Args) <= lim.argIdx {
				return true
			}
			perm, ok := evalPermExpr(call.Args[lim.argIdx])
			if !ok {
				t.Errorf("%s: os.%s 权限必须是字面量（可静态审查）", path, sel.Sel.Name)
				return true
			}
			if perm&^lim.max != 0 {
				t.Errorf("%s: os.%s 权限 %o 超过上限 %o", path, sel.Sel.Name, perm, lim.max)
			}
			return true
		})
	}
}

// TestStaticStaticSecretNotInProd fingerprint.StaticSecret 仅测试可用：
// 本包外生产代码不得引用；Service/String 脱敏实现必须存在。
func TestStaticStaticSecretNotInProd(t *testing.T) {
	files := prodGoFiles(t)
	for path, src := range files {
		if strings.HasPrefix(path, "internal/fingerprint/") {
			continue
		}
		if strings.Contains(src, "StaticSecret") {
			t.Errorf("%s 生产代码引用 StaticSecret（弱钥入口，C-14）", path)
		}
	}
	svc := files["internal/fingerprint/service.go"]
	for _, want := range []string{
		"func (s *Service) String() string",
		"func (s *Service) GoString() string",
	} {
		if !strings.Contains(svc, want) {
			t.Errorf("fingerprint/service.go 缺少脱敏实现 %q", want)
		}
	}
}
