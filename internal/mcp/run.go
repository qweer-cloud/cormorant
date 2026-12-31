package mcp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

const (
	defaultAuditMaxBytes int64 = 16 << 20
	minAuditMaxBytes     int64 = 64 << 10
	maxAuditMaxBytes     int64 = 1 << 30
)

const rawValuesStartupNotice = "已开启原始值与任务诊断原文读取权限：经显式参数请求的 `value`、`meta` 及 `fail_reason`/`warnings` 原文将以 Raw-First 原样返回（未脱敏），请确认当前 MCP Client 的模型接收方可信。"

type stringListFlag []string

func (s *stringListFlag) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ";")
}

func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

type mcpCLIOptions struct {
	dbPath           string
	allowReadRoots   []string
	allowRawValues   bool
	allowRawEvidence bool
	allowRaw         bool
	readOnly         bool
	profile          mcpProfile
	maxRunning       int
	maxQueryRows     int
	queryTimeout     time.Duration
	minConfidence    int
	hideTentative    bool
	noContext        bool
	auditLog         string
	auditMaxBytes    int64
	auditKeepFiles   int
	target           string
}

func parseMCPFlags(args []string) (*mcpCLIOptions, error) {
	fs := flag.NewFlagSet("cormorant mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	opt := &mcpCLIOptions{}
	var roots stringListFlag
	fs.StringVar(&opt.dbPath, "db", "", "独立 MCP SQLite 数据库路径（默认 <CORMORANT_SECRET_DIR>/mcp/mcp.db 或 %LOCALAPPDATA%/Cormorant/mcp/mcp.db）")
	fs.Var(&roots, "allow-read-root", "允许扫描读取的盘符绝对路径根目录（可重复）")
	fs.BoolVar(&opt.allowRawValues, "allow-raw-values", false, "允许显式请求原始 Finding value/meta 及任务诊断原文（raw:findings）")
	fs.BoolVar(&opt.allowRawEvidence, "allow-raw-evidence", false, "允许读取原始 Evidence context/req_url（raw:evidence）")
	fs.BoolVar(&opt.allowRaw, "allow-raw", false, "等价于同时开启 --allow-raw-values 与 --allow-raw-evidence")
	fs.BoolVar(&opt.readOnly, "read-only", false, "仅不注册 analyze/cancel_task 工具（非数据库只读）")
	profileFlag := fs.String("mcp-profile", string(profileStandard), "工具等级暴露档位：readonly 仅 read 等级工具；standard 默认与既有行为一致；full 全部等级（与 --read-only 冲突）")
	fs.IntVar(&opt.maxRunning, "max-running", 4, "允许同时处于 pending/running 的任务数上限（1-64）")
	fs.IntVar(&opt.maxQueryRows, "max-query-rows", 2000, "单次列表查询行数硬预算（100-50000）")
	fs.DurationVar(&opt.queryTimeout, "query-timeout", 5*time.Second, "单次数据库查询超时时间（1s-30s）")
	fs.IntVar(&opt.minConfidence, "min-confidence", 0, "引擎最低置信度阈值（0-100）")
	fs.BoolVar(&opt.hideTentative, "hide-tentative", false, "引擎是否丢弃 C 类低置信线索")
	fs.BoolVar(&opt.noContext, "no-context", false, "引擎是否不生成上下文片段")
	fs.StringVar(&opt.auditLog, "audit-log", "", "自定义审计日志 JSONL 路径（默认 <dbDir>/audit/mcp-audit.jsonl）")
	fs.StringVar(&opt.target, "target", "", "预绑目标域名（子域名归一到主域名）；多对话各绑各的目标共用同一 mcp.db 按 target 分区")
	fs.Int64Var(&opt.auditMaxBytes, "audit-max-bytes", defaultAuditMaxBytes, "审计活跃文件大小上限（65536-1073741824 字节）")
	fs.IntVar(&opt.auditKeepFiles, "audit-keep-files", 3, "保留的归档审计文件数量上限（1-2000）")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, errors.New("不接受位置参数，请仅使用 --flag 参数")
	}
	opt.allowReadRoots = append([]string(nil), roots...)
	// 环境变量入口：客户端配置不方便改 args 时可用 env 指定允许根，
	// 与 --allow-read-root 合并（校验规则相同，启动时统一检查）。
	for _, r := range filepath.SplitList(os.Getenv("CORMORANT_ALLOW_READ_ROOTS")) {
		if r = strings.TrimSpace(r); r != "" {
			opt.allowReadRoots = append(opt.allowReadRoots, r)
		}
	}
	profile, perr := parseMCPProfile(*profileFlag)
	if perr != nil {
		return nil, perr
	}
	opt.profile = profile
	if opt.profile == profileFull && opt.readOnly {
		return nil, errors.New("--mcp-profile=full 与 --read-only 冲突（full 表示全部工具，--read-only 移除写任务工具），请只保留其一")
	}
	if opt.allowRaw {
		opt.allowRawValues = true
		opt.allowRawEvidence = true
	}
	if opt.maxRunning < 1 || opt.maxRunning > maxRunningCap {
		return nil, errors.New("--max-running 必须在 1..64 范围内")
	}
	if opt.maxQueryRows < 100 || opt.maxQueryRows > 50000 {
		return nil, errors.New("--max-query-rows 必须在 100..50000 范围内")
	}
	if opt.queryTimeout < time.Second || opt.queryTimeout > 30*time.Second {
		return nil, errors.New("--query-timeout 必须在 1s..30s 范围内")
	}
	if opt.minConfidence < 0 || opt.minConfidence > 100 {
		return nil, errors.New("--min-confidence 必须在 0..100 范围内")
	}
	if opt.auditMaxBytes < minAuditMaxBytes || opt.auditMaxBytes > maxAuditMaxBytes {
		return nil, errors.New("--audit-max-bytes 必须在 65536..1073741824 字节范围内")
	}
	if opt.auditKeepFiles < 1 || opt.auditKeepFiles > 2000 {
		return nil, errors.New("--audit-keep-files 必须在 1..2000 范围内")
	}
	return opt, nil
}

// resolveMCPDefaultDBPath 按 §7.4.1 计算默认独立库路径，绝不把 CORMORANT_DB 作为默认目标。
func resolveMCPDefaultDBPath() (string, error) {
	// D-26：环境目录必须是盘符绝对路径，相对路径静默拼 CWD 一律拒绝。
	if sd := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR")); sd != "" {
		if !isDriveAbsForm(strings.ReplaceAll(sd, "/", `\`)) {
			return "", errors.New("CORMORANT_SECRET_DIR 必须是盘符绝对路径")
		}
		return filepath.Join(sd, "mcp", "mcp.db"), nil
	}
	if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
		if !isDriveAbsForm(strings.ReplaceAll(la, "/", `\`)) {
			return "", errors.New("LOCALAPPDATA 必须是盘符绝对路径")
		}
		return filepath.Join(la, "Cormorant", "mcp", "mcp.db"), nil
	}
	return "", errors.New("无法确定默认 mcp.db 路径（CORMORANT_SECRET_DIR 与 LOCALAPPDATA 均为空），请显式传入 --db")
}

// comparableCleanPath 规范化用于大小写不敏感 EqualFold 比较的路径。
func comparableCleanPath(p, startCWD string) string {
	if n, reason := lexicalNormalize(p, startCWD); reason == "" {
		return n
	}
	return strings.ToUpper(filepath.Clean(p))
}

// knownCLIOrGUIDBPaths 返回受保护的 CLI/GUI 默认库与 CORMORANT_DB 集合（§7.4.2 步骤 2 a/b/c）。
func knownCLIOrGUIDBPaths(startCWD string) []string {
	var out []string
	if envDB := strings.TrimSpace(os.Getenv("CORMORANT_DB")); envDB != "" {
		out = append(out, comparableCleanPath(envDB, startCWD))
	}
	la := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	platformDefaultDir := ""
	if la != "" {
		platformDefaultDir = filepath.Join(la, "Cormorant")
	}
	secretDir := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR"))
	if secretDir != "" {
		out = append(out, comparableCleanPath(filepath.Join(secretDir, "cormorant.db"), startCWD))
	} else if platformDefaultDir != "" {
		out = append(out, comparableCleanPath(filepath.Join(platformDefaultDir, "cormorant.db"), startCWD))
	}
	if platformDefaultDir != "" {
		out = append(out, comparableCleanPath(filepath.Join(platformDefaultDir, "cormorant.db"), startCWD))
	}
	return out
}

// checkExistingAncestorsNoReparse 对目标路径已存在的各级祖先做 reparse 属性检查（遇到不存在层级停止）。
func checkExistingAncestorsNoReparse(cleanPath string) error {
	comps := componentPathsFromRoot(filepath.Clean(cleanPath))
	for _, comp := range comps {
		attrs, err := platformFileAttrs(comp)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("读取路径分量属性失败")
		}
		if attrs&fileAttributeReparsePoint != 0 {
			return errors.New("路径包含 reparse point 分量")
		}
	}
	return nil
}

// RunMain 是 cormorant mcp 子命令入口实现（严格按 §7.4.2 六步启动顺序）。
// 所有诊断日志与知情提示只写 stderr（经 report.SanitizeDisplay 中和），stdout 仅承载 JSON-RPC 帧。
func RunMain(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	if stderr == nil {
		stderr = io.Discard
	}
	diagf := func(format string, a ...any) {
		msg := report.SanitizeDisplay(fmt.Sprintf(format, a...))
		msg = strings.ReplaceAll(msg, "\r", " ")
		msg = strings.ReplaceAll(msg, "\n", " ")
		fmt.Fprintln(stderr, msg)
	}

	if runtime.GOOS != "windows" {
		diagf("cormorant mcp v1 不支持当前操作系统平台：需要 Windows DACL 与 LockFileEx 安全能力，拒绝启动")
		return 1
	}

	opt, err := parseMCPFlags(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stderr, "用法: cormorant mcp [--db <dir>\\mcp.db] [--target <域名>] [--allow-read-root <dir>]... [--allow-raw-values] [--allow-raw-evidence] [--read-only] [--mcp-profile readonly|standard|full] [--max-running 1-64] [--audit-log <path>]")
		fmt.Fprintln(stderr, "多实例：多个对话可同时挂同一 mcp.db，按 target 分区（开工 set_target 或 --target 预绑）；--db 自定义目录须为专用目录，DACL 只允许当前用户/SYSTEM/Administrators（库含明文，Administrators 可读），已有普通目录会被拒，可改用尚不存在的专用子目录（程序自动建并加固）或按报错 SID 用 icacls 修。")
		fmt.Fprintln(stderr, "raw 开关：--allow-raw-values 放行敏感规则原始 value/meta（非敏感端点默认可见）；--allow-raw-evidence 放行 get_evidence 原始 context/req_url。两者独立，默认都关。")
		return 0
	}
	if err != nil {
		diagf("启动参数解析失败: %v", err)
		return 1
	}

	startCWD, err := os.Getwd()
	if err != nil {
		diagf("获取启动工作目录失败: %v", err)
		return 1
	}
	lp, lerr := platformLongPath(startCWD)
	if lerr != nil || lp == "" {
		diagf("拒绝启动：展开启动工作目录长路径失败")
		return 1
	}
	startCWD = lp
	startCWD = upperDriveClean(startCWD)

	// ---- 步骤 1：计算并规范化 cleanDBPath（词法与格式门禁） ----
	dbExplicit := strings.TrimSpace(opt.dbPath) != ""
	rawDBPath := opt.dbPath
	if !dbExplicit {
		rawDBPath, err = resolveMCPDefaultDBPath()
		if err != nil {
			diagf("%v", err)
			return 1
		}
	}
	cleanDBPath, reason := lexicalNormalize(rawDBPath, startCWD)
	if reason != "" {
		diagf("拒绝启动：数据库路径词法检查未通过（reason=%s）", reason)
		return 1
	}
	cleanDBPath = filepath.Clean(cleanDBPath)

	// ---- 步骤 2：硬拒绝 CLI/GUI 默认库（别名/硬链接身份比对，D-03）----
	if dbExplicit && !strings.EqualFold(filepath.Base(cleanDBPath), "mcp.db") {
		// D-19：--db 非 mcp.db 一律拒绝，不分存在与否。
		diagf("拒绝启动：--db 必须指向 MCP 专用 mcp.db 文件名")
		return 1
	}
	dbInfo, lstatDBErr := os.Lstat(cleanDBPath)
	dbExists := lstatDBErr == nil
	if lstatDBErr != nil && !errors.Is(lstatDBErr, os.ErrNotExist) {
		diagf("拒绝启动：检查目标数据库文件状态失败")
		return 1
	}
	// 已存在 DB 先展开长名/最终路径归一，锁名由此派生（别名同锁）。
	if dbExists {
		if final, ferr := platformFinalPath(cleanDBPath); ferr == nil && final != "" {
			cleanDBPath = upperDriveClean(final)
		} else if long, lerr := platformLongPath(cleanDBPath); lerr == nil && long != "" {
			cleanDBPath = upperDriveClean(long)
		}
		if _, nlink, ierr := platformFileIdentity(cleanDBPath); ierr == nil && nlink > 1 {
			diagf("拒绝启动：目标数据库为硬链接文件，拒绝共享打开")
			return 1
		}
	}
	for _, protected := range knownCLIOrGUIDBPaths(startCWD) {
		if strings.EqualFold(cleanDBPath, protected) {
			diagf("拒绝启动：目标数据库路径命中 CLI/GUI 默认库或受保护 CORMORANT_DB 路径，绝不共享打开")
			return 1
		}
		// 身份比对：8.3/subst/硬链接别名指向同一受保护库同样拒绝。
		if dbExists {
			if tid, _, terr := platformFileIdentity(cleanDBPath); terr == nil && tid != "" {
				if pid, _, perr := platformFileIdentity(protected); perr == nil && pid == tid {
					diagf("拒绝启动：目标数据库与受保护库为同一文件（别名/硬链接），绝不共享打开")
					return 1
				}
			}
			if final, ferr := platformFinalPath(protected); ferr == nil &&
				strings.EqualFold(cleanDBPath, upperDriveClean(final)) {
				diagf("拒绝启动：目标数据库别名命中受保护库路径，绝不共享打开")
				return 1
			}
		}
	}

	// ---- 步骤 3：目标父目录 reparse 检查、创建与 DACL 收紧 ----
	dbDir := filepath.Dir(cleanDBPath)
	if dbDir == filepath.VolumeName(dbDir)+`\` {
		diagf("拒绝启动：数据库不得直接位于盘根，请使用专用子目录")
		return 1
	}
	if err := checkExistingAncestorsNoReparse(dbDir); err != nil {
		diagf("拒绝启动：数据库父目录路径包含不允许的 reparse point")
		return 1
	}
	// D-04：已有目录只校验不改 DACL（防改写 Desktop 等共享目录权限）；
	// 仅新建的专用目录才设置受保护 DACL。
	if st, lerr := os.Lstat(dbDir); lerr == nil {
		if !st.IsDir() {
			diagf("拒绝启动：数据库父路径已存在但不是目录")
			return 1
		}
		if err := checkCustomDirSecurity(dbDir); err != nil {
			// 默认路径的专用目录（.../Cormorant/mcp）首次由旧版建过时 DACL 已受保护；
			// 校验不合规即拒绝并提示改用专用目录，绝不静默改写已有目录 DACL。
			diagf("拒绝启动：数据库父目录已存在且安全校验不合规: %v。修法二选一：改用尚不存在的专用子目录（程序自动建并加固）；或 icacls \"%s\" /inheritance:r /grant:r \"%%USERNAME%%:(OI)(CI)F\" \"SYSTEM:(OI)(CI)F\" \"Administrators:(OI)(CI)F\" 后重试（库含明文，Administrators 可读）", err, dbDir)
			return 1
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			diagf("拒绝启动：创建数据库父目录失败: %v", err)
			return 1
		}
		if err := applyProtectedDirDACL(dbDir); err != nil {
			diagf("拒绝启动：数据库父目录 DACL 加固或回读校验失败: %v", err)
			return 1
		}
	} else {
		diagf("拒绝启动：检查数据库父目录状态失败")
		return 1
	}
	if dbExists {
		attrs, err := platformFileAttrs(cleanDBPath)
		if err != nil || attrs&fileAttributeReparsePoint != 0 || !dbInfo.Mode().IsRegular() {
			diagf("拒绝启动：已存在目标数据库不是普通非 reparse 文件")
			return 1
		}
		if err := applyProtectedFileDACL(cleanDBPath); err != nil {
			diagf("拒绝启动：已存在数据库文件 DACL 加固失败: %v", err)
			return 1
		}
	}

	// ---- 路径白名单检查器初始化（启动阶段拒绝相对根、junction 根等） ----
	pc, err := newPathChecker(opt.allowReadRoots, startCWD)
	if err != nil {
		diagf("拒绝启动：--allow-read-root 白名单根检查失败: %v", err)
		return 1
	}

	// ---- 步骤 4：多实例共库（v0.3.1 去单实例锁）----
	// 多个对话同时挂同一 mcp.db：SQLite WAL + busy_timeout + 写事务
	// BEGIN IMMEDIATE 排队，target 字段分区。旧 .instance.lock 残留
	// 文件不阻塞，仅保留在自扫描排除清单里。
	lockPath := cleanDBPath + ".instance.lock"
	releaseInstanceLock := func() {}

	// ---- 步骤 5：初始化独立审计目录、.audit.lock 与审计器 ----
	auditPath := strings.TrimSpace(opt.auditLog)
	customLog := auditPath != ""
	customExistingDir := false
	if !customLog {
		auditPath = filepath.Join(dbDir, "audit", "mcp-audit.jsonl")
	} else {
		cleanAuditPath, areason := lexicalNormalize(auditPath, startCWD)
		if areason != "" {
			releaseInstanceLock()
			diagf("拒绝启动：--audit-log 路径词法检查未通过（reason=%s）", areason)
			return 1
		}
		auditPath = cleanAuditPath
		customDir := filepath.Dir(auditPath)
		if err := checkExistingAncestorsNoReparse(customDir); err != nil {
			releaseInstanceLock()
			diagf("拒绝启动：--audit-log 父目录包含 reparse point 分量")
			return 1
		}
		if st, lerr := os.Lstat(customDir); lerr == nil {
			if !st.IsDir() {
				releaseInstanceLock()
				diagf("拒绝启动：--audit-log 父路径已存在但不是目录")
				return 1
			}
			customExistingDir = true
		} else if !errors.Is(lerr, os.ErrNotExist) {
			releaseInstanceLock()
			diagf("拒绝启动：检查 --audit-log 父目录状态失败")
			return 1
		}
	}
	// D-19：审计/DB/锁路径两两冲突检查（词法+身份）。
	auditLockPath := filepath.Join(filepath.Dir(auditPath), ".audit.lock")
	for _, protected := range []string{cleanDBPath, cleanDBPath + "-wal", cleanDBPath + "-shm", lockPath, auditLockPath} {
		if strings.EqualFold(filepath.Clean(auditPath), filepath.Clean(protected)) {
			releaseInstanceLock()
			diagf("拒绝启动：--audit-log 与数据库/锁路径冲突")
			return 1
		}
		if aid, _, aerr := platformFileIdentity(auditPath); aerr == nil && aid != "" {
			if pid, _, perr := platformFileIdentity(protected); perr == nil && pid == aid {
				releaseInstanceLock()
				diagf("拒绝启动：--audit-log 与数据库/锁为同一文件")
				return 1
			}
		}
	}
	if customLog && !strings.HasSuffix(strings.ToLower(auditPath), ".jsonl") {
		releaseInstanceLock()
		diagf("拒绝启动：--audit-log 必须是 .jsonl 文件")
		return 1
	}
	type auditSinkIface interface {
		auditSink
		Close() error
		AuditStats() (int64, int64)
		SetStderr(io.Writer)
	}
	var sink auditSinkIface
	fileSink, err := newFileAuditSink(auditPath, opt.auditMaxBytes, opt.auditKeepFiles, customExistingDir)
	if err != nil {
		// D-20：无 raw scope 时审计故障降级（元数据工具可用，明文仍 fail-closed）；
		// 已开启 raw 时审计是硬门禁，拒绝启动。
		if opt.allowRawValues || opt.allowRawEvidence {
			releaseInstanceLock()
			diagf("拒绝启动：审计器初始化/ACL 复核/尾部恢复失败: %v", err)
			return 1
		}
		diagf("警告：审计器初始化失败且未开启 raw 权限，降级为无审计只读元数据模式: %v", err)
		sink = &disabledAuditSink{cause: err}
	} else {
		sink = fileSink
	}
	sink.SetStderr(stderr)

	// ---- 步骤 6：单实例锁与审计器就绪后，唯一一次 app.Open ----
	rules := rule.All()
	engOpts := engine.Options{
		MinConfidence: opt.minConfidence,
		HideTentative: opt.hideTentative,
		NoContext:     opt.noContext,
	}
	rt, err := app.Open(app.Options{
		DBPath:         cleanDBPath,
		Actor:          domain.ActorMCP,
		Rules:          rules,
		EngineOptions:  engOpts,
		EngineVersion:  service.DefaultEngineVersion,
		RuleSetVersion: service.DefaultRuleSetVersion,
	})
	if err != nil {
		_ = sink.Close()
		releaseInstanceLock()
		diagf("拒绝启动：打开 MCP 独立数据库失败: %v", err)
		return 1
	}
	// D-28：Open 后对 DB 本体与 -wal/-shm 显式加固并校验，失败拒绝启动。
	for _, p := range []string{cleanDBPath, cleanDBPath + "-wal", cleanDBPath + "-shm"} {
		if st, lerr := os.Lstat(p); lerr == nil && st.Mode().IsRegular() {
			if derr := applyProtectedFileDACL(p); derr != nil {
				_ = rt.Close()
				_ = sink.Close()
				releaseInstanceLock()
				diagf("拒绝启动：数据库文件 DACL 加固失败: %v", derr)
				return 1
			}
		}
	}

	// LIFO 关闭顺序：先停 Runtime 后台读写 → 再关审计器 lockF → 最后释放实例锁。
	defer releaseInstanceLock()
	defer func() { _ = sink.Close() }()
	defer func() { _ = rt.Close() }()
	// 在审计器关闭前读取锁统计并输出到 stderr（绝不写 stdout）。
	defer func() {
		lockFirstFail, lockRetries := sink.AuditStats()
		fmt.Fprintf(stderr, "audit_stats lock_first_fail=%d lock_retry=%d\n", lockFirstFail, lockRetries)
	}()

	// D-05：自身受保护路径注入 Backend 白名单排除与 service 目录枚举过滤。
	selfPaths := []string{
		cleanDBPath, cleanDBPath + "-wal", cleanDBPath + "-shm", cleanDBPath + "-journal",
		lockPath, auditPath, filepath.Join(filepath.Dir(auditPath), ".audit.lock"),
	}
	if sd := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR")); sd != "" {
		selfPaths = append(selfPaths, sd)
	} else if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
		selfPaths = append(selfPaths, filepath.Join(la, "Cormorant"))
	}
	rt.Service().SetExcludedPaths(selfPaths)
	backend, err := NewBackend(BackendConfig{
		SelfPaths:      selfPaths,
		Service:        rt.Service(),
		Audit:          sink,
		Scopes:         ScopeConfig{AllowRawValues: opt.allowRawValues, AllowRawEvidence: opt.allowRawEvidence, ReadOnly: opt.readOnly, Profile: opt.profile},
		PathChecker:    pc,
		Rules:          rules,
		RuleSetVersion: service.DefaultRuleSetVersion,
		MaxQueryRows:   opt.maxQueryRows,
		QueryTimeout:   opt.queryTimeout,
		MaxRunning:     opt.maxRunning,
		Stderr:         stderr,
		Target:         opt.target,
	})
	if err != nil {
		diagf("拒绝启动：构造 MCP Backend 失败: %v", err)
		return 1
	}

	if opt.allowRawValues {
		fmt.Fprintln(stderr, rawValuesStartupNotice)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := NewServer(backend)
	if stdin == os.Stdin && stdout == os.Stdout {
		err = RunStdio(ctx, srv)
	} else {
		// 非标准流（如 GUI 子系统下 GetStdHandle 原始句柄构造的
		// os.File）同样经 frame guard，句柄语义不变：退出关
		// stdin（若为 ReadCloser）、不关 stdout。
		err = runGuardedServer(ctx, srv, stdin, stdout)
	}
	if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		writeStderrDiag(stderr, newRequestID(), err)
		return 1
	}
	return 0
}
