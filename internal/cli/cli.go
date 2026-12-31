// Package cli 实现命令行入口。
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cormorant/internal/app"
	"cormorant/internal/atomicfile"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/rule"
	"cormorant/internal/secretstore"
)

const Version = app.Version

func usage(w io.Writer) {
	fmt.Fprint(w, `Cormorant — 面向抓包流量的敏感信息提取内核（显示默认打码，--show-full-values 显示完整值）

用法:
  cormorant                                 无参数双击打开桌面 GUI（Windows）
  cormorant mcp [--mcp-profile=standard]    MCP stdio 服务（给 AI Agent 调用）
  cormorant scan [选项] <文件或目录>...     扫描文本 / 代码 / HAR 流量
  cormorant scan --text "响应内容"          直接扫描一段字符串
  cormorant rules [--json]                  列出内置规则
  cormorant history [--json] [-n N]         查看历史扫描任务（SQLite 持久化）
  cormorant findings list [选项]            跨任务注册表：双状态筛选（去重键/次数/最近出现）
  cormorant findings mark [选项] <去重键...> 批量标记真实性/报告进度
  cormorant findings backfill               旧库 Finding 回填注册表（幂等）
  cormorant report check [选项] <去重键...>  报告就绪门禁（JSON 输出，全过写 ready）
  cormorant secret status|rotate            查看/轮换指纹密钥（丢失不静默换钥）
  cormorant version                         版本号

扫描选项:
  --text <字符串>           直接扫描字符串（可重复，可与其他输入混用）
  --json                   以 JSON 输出（等价于 --format json）
  --format <类型>          text | table | json | csv | md | html；-o 按扩展名自动识别
                           table = 一行一条的紧凑表格；csv = 统一报告 CSV；html = 单文件离线报告
  --min-confidence <0-100> 只保留置信度不低于该值的条目（裸字面量端点最高 66，
                           建议阈值 ≤60；70 筛真调用/HAR 高置信接口）
  --hide-tentative         隐藏 C 类低置信线索（内网域名 / 服务器路径 / 堆栈）
  --no-context             不输出命中行上下文
  --show-full-values       显示完整原始值（默认打码：只留可辨认首尾；数据库始终明文存储）
  --exclude-env            排除 .env/.env.* 环境配置文件（默认纳入，秘密明文落库）
  --include-hidden         包含全部隐藏文件/目录（.git 等；符号链接仍跳过）
  --rule <id,id>           只启用指定规则
  --skip-rule <id,id>      禁用指定规则
  --fail-on-finding        发现高置信（≥80 且非待确认/占位）命中时退出码 3
  -o, --output <文件>      输出到文件

打码与保管说明:
  所有输出格式（text/table/json/csv/md/html）默认打码展示（保留可辨认首尾），
  加 --show-full-values 才输出完整原始值。SQLite 始终保存完整原始值（明文），
  数据库文件请妥善保管、勿外发。旧版脱敏相关参数已废弃，继续明确拒绝
  （退出码 2），请改用 --show-full-values。
  目录扫描默认纳入 .env/.env.*（秘密明文落库），可用 --exclude-env 排除；
  隐藏文件/目录默认跳过（.github/.aws/.npmrc 除外），可用 --include-hidden 全部纳入。

注册表选项（findings）:
  list: --verdict pending,confirmed,false_positive,ignored（生效真实性，人的裁决优先）
        --report none,ready,submitted,accepted,rejected,duplicate
        --rule <id,id>  --task <任务ID>  -n N  --json
  mark: --verdict <值>（默认人的裁决；--ai 记为 AI 标记，不覆盖人的裁决）
        --report <值>（ready 不能手工设，只能由报告就绪门禁写入）
        --note <备注>
        标 confirmed 必须有关联证据出处，否则整批拒绝。

报告门禁选项（report check）:
  --title <标题> --summary <摘要>   待交条目的报告文本（位置参数去重键共用）
  --items <文件|->                  JSON 数组 [{dedup_key,title,summary}]（多条各自文本）
  --min-severity <等级>             严重度门槛（默认 medium，中危以下不进可交集合）
  --round N --prev-failures N --prev-failed <id,id>
                                    改报告轮次协议：默认最多 3 轮，失败严格减少
                                    且剩余含 text 项可延长到 5 轮；同问题重复/失败
                                    不减/全 operator 立即 stop（输出 JSON 的 stop 字段）
  --override                        人显式要求继续改（解除 stop，不绕过门禁）
  --dry-run                         只检查不写 ready（默认全过即写 ready）
  退出码：0 通过、3 打回、2 参数错误、1 运行错误。失败项归属 text=改文本/集合
  能解决，operator=得人补证据或复核。

示例:
  cormorant scan testdata/pos/personal.txt
  cormorant scan testdata/sample.har
  cormorant scan testdata/sample.har --json -o result.json
  cormorant scan testdata/pos -o report.md
  cormorant scan testdata/sample.har -o report.html   浏览器打开，可筛选
  cormorant scan testdata/pos --format table          终端一行一条
  cormorant scan ./logs --hide-tentative
  cormorant scan --text '{"password":"S3cretPass!","mobile":"13800138000"}'
`)
}

// Run 是 CLI 主入口，返回进程退出码。
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdin, stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "history":
		return runHistory(args[1:], stdout, stderr)
	case "findings":
		return runFindings(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdin, stdout, stderr)
	case "secret":
		return runSecret(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: %s 不接受额外参数: %s\n", args[0], safeErrDisplay(args[1]))
			return 2
		}
		fmt.Fprintf(stdout, "cormorant %s\n", app.VersionString())
		return 0
	case "help", "--help", "-h":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "参数错误: %s 不接受额外参数: %s\n", args[0], safeErrDisplay(args[1]))
			return 2
		}
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "未知命令: %s\n\n", safeErrDisplay(args[0]))
		usage(stderr)
		return 2
	}
}

type scanArgs struct {
	inputs        []string
	texts         []string
	jsonOut       bool
	format        string
	failOnFinding bool
	minConf       int
	hideTentative bool
	noContext     bool
	showFull      bool
	excludeEnv    bool
	includeHidden bool
	rules         []string
	skipRules     []string
	output        string
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseScanArgs(args []string) (*scanArgs, error) {
	a := &scanArgs{}
	need := func(i *int, name string) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("选项 %s 缺少参数", name)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			a.inputs = append(a.inputs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			a.inputs = append(a.inputs, arg)
			continue
		}
		name, val, hasVal := arg, "", false
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			name, val, hasVal = arg[:eq], arg[eq+1:], true
		}
		getVal := func() (string, error) {
			if hasVal {
				return val, nil
			}
			return need(&i, name)
		}
		// 布尔开关支持 =true/=false 显式取值，非法值报错（B17：
		// --json=false 不得仍置 true）。
		getBool := func() (bool, error) {
			if !hasVal {
				return true, nil
			}
			switch strings.ToLower(val) {
			case "true", "1", "yes":
				return true, nil
			case "false", "0", "no":
				return false, nil
			}
			return false, fmt.Errorf("选项 %s 需要布尔值 true/false，收到 %q", name, val)
		}
		switch name {
		case "--json":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.jsonOut = v
		case "--fail-on-finding":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.failOnFinding = v
		case "--format", "-f":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			switch strings.ToLower(v) {
			case "text", "table", "json", "csv", "md", "markdown", "html", "htm":
				v = strings.ToLower(v)
				switch v {
				case "markdown":
					v = "md"
				case "htm":
					v = "html"
				}
				a.format = v
			default:
				return nil, fmt.Errorf("--format 只支持 text / table / json / csv / md / html，收到 %q", v)
			}
		case "--hide-tentative":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.hideTentative = v
		case "--no-context":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.noContext = v
		case "--show-full-values":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.showFull = v
		case "--exclude-env":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.excludeEnv = v
		case "--include-hidden":
			v, err := getBool()
			if err != nil {
				return nil, err
			}
			a.includeHidden = v
		case "--text":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			if v == "" {
				return nil, fmt.Errorf("选项 --text 的值不能为空")
			}
			a.texts = append(a.texts, v)
		case "--min-confidence":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 100 {
				return nil, fmt.Errorf("--min-confidence 需要 0-100 的整数，收到 %q", v)
			}
			a.minConf = n
		case "--rule", "--rules":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			if len(splitList(v)) == 0 {
				return nil, fmt.Errorf("选项 %s 的值不能为空", name)
			}
			a.rules = append(a.rules, splitList(v)...)
		case "--skip-rule", "--skip-rules":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			if len(splitList(v)) == 0 {
				return nil, fmt.Errorf("选项 %s 的值不能为空", name)
			}
			a.skipRules = append(a.skipRules, splitList(v)...)
		case "-o", "--output":
			v, err := getVal()
			if err != nil {
				return nil, err
			}
			if v == "" {
				return nil, fmt.Errorf("选项 %s 的值不能为空", name)
			}
			a.output = v
		case "-h", "--help":
			return nil, errHelp
		default:
			return nil, fmt.Errorf("未知选项: %s", arg)
		}
	}
	return a, nil
}

var errHelp = fmt.Errorf("help requested")

// safeErrDisplay 在 CLI stderr 终端输出前中和错误文本中的控制字符与双向文本（SEC-5 / B1）。
// 复用 report.SanitizeDisplay，只做展示层安全中和，不做敏感值掩码，也不修改原字符串。
func safeErrDisplay(s string) string {
	return report.SanitizeDisplay(s)
}

// safeLineDisplay 用于单行表格或单行路径提示的展示文本：先经 report.SanitizeDisplay
// 中和控制字符与 bidi，再把换行折叠为空格，防止单行字段伪造额外终端行。
// 仅作用于展示副本，不回写数据库、不修改 Finding/Evidence/Task 原始字段。
func safeLineDisplay(s string) string {
	s = report.SanitizeDisplay(s)
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
}

// 导出写入已迁移至 internal/atomicfile：先完整渲染到内存，再写同目录临时文件并
// 替换目标；渲染/写入失败不创建或覆盖目标文件，禁止 O_TRUNC 直写（P1.6）。

func selectRules(all []*rule.Rule, ids, skip []string) ([]*rule.Rule, error) {
	valid := map[string]bool{}
	for _, r := range all {
		valid[r.ID] = true
	}
	check := func(list []string, flag string) error {
		for _, id := range list {
			if !valid[id] {
				return fmt.Errorf("%s 中的规则不存在: %s（可用 cormorant rules 查看全部 ID）", flag, id)
			}
		}
		return nil
	}
	if err := check(ids, "--rule"); err != nil {
		return nil, err
	}
	if err := check(skip, "--skip-rule"); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	skipSet := map[string]bool{}
	for _, id := range skip {
		skipSet[id] = true
	}
	// 内置规则 ID 唯一（server_path 的 Unix/Windows 已合并为一条交替正则），
	// GUI/MCP/CLI 执行同一套 20 项。
	// out 恒为非 nil 切片：显式筛选结果为空时表示 0 条规则（区别于未传 Rules=nil）。
	out := make([]*rule.Rule, 0, len(all))
	for _, r := range all {
		if len(want) > 0 && !want[r.ID] {
			continue
		}
		if skipSet[r.ID] {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// cliForceExit 第二次中断信号时强制退出（变量形式便于测试注入）。
var cliForceExit = os.Exit

// interruptState CLI 中断状态：信号 goroutine 与主流程共享，记录已启动的扫描
// 句柄以便信号到达时调用服务层 Cancel（保留已发现 findings 并正确收尾终态，
// 而不是进程被信号直接杀死、任务滞留 running、结果全丢）。
type interruptState struct {
	mu          sync.Mutex
	run         *app.Run
	interrupted bool
}

func (st *interruptState) isInterrupted() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.interrupted
}

// setRun 登记已启动扫描；若信号已先到达，返回 true 表示调用方应立即 Cancel。
func (st *interruptState) setRun(run *app.Run) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.run = run
	return st.interrupted
}

// watchSignals 监听中断信号：首次信号取消 ctx 并对已启动扫描调用服务层
// Cancel（partial findings 落库、任务置 cancelled）；第二次信号强制退出。
// 返回 stop 函数，调用后 goroutine 退出。
func watchSignals(sigCh <-chan os.Signal, cancel context.CancelFunc, st *interruptState, stderr io.Writer) func() {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				st.mu.Lock()
				already := st.interrupted
				st.interrupted = true
				run := st.run
				st.mu.Unlock()
				if already {
					cliForceExit(130)
					return
				}
				fmt.Fprintln(stderr, "收到中断信号，正在取消扫描并保留已发现结果…（再次 Ctrl-C 强制退出）")
				cancel()
				if run != nil {
					_ = run.Cancel(context.Background(), "用户中断（Ctrl-C）")
				}
			}
		}
	}()
	return func() { close(done) }
}

// runScan 通过产品集成层（app.Runtime → Service → SQLite）执行扫描。
// Raw-First：不需要任何开关即默认输出完整原始 Finding 与 Evidence 内容。
func runScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)
	return runScanSignals(args, stdin, stdout, stderr, sigCh)
}

// runScanSignals 与 runScan 相同，信号通道可注入（测试用）。
func runScanSignals(args []string, stdin io.Reader, stdout, stderr io.Writer, sigCh <-chan os.Signal) int {
	a, err := parseScanArgs(args)
	if err == errHelp {
		usage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "参数错误: %s\n", safeErrDisplay(err.Error()))
		return 2
	}

	ctx, cancelCtx := context.WithCancel(context.Background())
	defer cancelCtx()
	istate := &interruptState{}
	stopWatch := watchSignals(sigCh, cancelCtx, istate, stderr)
	defer stopWatch()

	active, err := selectRules(rule.All(), a.rules, a.skipRules)
	if err != nil {
		fmt.Fprintf(stderr, "参数错误: %s\n", safeErrDisplay(err.Error()))
		return 2
	}

	// B18：纯参数/输入存在性校验与 stdin 收集前置于密钥加载与 app.Open，
	// 参数错误/无输入不得产生建库、恢复等持久化副作用，退出码稳定为 2。
	noInput := len(a.inputs) == 0 && len(a.texts) == 0
	if noInput {
		if f, ok := stdin.(*os.File); ok {
			if st, e := f.Stat(); e == nil && st.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprintln(stderr, "错误: 未指定输入。示例: cormorant scan testdata/pos 或 cormorant scan --text \"...\"")
				return 2
			}
		}
	}

	var roots []string
	var texts []app.TextInput
	var stdinWarnings []string
	explicitEmptyInput := false

	// addStdin 有界读取标准输入并解析（文本/HAR），作为文本载荷交给 Service 扫描；
	// 二进制/空内容不构成输入（保持既有行为：不产生命中）。
	addStdin := func() int {
		data, rerr := input.ReadStdinLimited(stdin)
		if rerr != nil {
			fmt.Fprintf(stderr, "读取标准输入失败: %s\n", safeErrDisplay(rerr.Error()))
			return 1
		}
		if len(data) == 0 {
			explicitEmptyInput = true
			return 0
		}
		budget := input.NewBudget()
		chunks, warns, perr := input.ParseSourceBudgetWarn(ctx, "<stdin>", data, budget)
		budget.Close()
		if perr != nil {
			if errors.Is(perr, input.ErrBudgetExceeded) && len(chunks) > 0 {
				// 预算耗尽保留已解析部分（部分扫描）+ 告警，不整批丢弃。
				warns = append(warns, fmt.Sprintf("标准输入资源预算耗尽，已保留已解析的 %d 个片段（部分扫描）", len(chunks)))
			} else {
				fmt.Fprintf(stderr, "解析标准输入失败: %s\n", safeErrDisplay(perr.Error()))
				return 1
			}
		}
		attached := false
		for _, ch := range chunks {
			if ch.Text == "" {
				continue
			}
			ti := app.TextInput{
				Path: "<stdin>", SubPath: ch.Path, Text: ch.Text,
				HTTP: ch.HTTP, ByteBase: ch.ByteBase,
			}
			if !attached && len(warns) > 0 {
				ti.Warnings = append([]string(nil), warns...)
				attached = true
			}
			texts = append(texts, ti)
		}
		if !attached && len(warns) > 0 {
			stdinWarnings = append(stdinWarnings, warns...)
		}
		return 0
	}

	for _, p := range a.inputs {
		if p == "-" {
			if code := addStdin(); code != 0 {
				if istate.isInterrupted() {
					return 130
				}
				return code
			}
			continue
		}
		roots = append(roots, p)
	}
	if noInput {
		if code := addStdin(); code != 0 {
			if istate.isInterrupted() {
				return 130
			}
			return code
		}
	}
	if istate.isInterrupted() {
		fmt.Fprintln(stderr, "扫描已中断，未启动任务。")
		return 130
	}
	for i, t := range a.texts {
		if t == "" {
			explicitEmptyInput = true
			continue
		}
		src := "<text>"
		if len(a.texts) > 1 {
			src = fmt.Sprintf("<text#%d>", i+1)
		}
		// --text 输入按该文本字节建立 ScanInput（sha256 即正文哈希），偏移 0 精确对应正文起点。
		zero := int64(0)
		texts = append(texts, app.TextInput{Path: src, Text: t, ByteBase: &zero})
	}

	var rep *report.Report
	if len(roots) == 0 && len(texts) == 0 {
		// 空输入（空 stdin / 空 --text / 仅二进制内容）：无扫描内容，输出空报告。
		rep = &report.Report{
			Version:     Version,
			GeneratedAt: time.Now().Format(time.RFC3339),
			Stats:       report.Stats{ByType: map[string]int{}},
			// 与扫描路径一致：空结果使用非 nil 空切片，JSON 输出 []（而非 null）。
			Findings: []*engine.Finding{},
		}
		if explicitEmptyInput {
			// 显式空输入与空文件/内联统一：completed 0 findings + warning。
			rep.Warnings = []string{"空/纯空白输入，无可分析内容，已按 0 findings 完成"}
		}
	} else {
		// SEC-11：生产扫描必须从 SecretProvider 取得密钥构造 HMAC 指纹器。
		// 密钥不可用/损坏一律 fail closed，不自动生成新密钥、不回退未加密指纹。
		fp, ferr := secretstore.LoadFingerprintService()
		if ferr != nil {
			fmt.Fprintf(stderr, "密钥不可用，拒绝扫描: %s\n", safeErrDisplay(ferr.Error()))
			return 1
		}
		rt, oerr := app.Open(app.Options{
			Fingerprint: fp,
			Rules:       active,
			EngineOptions: engine.Options{
				MinConfidence: a.minConf,
				HideTentative: a.hideTentative,
				NoContext:     a.noContext,
			},
		})
		if oerr != nil {
			fmt.Fprintf(stderr, "初始化扫描服务失败: %s\n", safeErrDisplay(oerr.Error()))
			return 1
		}
		defer rt.Close()
		run, serr := rt.Start(ctx, app.ScanRequest{
			Name: "cli-scan", InputPaths: roots, Texts: texts,
			ExcludeEnv: a.excludeEnv, IncludeHidden: a.includeHidden,
		})
		if serr != nil {
			if istate.isInterrupted() {
				fmt.Fprintln(stderr, "扫描已中断，未启动任务。")
				return 130
			}
			fmt.Fprintf(stderr, "扫描失败: %s\n", safeErrDisplay(serr.Error()))
			return 1
		}
		if istate.setRun(run) {
			// 信号在 Start 完成前已到达：立即走服务层取消保留 partial。
			_ = run.Cancel(context.Background(), "用户中断（Ctrl-C）")
		}
		// Wait/Result 用 Background：中断已通过 Cancel 表达，不能让 Wait 因
		// ctx 取消提前返回而读到未收尾的任务状态。
		if werr := run.Wait(context.Background()); werr != nil {
			fmt.Fprintf(stderr, "扫描失败: %s\n", safeErrDisplay(werr.Error()))
			return 1
		}
		res, rerr := run.Result(context.Background())
		if rerr != nil {
			// 取消发生在加载阶段时会话可能无可读快照；任务已收尾为 cancelled
			// 时改从持久化数据重建报告（已落库的 partial findings 不丢），
			// 而不是把取消误报为扫描失败且不输出任何结果。
			if res != nil && res.Detail != nil && res.Detail.Status == domain.TaskStatusCancelled {
				trep, terr := rt.TaskReport(context.Background(), run.TaskID)
				if terr == nil && trep != nil {
					res.Report = trep
					rerr = nil
				}
			}
			if rerr != nil {
				fmt.Fprintf(stderr, "扫描失败: %s\n", safeErrDisplay(rerr.Error()))
				return 1
			}
		}
		if res == nil || res.Detail == nil || res.Report == nil {
			fmt.Fprintln(stderr, "扫描失败: 未返回结果")
			return 1
		}
		if res.Detail.Status != domain.TaskStatusCompleted &&
			res.Detail.Status != domain.TaskStatusCancelled {
			reason := res.Detail.FailReason
			if reason == "" {
				reason = string(res.Detail.Status)
			}
			fmt.Fprintf(stderr, "扫描失败: %s\n", safeErrDisplay(reason))
			return 1
		}
		if res.Detail.Status == domain.TaskStatusCancelled {
			fmt.Fprintln(stderr, "扫描已取消，以下为中断前已发现的部分结果（任务状态 cancelled）。")
		}
		rep = res.Report
		rep.ResultsDB = rt.DBPath()
		if len(rep.Warnings) == 0 && len(stdinWarnings) > 0 {
			rep.Warnings = append([]string(nil), stdinWarnings...)
		}
	}
	code := renderAndOutput(rep, a, stdout, stderr)
	if istate.isInterrupted() && (code == 0 || code == 3) {
		return 130
	}
	return code
}

// renderAndOutput 渲染报告（默认打码，--show-full-values 才完整）并按 -o 原子导出或写 stdout，最后按 --fail-on-finding 定退出码。
func renderAndOutput(rep *report.Report, a *scanArgs, stdout, stderr io.Writer) int {
	format := a.format
	if format == "" {
		if a.jsonOut {
			format = "json"
		} else {
			switch strings.ToLower(filepath.Ext(a.output)) {
			case ".md", ".markdown":
				format = "md"
			case ".html", ".htm":
				format = "html"
			case ".json":
				format = "json"
			case ".csv":
				format = "csv"
			case ".txt":
				format = "text"
			}
		}
	}
	if format == "" {
		format = "text"
	}

	for _, w := range rep.Warnings {
		fmt.Fprintf(stderr, "解析告警: %s\n", report.SanitizeDisplay(w))
	}
	if len(rep.Findings) > 0 && a.showFull {
		fmt.Fprintln(stderr, "警告: 本报告含完整明文秘密（--show-full-values），请妥善保管，勿外发。")
	}
	if !a.showFull {
		rep = report.Masked(rep)
	}

	// P1.6 导出原子性：先完整渲染到内存缓冲——渲染失败不得创建或覆盖目标文件；
	// stdout 与文件导出共用同一份完整内容（stdout I/O 失败时无法撤回已写字节）。
	var buf bytes.Buffer
	var renderErr error
	switch format {
	case "json":
		renderErr = report.RenderJSON(&buf, rep)
	case "csv":
		renderErr = report.RenderCSV(&buf, rep)
	case "md":
		renderErr = report.RenderMarkdown(&buf, rep)
	case "table":
		renderErr = report.RenderTable(&buf, rep)
	case "html":
		renderErr = report.RenderHTML(&buf, rep)
	default:
		renderErr = report.RenderText(&buf, rep)
	}
	if renderErr != nil {
		fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(renderErr.Error()))
		return 1
	}
	if a.output != "" {
		// 导出临时文件由 CLI 以 O_EXCL + 0600 创建（SEC-10）；命名、同步、替换与
		// 失败清理由 atomicfile 负责，禁止 O_TRUNC 直写目标（P1.6）。
		if err := atomicfile.WriteFileWithOpen(a.output, func(tmpPath string) (*os.File, error) {
			return os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}, func(w io.Writer) error {
			_, werr := w.Write(buf.Bytes())
			return werr
		}); err != nil {
			fmt.Fprintf(stderr, "写入输出文件失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		absPath := a.output
		if abs, err := filepath.Abs(a.output); err == nil {
			absPath = abs
		}
		if format == "html" {
			fmt.Fprintf(stderr, "报告已写入 %s（用浏览器打开即可筛选查看）\n", safeLineDisplay(absPath))
		} else {
			fmt.Fprintf(stderr, "结果已写入 %s\n", safeLineDisplay(absPath))
		}
		if rep.ResultsDB != "" {
			fmt.Fprintf(stderr, "已写入库 results_db: %s\n", safeLineDisplay(rep.ResultsDB))
		}
	} else {
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
	}
	if a.failOnFinding {
		for _, f := range rep.Findings {
			if !f.Tentative && !f.Placeholder && f.Confidence >= 80 {
				return 3
			}
		}
	}
	return 0
}

// runHistory 列出历史扫描任务（SQLite 持久化的任务记录，原始值明文存储）。
// 文本模式在终端展示前对 InputPath/FailReason 等字段做控制字符/bidi 中和（不写回 DB）；
// --json 模式不做展示中和，直接由标准 JSON 编码输出原始 DTO 字段。
func runHistory(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	limit := 20
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, val, hasVal := arg, "", false
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			name, val, hasVal = arg[:eq], arg[eq+1:], true
		}
		switch name {
		case "--json":
			if hasVal {
				switch strings.ToLower(val) {
				case "true", "1", "yes":
					asJSON = true
				case "false", "0", "no":
					asJSON = false
				default:
					fmt.Fprintf(stderr, "参数错误: --json 需要布尔值 true/false，收到 %q\n", val)
					return 2
				}
			} else {
				asJSON = true
			}
		case "-n", "--limit":
			v := val
			if !hasVal {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "参数错误: -n 缺少参数")
					return 2
				}
				i++
				v = args[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 || n > 1000 {
				fmt.Fprintf(stderr, "参数错误: -n 需要 1-1000 的整数，收到 %q\n", v)
				return 2
			}
			limit = n
		case "-h", "--help":
			if hasVal {
				fmt.Fprintf(stderr, "未知选项: %s\n", safeErrDisplay(arg))
				return 2
			}
			usage(stdout)
			return 0
		default:
			fmt.Fprintf(stderr, "未知选项: %s\n", safeErrDisplay(arg))
			return 2
		}
	}
	rt, err := app.OpenReadOnly("")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// 数据库尚未创建：不创建库文件、不执行任何写操作或恢复，直接返回空历史。
			list := []present.SafeTaskSummaryDTO{}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				if encErr := enc.Encode(list); encErr != nil {
					fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(encErr.Error()))
					return 1
				}
				return 0
			}
			fmt.Fprintln(stdout, "暂无历史扫描任务。")
			return 0
		}
		fmt.Fprintf(stderr, "打开历史记录失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	defer rt.Close()
	list, err := rt.HistoryView(context.Background(), limit)
	if err != nil {
		fmt.Fprintf(stderr, "查询历史失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(list); err != nil {
			fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		return 0
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "暂无历史扫描任务。")
		return 0
	}
	fmt.Fprintf(stdout, "%-26s  %-9s  %-8s  %-8s  %-19s  %s\n", "任务ID", "状态", "发现数", "原始命中", "创建时间", "输入")
	for _, t := range list {
		status := safeLineDisplay(string(t.Status))
		if t.FailReason != "" {
			status = status + " (" + safeLineDisplay(t.FailReason) + ")"
		}
		fmt.Fprintf(stdout, "%-26s  %-9s  %-8d  %-8d  %-19s  %s\n",
			safeLineDisplay(string(t.ID)), status, t.TotalFindings, t.TotalRawHits,
			t.CreatedAt.Local().Format("2006-01-02 15:04:05"), safeLineDisplay(t.InputPath))
	}
	return 0
}

// runRules 列出内置规则（“敏感”列为规则分类元数据，不代表输出掩码）。
func runRules(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, a := range args {
		name, val, hasVal := a, "", false
		if eq := strings.IndexByte(a, '='); eq > 0 {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		switch name {
		case "--json":
			if hasVal {
				switch strings.ToLower(val) {
				case "true", "1", "yes":
					asJSON = true
				case "false", "0", "no":
					asJSON = false
				default:
					fmt.Fprintf(stderr, "参数错误: --json 需要布尔值 true/false，收到 %q\n", val)
					return 2
				}
			} else {
				asJSON = true
			}
		case "-h", "--help":
			if hasVal {
				fmt.Fprintf(stderr, "未知选项: %s\n", safeErrDisplay(a))
				return 2
			}
			usage(stdout)
			return 0
		default:
			fmt.Fprintf(stderr, "未知选项: %s\n", safeErrDisplay(a))
			return 2
		}
	}
	// 规则列表展示（ID 唯一，seen 仅作防御）
	seen := map[string]bool{}
	var list []*rule.Rule
	for _, r := range rule.All() {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		list = append(list, r)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Priority > list[j].Priority })
	if asJSON {
		type item struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Tier        string `json:"tier"`
			Sensitive   bool   `json:"sensitive"`
			Description string `json:"description"`
		}
		items := make([]item, 0, len(list))
		for _, r := range list {
			items = append(items, item{r.ID, r.Name, string(r.Tier), r.Sensitive, r.Description})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(items); err != nil {
			fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "内置规则 %d 条\n\n", len(list))
	fmt.Fprintf(stdout, "%-16s %-8s %-4s %-4s %s\n", "ID", "名称", "分级", "敏感", "说明")
	for _, r := range list {
		sens := "否"
		if r.Sensitive {
			sens = "是"
		}
		fmt.Fprintf(stdout, "%-16s %-8s %-4s %-4s %s\n", r.ID, r.Name, r.Tier, sens, r.Description)
	}
	fmt.Fprintln(stdout, "\n分级: A=结构型(校验位/解码可判定)  B=上下文型  C=模糊型(默认标待确认)；“敏感”仅为规则分类标记，所有规则输出均保留原始值")
	return 0
}
