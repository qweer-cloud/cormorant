package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// findings 子命令：跨任务注册表的双状态筛选与批量标记（批次 2）。
// 规则（ready 禁手工、confirmed 须有证据）在服务层强制，此处只做参数解析。

func runFindings(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "参数错误: findings 需要子命令 list|mark|backfill")
		return 2
	}
	switch args[0] {
	case "list":
		return runFindingsList(args[1:], stdout, stderr)
	case "mark":
		return runFindingsMark(args[1:], stdout, stderr)
	case "backfill":
		return runFindingsBackfill(args[1:], stdout, stderr)
	case "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "参数错误: 未知 findings 子命令 %s（list|mark|backfill）\n", safeErrDisplay(args[0]))
		return 2
	}
}

// parseOpt 解析 --name value / --name=value 形式的选项，返回剩余位置参数。
func parseOpt(args []string, stderr io.Writer, fn func(name, val string) error) ([]string, bool) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			rest = append(rest, arg)
			continue
		}
		name, val, hasVal := arg, "", false
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			name, val, hasVal = arg[:eq], arg[eq+1:], true
		}
		if !hasVal {
			// 布尔开关由 fn 以空 val 识别；需要值的选项在此取下一参数。
			if name == "--json" || name == "--show-full-values" || name == "--ai" || name == "--override" || name == "--dry-run" {
				val = "true"
			} else {
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "参数错误: 选项 %s 缺少参数\n", name)
					return nil, false
				}
				i++
				val = args[i]
			}
		}
		if err := fn(name, val); err != nil {
			fmt.Fprintf(stderr, "参数错误: %s\n", safeErrDisplay(err.Error()))
			return nil, false
		}
	}
	return rest, true
}

func parseVerdicts(v string) ([]domain.Verdict, error) {
	var out []domain.Verdict
	for _, s := range splitList(v) {
		verdict := domain.Verdict(strings.ToLower(s))
		if !verdict.Valid() {
			return nil, fmt.Errorf("--verdict 只支持 pending/confirmed/false_positive/ignored，收到 %q", s)
		}
		out = append(out, verdict)
	}
	return out, nil
}

func parseReportStatuses(v string) ([]domain.ReportStatus, error) {
	var out []domain.ReportStatus
	for _, s := range splitList(v) {
		status := domain.ReportStatus(strings.ToLower(s))
		if !status.Valid() {
			return nil, fmt.Errorf("--report 只支持 none/ready/submitted/accepted/rejected/duplicate，收到 %q", s)
		}
		out = append(out, status)
	}
	return out, nil
}

func runFindingsList(args []string, stdout, stderr io.Writer) int {
	filter := domain.RegistryFilter{Limit: 100}
	asJSON := false
	showFull := false
	rest, ok := parseOpt(args, stderr, func(name, val string) error {
		switch name {
		case "--json":
			asJSON = val != "false"
		case "--show-full-values":
			showFull = val != "false"
		case "--verdict":
			vs, err := parseVerdicts(val)
			filter.Verdicts = append(filter.Verdicts, vs...)
			return err
		case "--report":
			ss, err := parseReportStatuses(val)
			filter.ReportStatuses = append(filter.ReportStatuses, ss...)
			return err
		case "--rule":
			filter.RuleIDs = append(filter.RuleIDs, splitList(val)...)
		case "--task":
			filter.TaskID = domain.TaskID(val)
		case "-n", "--limit":
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 || n > 1000 {
				return fmt.Errorf("-n 需要 1-1000 的整数，收到 %q", val)
			}
			filter.Limit = n
		default:
			return fmt.Errorf("未知选项: %s", name)
		}
		return nil
	})
	if !ok {
		return 2
	}
	if len(rest) > 0 {
		fmt.Fprintf(stderr, "参数错误: findings list 不接受位置参数: %s\n", safeErrDisplay(rest[0]))
		return 2
	}
	rt, err := app.OpenReadOnly("")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return printRegistry(stdout, stderr, nil, asJSON, showFull)
		}
		fmt.Fprintf(stderr, "打开数据库失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	defer rt.Close()
	list, err := rt.ListRegistry(context.Background(), filter)
	if err != nil {
		fmt.Fprintf(stderr, "查询注册表失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	return printRegistry(stdout, stderr, list, asJSON, showFull)
}

func printRegistry(stdout, stderr io.Writer, list []service.RegistryDTO, asJSON, showFull bool) int {
	if !showFull {
		// 显示层打码：副本打码，注册表原始值不动。
		masked := make([]service.RegistryDTO, len(list))
		for i, r := range list {
			r.Value = report.MaskValue(r.RuleID, r.Value)
			masked[i] = r
		}
		list = masked
	}
	if asJSON {
		if list == nil {
			list = []service.RegistryDTO{}
		}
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
		fmt.Fprintln(stdout, "注册表为空（尚无扫描登记，或过滤无命中；旧库可先 findings backfill）。")
		return 0
	}
	fmt.Fprintf(stdout, "%-32s  %-18s  %-14s  %-10s  %-5s  %-19s  %s\n",
		"去重键", "规则", "真实性", "报告", "次数", "最近出现", "来源 / 值")
	for _, r := range list {
		fmt.Fprintf(stdout, "%-32s  %-18s  %-14s  %-10s  %-5d  %-19s  %s\n",
			r.Key, safeLineDisplay(r.RuleID), r.Verdict, r.ReportStatus, r.SeenCount,
			r.LastSeen.Local().Format("2006-01-02 15:04:05"),
			safeLineDisplay(truncateRunes(r.SourceID+"  "+r.Value, 72)))
	}
	return 0
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func runFindingsMark(args []string, stdout, stderr io.Writer) int {
	var verdict domain.Verdict
	var report domain.ReportStatus
	ai := false
	note := ""
	rest, ok := parseOpt(args, stderr, func(name, val string) error {
		switch name {
		case "--verdict":
			vs, err := parseVerdicts(val)
			if err != nil {
				return err
			}
			if len(vs) != 1 {
				return fmt.Errorf("--verdict 标记时只能给一个值")
			}
			verdict = vs[0]
		case "--report":
			ss, err := parseReportStatuses(val)
			if err != nil {
				return err
			}
			if len(ss) != 1 {
				return fmt.Errorf("--report 标记时只能给一个值")
			}
			report = ss[0]
		case "--ai":
			ai = val != "false"
		case "--note":
			note = val
		default:
			return fmt.Errorf("未知选项: %s", name)
		}
		return nil
	})
	if !ok {
		return 2
	}
	if verdict == "" && report == "" {
		fmt.Fprintln(stderr, "参数错误: findings mark 需要 --verdict 或 --report")
		return 2
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "参数错误: findings mark 需要至少一个去重键（见 findings list）")
		return 2
	}
	var keys []domain.DedupKey
	for _, s := range rest {
		k := domain.DedupKey(strings.ToLower(strings.TrimSpace(s)))
		if !k.Valid() {
			fmt.Fprintf(stderr, "参数错误: 去重键格式不合法: %s\n", safeErrDisplay(s))
			return 2
		}
		keys = append(keys, k)
	}
	rt, err := app.Open(app.Options{})
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	defer rt.Close()
	ctx := context.Background()
	if verdict != "" {
		actor := service.MarkActorHuman
		if ai {
			actor = service.MarkActorAI
		}
		if _, err := rt.Service().MarkVerdict(ctx, keys, verdict, actor, note); err != nil {
			fmt.Fprintf(stderr, "标记真实性失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
	}
	if report != "" {
		if _, err := rt.MarkRegistryReport(ctx, keys, report, note); err != nil {
			fmt.Fprintf(stderr, "标记报告进度失败: %s\n", safeErrDisplay(err.Error()))
			return 1
		}
	}
	fmt.Fprintf(stdout, "已标记 %d 条。\n", len(keys))
	return 0
}

func runFindingsBackfill(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	rest, ok := parseOpt(args, stderr, func(name, val string) error {
		if name == "--json" {
			asJSON = val != "false"
			return nil
		}
		return fmt.Errorf("未知选项: %s", name)
	})
	if !ok {
		return 2
	}
	if len(rest) > 0 {
		fmt.Fprintf(stderr, "参数错误: findings backfill 不接受位置参数: %s\n", safeErrDisplay(rest[0]))
		return 2
	}
	rt, err := app.Open(app.Options{})
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	defer rt.Close()
	n, err := rt.BackfillRegistry(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "回填注册表失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	if asJSON {
		fmt.Fprintf(stdout, "{\"backfilled_findings\": %d}\n", n)
		return 0
	}
	fmt.Fprintf(stdout, "已回填 %d 条旧 Finding 到注册表。\n", n)
	return 0
}
