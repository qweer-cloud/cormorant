package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// report 子命令：报告就绪门禁（批次 3）与改报告轮次协议（批次 4）。
// 输出恒为 JSON 供 agent 读；退出码 0 通过、3 打回、2 参数错误、1 运行错误。
// 默认全过即写 ready，--dry-run 只检查不写。

func runReport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			usage(stdout)
			return 0
		}
		fmt.Fprintln(stderr, "参数错误: report 需要子命令 check")
		return 2
	}
	return runReportCheck(args[1:], stdin, stdout, stderr)
}

func runReportCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var title, summary, itemsFile string
	opts := service.GateOptions{}
	dryRun := false
	rest, ok := parseOpt(args, stderr, func(name, val string) error {
		switch name {
		case "--title":
			title = val
		case "--summary":
			summary = val
		case "--items":
			itemsFile = val
		case "--min-severity":
			sev := domain.Severity(strings.ToLower(val))
			if !sev.Valid() {
				return fmt.Errorf("--min-severity 只支持 critical/high/medium/low/info，收到 %q", val)
			}
			opts.MinSeverity = sev
		case "--round":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return fmt.Errorf("--round 需要 >=1 的整数，收到 %q", val)
			}
			opts.Round = n
		case "--prev-failures":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return fmt.Errorf("--prev-failures 需要 >=0 的整数，收到 %q", val)
			}
			opts.PrevFailures = &n
		case "--prev-failed":
			opts.PrevFailedIDs = append(opts.PrevFailedIDs, splitList(val)...)
		case "--override":
			opts.Override = val != "false"
		case "--dry-run":
			dryRun = val != "false"
		default:
			return fmt.Errorf("未知选项: %s", name)
		}
		return nil
	})
	if !ok {
		return 2
	}

	var items []service.ReportItem
	if itemsFile != "" {
		if len(rest) > 0 {
			fmt.Fprintln(stderr, "参数错误: --items 与位置参数去重键不能同时给")
			return 2
		}
		raw, err := readItemsFile(itemsFile, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "读取 --items 失败: %s\n", safeErrDisplay(err.Error()))
			return 2
		}
		if err := json.Unmarshal(raw, &items); err != nil {
			fmt.Fprintf(stderr, "参数错误: --items 不是合法 JSON 数组 [{dedup_key,title,summary}]: %s\n", safeErrDisplay(err.Error()))
			return 2
		}
	}
	for _, s := range rest {
		k := domain.DedupKey(strings.ToLower(strings.TrimSpace(s)))
		if !k.Valid() {
			fmt.Fprintf(stderr, "参数错误: 去重键格式不合法: %s\n", safeErrDisplay(s))
			return 2
		}
		items = append(items, service.ReportItem{Key: k, Title: title, Summary: summary})
	}
	if len(items) == 0 {
		fmt.Fprintln(stderr, "参数错误: report check 需要去重键（见 findings list）或 --items 文件")
		return 2
	}

	rt, err := app.Open(app.Options{})
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	defer rt.Close()
	ctx := context.Background()
	var res *service.GateResult
	if dryRun {
		res, err = rt.Service().CheckReportGate(ctx, items, opts)
	} else {
		res, err = rt.Service().ApplyReportGate(ctx, items, opts)
	}
	if res != nil {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if encErr := enc.Encode(res); encErr != nil {
			fmt.Fprintf(stderr, "输出失败: %s\n", safeErrDisplay(encErr.Error()))
			return 1
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "报告门禁失败: %s\n", safeErrDisplay(err.Error()))
		return 1
	}
	if !res.Pass {
		return 3
	}
	return 0
}

func readItemsFile(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, 1<<20))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}
