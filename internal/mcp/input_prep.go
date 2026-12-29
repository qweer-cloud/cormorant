package mcp

import (
	"context"
	"strings"

	"cormorant/internal/domain"
	"cormorant/internal/input"
	"cormorant/internal/service"
)

// inlineRawLimitBytes 内联输入单条与累计原始 UTF-8 字节上限（4 MiB，设计 §7.3）。
const inlineRawLimitBytes = 4 << 20

// prepareInlineInputs 执行内联输入预解析与双重字节硬上限检查。
// 纯函数：只产出 []service.InputSpec，不调用 CreateTask/AddInputs；任何超限或解析失败
// 都在 Backend 创建任务之前返回受控错误。
func prepareInlineInputs(ctx context.Context, inputs []InlineInput, pathsProvided bool) ([]service.InputSpec, []string, *toolError) {
	// 第 1 道（解析前）：单条与累计原始 text 字节均不得超过 4 MiB。
	totalRawBytes := 0
	for i, in := range inputs {
		if len(in.Text) > inlineRawLimitBytes {
			return nil, nil, newToolError("INPUT_TOO_LARGE", map[string]any{
				"input_index": i, "limit_bytes": inlineRawLimitBytes, "actual_bytes": len(in.Text),
			}, nil)
		}
		totalRawBytes += len(in.Text)
		if totalRawBytes > inlineRawLimitBytes {
			return nil, nil, newToolError("INPUT_TOO_LARGE", map[string]any{
				"input_index": i, "limit_bytes": inlineRawLimitBytes, "actual_bytes": totalRawBytes,
			}, nil)
		}
	}

	// 解析并按 app.Runtime.Start 惯例映射为 ChunkText 类型的 InputSpec。
	specs := make([]service.InputSpec, 0)
	// D-23：展开预算跨 inputs 累计共享，不再每条新建 Budget 放大总量。
	budget := input.NewBudget()
	defer budget.Close()
	var orphanWarns []string
	emptyInputs := 0
	for i, in := range inputs {
		if strings.TrimSpace(in.Text) == "" && !strings.HasSuffix(strings.ToLower(in.Path), ".har") {
			// 空/纯空白内联：不产生 spec，由 initialWarnings 标记
			// completed 0 findings（与显式空文件统一）；.har 标签的空内容
			// 仍走 HAR 解析失败关闭。
			emptyInputs++
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			// D-23：取消单独映射，不伪装成解析失败。
			return nil, nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{
				"retry_after_ms": 1000,
			}, ctx.Err())
		}
		chunks, warns, perr := input.ParseSourceBudgetWarn(ctx, in.Path, []byte(in.Text), budget)
		if perr != nil {
			if ctx != nil && ctx.Err() != nil {
				return nil, nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{
					"retry_after_ms": 1000,
				}, ctx.Err())
			}
			// 绝不把 perr.Error() 放进 details；cause 仅供服务端 stderr 诊断。
			return nil, nil, newToolError("INVALID_INPUT_CONTENT", map[string]any{
				"input_index": i, "reason_code": "har_parse_failed",
			}, perr)
		}
		warnsAttached := false
		for _, ch := range chunks {
			if ch.Text == "" {
				continue
			}
			sp := service.InputSpec{
				Path:      in.Path,
				Text:      ch.Text,
				ChunkKind: domain.ChunkText,
				SubPath:   ch.Path,
				HTTP:      ch.HTTP,
				ByteBase:  ch.ByteBase,
			}
			if !warnsAttached && len(warns) > 0 {
				sp.Warnings = append([]string(nil), warns...)
				warnsAttached = true
			}
			specs = append(specs, sp)
		}
		if !warnsAttached && len(warns) > 0 {
			orphanWarns = append(orphanWarns, warns...)
		}
	}
	if len(orphanWarns) > 0 && len(specs) > 0 {
		specs[0].Warnings = append(specs[0].Warnings, orphanWarns...)
	}

	// 第 2 道（映射后、CreateTask 前）：逐条不超过 MaxTextPayloadBytes，累计不超过 MaxTaskTextBytes。
	totalSpecBytes := 0
	for si, sp := range specs {
		if len(sp.Text) > service.MaxTextPayloadBytes {
			return nil, nil, newToolError("INPUT_TOO_LARGE", map[string]any{
				"spec_index": si, "limit_bytes": int(service.MaxTextPayloadBytes), "actual_bytes": len(sp.Text),
			}, nil)
		}
		totalSpecBytes += len(sp.Text)
		if totalSpecBytes > service.MaxTaskTextBytes {
			return nil, nil, newToolError("INPUT_TOO_LARGE", map[string]any{
				"spec_index": -1, "limit_bytes": int(service.MaxTaskTextBytes), "actual_bytes": totalSpecBytes,
			}, nil)
		}
	}

	var initialWarnings []string
	if emptyInputs > 0 {
		initialWarnings = []string{service.EmptyInputWarning}
	}
	if len(specs) == 0 {
		if !pathsProvided && emptyInputs == 0 {
			return nil, nil, newToolError("INVALID_INPUT_CONTENT", map[string]any{
				"input_index": 0, "reason_code": "no_analyzable_content",
			}, nil)
		}
		return make([]service.InputSpec, 0), initialWarnings, nil
	}
	return specs, initialWarnings, nil
}
