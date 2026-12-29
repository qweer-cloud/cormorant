package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/input"
)

// fingerprintNormVersion 与 fingerprint.NormVersion 对齐（避免 service→fingerprint 常量漂移）。
// HMAC 公式见 internal/fingerprint。
const fingerprintNormVersion = 1

// inputUnit 一个扫描执行单元：与一个 ScanInput 一一对应。
//
// 身份绑定（Y2-a）：chunks 的 Source 在进入 Engine 之前固定为 string(inputID)，
// 由输入适配层 resolveInputs 构造；Engine/Collector 只透传该字符串，
// normalize 按 InputID 查表落 Evidence——全程不存在按 Path 推断身份。
// sha256（Y2-b）是实际被扫描内容字节的 SHA-256（文件为实际读取的原始字节，
// 文本为实际送入引擎的文本字节），不是清单声明值。
type inputUnit struct {
	inputID domain.InputID
	path    string // 展示用路径（ExposureContext 启发 / 非身份）
	sha256  string
	chunks  []input.Chunk
}

// inputRef 落库归属：ScanInput 唯一身份 + 实际内容哈希 + 展示路径。
type inputRef struct {
	id     domain.InputID
	sha256 string
	path   string
}

// findingBundle 一条聚合 Finding 及其全部 Evidence（一次落库单元）。
type findingBundle struct {
	finding      *domain.Finding
	evidence     []*domain.Evidence
	observations []domain.RegistryObservation // 跨任务注册表观察（按去重键去重）
	normalized   string                       // 指纹候选查询用（不持久化）
}

// execute 扫描执行主流程（独立 goroutine）。
//
// 唯一终态路径：无论正常完成、扫描失败、取消、panic 还是终态落库失败，都经
// completeExecution 在 runHandle.phaseMu 内完成「确定取消/扫描/失败谁胜出 →
// 写 Task 终态 → 发布 Session 终态」；完成后按唯一顺序
// cleanupRun → budget.Close → finishRun(finalErr) 释放资源与唤醒 Wait。
//
// 终态落库失败可经 Wait 观察（errors.Join 保留原始扫描错误，D7）；
// DB 滞留 Running 的任务由 Recover 恢复为 Failed(interrupted)。
func (s *Service) execute(runCtx context.Context, taskID domain.TaskID, h *runHandle) {
	// 任务级资源预算：原始字节 + 解码累计字节共享同一预算，任务结束（成功/失败/
	// 取消）一律释放；进程级配额在 Close 时归还，供其他任务使用。
	budget := input.NewBudget()
	var finalErr error
	finalized := false

	// 资源回收 defer 先注册、最后执行：即使下面的 recover/终态处理自身 panic，
	// 仍保证资源回收与 done 关闭（不把 panic 静默成 nil：finalErr 已含 panic）。
	defer func() {
		s.cleanupRun(taskID, h)
		budget.Close()
		h.finishRun(finalErr)
	}()
	defer func() {
		if r := recover(); r != nil {
			panicErr := fmt.Errorf("service: 执行 panic: %v", r)
			if finalized {
				// completeExecution 自身 panic：不重复写终态，仅保留错误并保证资源回收。
				if finalErr == nil {
					finalErr = panicErr
				} else {
					finalErr = errors.Join(finalErr, panicErr)
				}
				return
			}
			finalErr = s.completeExecution(taskID, h, panicErr)
		}
	}()

	runErr := s.scan(runCtx, taskID, h, budget)
	finalized = true
	finalErr = s.completeExecution(taskID, h, runErr)
}

// terminalOutcome 一次终态收尾的中间结果（同一协程内使用，不共享）。
type terminalOutcome struct {
	externalStatus   domain.TaskStatus // DB 已有终态（外部置位）时非空
	cancelWon        bool
	scanComplete     bool
	completed        bool
	col              *engine.Collector
	saveErr          error
	panicErr         error
	taskWritten      bool
	sessionPublished bool
}

// completeExecution 唯一终态线性化点：
//  1. 持 h.phaseMu 置 finishing=true，此后 Cancel 不再改写任务；
//  2. 读取 Cancel 是否已先胜出（h.cancelled），写 Task 终态；
//  3. 按同一胜出结果发布 Session 终态（Filled/Failed/Cancelled；fail-closed 无快照）；
//  4. 释放 phaseMu 后完成兜底收敛、记录 Wait 错误、发事件、关闭订阅。
//
// 正常完成且持久化成功：Task Completed + Session Filled；
// 扫描阶段完整但后续失败（含落库/终态写入）：Task Failed + Session Failed 且 ScanComplete=true；
// 扫描失败/panic 先取得终态权：Task Failed + Session Failed，后续 Cancel 拒绝；
// Cancel 先成功提交 Cancelled：Task Cancelled + Session Cancelled（ScanComplete=false）。
//
// 异常收敛：终态收尾自身若 panic（数据库/快照构建/钩子），panic 在 phaseMu 临界区内被
// 捕获并转为错误，不再逃逸成进程崩溃；随后在锁外 best-effort 补齐未完成的 Task 终态
// 写入与 Session 无快照 Failed 收敛，资源回收与 finishRun 仍由 execute 的 defer 完成。
func (s *Service) completeExecution(taskID domain.TaskID, h *runHandle, runErr error) error {
	if h == nil {
		return runErr
	}
	out := s.claimTerminal(taskID, h, runErr)

	saveErr := out.saveErr
	if out.panicErr != nil {
		// 终态收尾自身 panic：收敛剩余状态，不让 Session 滞留 Open 或任务滞留 Running。
		if !out.sessionPublished {
			s.convergeSessionFailed(h, out.scanComplete)
		}
		if !out.taskWritten {
			if terr := s.bestEffortTerminalTask(taskID, h, out.panicErr, out.cancelWon); terr != nil {
				saveErr = errors.Join(saveErr, terr)
			}
		}
	}

	var finalErr error
	switch {
	case out.externalStatus != "" && out.externalStatus != domain.TaskStatusCompleted && !out.cancelWon:
		// B04：外部终态撕裂必须可观察，Wait 不得报成功。
		finalErr = fmt.Errorf("%w: %s", ErrTaskTerminalExternal, out.externalStatus)
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			finalErr = errors.Join(runErr, finalErr)
		}
	case saveErr != nil:
		// D7：终态落库失败必须可观察；保留原始扫描错误与落库错误（errors.Join 支持 Is/As）。
		wrapped := fmt.Errorf("service: 终态落库失败: %w", saveErr)
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			wrapped = errors.Join(runErr, wrapped)
		}
		finalErr = wrapped
	case runErr != nil && !errors.Is(runErr, context.Canceled):
		finalErr = runErr
	}
	if out.panicErr != nil {
		if finalErr == nil {
			finalErr = out.panicErr
		} else {
			finalErr = errors.Join(finalErr, out.panicErr)
		}
	}
	if finalErr != nil {
		h.setErr(finalErr)
	}
	if detail, err := s.GetTask(context.Background(), taskID); err == nil {
		s.emit(taskID, Event{
			Type:        EventStatus,
			Status:      detail.Status,
			FailReason:  detail.FailReason,
			Processed:   detail.Progress.Processed,
			TotalInputs: detail.Progress.TotalInputs,
			Findings:    detail.Progress.Findings,
			RawHits:     detail.Progress.RawHits,
		})
	}
	// 任务执行结束：关闭订阅通道（唯一所有权 = subMu 下 map 删除，与 cancel 幂等，D5）。
	s.closeSubs(taskID)
	s.forgetTaskRoots(taskID)
	return finalErr
}

// claimTerminal 在 h.phaseMu 内完成终态判定、Task 终态写入与 Session 终态发布。
// 临界区内的 panic 被捕获到 out.panicErr（锁仍由 defer 释放），由调用方在锁外收敛。
func (s *Service) claimTerminal(taskID domain.TaskID, h *runHandle, runErr error) (out terminalOutcome) {
	h.phaseMu.Lock()
	defer h.phaseMu.Unlock()
	h.finishing = true
	out.cancelWon = h.cancelled
	out.scanComplete = h.scanComplete
	out.completed = h.scanCompleted
	out.col = h.scanCol
	defer func() {
		if r := recover(); r != nil {
			out.panicErr = fmt.Errorf("service: 终态收尾 panic: %v", r)
		}
	}()
	if s.postTerminalClaimHook != nil {
		s.postTerminalClaimHook()
	}
	out.saveErr, out.externalStatus = s.writeTerminalTask(taskID, h, runErr, out.cancelWon)
	out.taskWritten = true
	if s.postTerminalTaskWriteHook != nil {
		s.postTerminalTaskWriteHook()
	}
	sessionState := SessionStateFailed
	switch {
	case out.cancelWon || out.externalStatus == domain.TaskStatusCancelled:
		// 本进程取消胜出或外部取消：Session=Cancelled，不得 Filled/Failed。
		sessionState = SessionStateCancelled
	case out.externalStatus != "" && out.externalStatus != domain.TaskStatusCompleted:
		sessionState = SessionStateFailed
	case out.completed && runErr == nil && out.saveErr == nil:
		sessionState = SessionStateFilled
	}
	// 与 Task 终态判定同一临界区发布 Session 终态：Cancel 无法在二者之间插入。
	s.publishSessionSnapshot(h.session, out.col, sessionState, out.scanComplete)
	out.sessionPublished = true
	return out
}

// convergeSessionFailed 终态收尾 panic 后的 Session 兜底收敛：只写无快照 Failed 终态
// （不重建快照，避免再次触发同一 panic 源）；自身 panic 也被吞掉，保证资源回收继续。
func (s *Service) convergeSessionFailed(h *runHandle, scanComplete bool) {
	if h == nil || h.session == nil {
		return
	}
	func() {
		defer func() { _ = recover() }()
		s.publishSessionSnapshot(h.session, nil, SessionStateFailed, scanComplete)
	}()
}

// bestEffortTerminalTask 兜底写 Task 终态（终态收尾首次写入 panic 后调用）；
// 任何 panic 转为错误返回，不中断资源回收。
func (s *Service) bestEffortTerminalTask(taskID domain.TaskID, h *runHandle, runErr error, userCancelled bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("service: 兜底终态落库 panic: %v", r)
		}
	}()
	err, _ = s.writeTerminalTask(taskID, h, runErr, userCancelled)
	return err
}

// writeTerminalTask 用独立 systemTx 写任务终态（Complete / Fail / Cancelled）与审计。
// 已有终态时不覆盖（D4）；终态落库失败返回错误由调用方并入 Wait 错误（D7）。
func (s *Service) writeTerminalTask(taskID domain.TaskID, h *runHandle, runErr error, userCancelled bool) (error, domain.TaskStatus) {
	var existing domain.TaskStatus
	err := s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status().IsTerminal() {
			// Cancel/Complete 竞争：已有终态，不再覆盖（D4）；回传真实终态（B04）。
			existing = t.Status()
			return nil
		}
		// 合并引擎/JS 分析阶段收集的告警（SetWarnings 仅允许 Pending/Running，须在状态转换前写入）。
		if h != nil && h.scanCol != nil && len(h.scanCol.Warnings) > 0 {
			merged := mergeWarnings(append(append([]string(nil), t.Warnings()...), h.scanCol.Warnings...), 256)
			if err := t.SetWarnings(merged); err != nil {
				return err
			}
		}
		var reason string
		switch {
		case userCancelled:
			// 用户取消优先（D4）：保留用户原因，不用硬编码 "cancelled" 覆盖。
			reason = h.getCancelReason()
			if reason == "" {
				reason = "cancelled"
			}
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				// 取消引发的收尾错误附在原因后，失败细节不丢（原 L5）。
				reason += ": " + runErr.Error()
			}
			if err := t.Cancel(reason); err != nil {
				return err
			}
		case runErr != nil:
			reason = runErr.Error()
			if err := t.Fail(reason); err != nil {
				return err
			}
		default:
			if err := t.Complete(); err != nil {
				return err
			}
		}
		if err := uow.Tasks().Save(ctx, t); err != nil {
			return err
		}
		// B16：审计只记状态枚举，reason 自由文本不入审计（domain 层亦哈希兜底）。
		return s.audit(uow, ctx, domain.AuditTaskStatusChanged, "task", string(taskID), map[string]string{
			"status": string(t.Status()),
		})
	})
	return err, existing
}

// scan 加载输入、跑引擎、按批次落库。返回执行错误（不含正常用户取消）。
//
// 进度语义（D3/D8/N3）：TotalInputs=真实输入对象数（sources 每 payload/唯一源一条）；
// Processed=已处理输入对象数（全量扫完后 == TotalInputs）；
// Findings=已成功持久化条数（与明细行数一致）；批次与进度同事务原子落库。
func (s *Service) scan(runCtx context.Context, taskID domain.TaskID, h *runHandle, budget *input.Budget) (err error) {
	var inputType domain.InputType
	var inputPath string
	err = s.withTx(runCtx, func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(runCtx, taskID)
		if err != nil {
			return err
		}
		rec := t.Record()
		inputType = rec.InputType
		inputPath = rec.InputPath
		return nil
	})
	if err != nil {
		return err
	}

	// 根路径：多根（CLI 多输入）优先；否则回退任务单 InputPath。
	roots := s.inputRootsFor(taskID, inputPath)
	// InitialWarnings 必须在 resolveInputs 之前取出：app 显式全部排除时任务是
	// 无文本载荷的 Text 任务，resolveInputs 会先返回 ErrNoInputs；若等成功后
	// 才合并初始告警，全排除的空结果会被误判为无输入失败。
	initialWarnings := s.initialWarningsFor(taskID)
	var resolveWarnings []string
	units, err := s.resolveInputs(runCtx, taskID, inputType, roots, budget, &resolveWarnings)
	if err != nil && !errors.Is(err, ErrNoInputs) {
		// 真实加载/预算/身份等错误原样失败关闭（预算部分保留时 units 非空、
		// resolveInputs 不返回错误，不受此处影响）。
		return err
	}
	warnings := mergeWarnings(append(append([]string(nil), initialWarnings...), resolveWarnings...), 256)
	if err != nil || len(units) == 0 {
		// 零单元语义（F1 收窄）：只有「显式全部排除」才 Completed——即调用方
		// 传了 InitialWarnings 作为标记（app 全排除时传入），且 resolveInputs
		// 自身没有产生任何告警。resolveWarnings 非空说明仍有真实输入被加载
		// 失败/跳过/判为无内容（根全失败、skip-only、空文件等），即使同时带
		// InitialWarnings（部分排除的统计）也恢复旧语义：Failed + ErrNoInputs，
		// 且错误与持久化 warnings 都保留跳过原因/统计，不吞成成功。
		if cerr := runCtx.Err(); cerr != nil {
			return cerr
		}
		explicitEmpty := len(initialWarnings) > 0 && len(resolveWarnings) == 0
		if perr := s.persistZeroUnitWarnings(taskID, warnings); perr != nil {
			if cerr := runCtx.Err(); cerr != nil {
				return cerr
			}
			if explicitEmpty {
				return perr
			}
			// 告警落库失败不得吞掉零单元失败本身：两者一并返回，
			// errors.Is(err, ErrNoInputs) 与跳过原因仍可观察。
			return errors.Join(zeroUnitError(warnings), perr)
		}
		if !explicitEmpty {
			return zeroUnitError(warnings)
		}
		// 显式全部排除：空结果 Completed。经 markScanComplete 进入不可取消
		// 阶段（与正常扫描一致），并发布空 Collector 快照，使 Session 为
		// Filled 空结果而非「会话无可读快照」；Stats 来源数为 0。
		if h != nil && !h.markScanComplete(runCtx) {
			if cerr := runCtx.Err(); cerr != nil {
				return cerr
			}
			return context.Canceled
		}
		if h != nil {
			opt := s.cfg.EngineOptions
			opt.Fingerprint = s.fp.Compute
			h.scanCol = engine.NewCollector(opt)
			h.scanCompleted = true
		}
		return nil
	}

	// 输入身份索引：string(ScanInput.ID) → inputRef；chunk Source 已在适配层固定为 InputID。
	// Z1-B：同一 InputID 出现多个执行单元直接失败关闭（indexUnits 内校验），不覆盖。
	byKey, chunks, err := indexUnits(units)
	if err != nil {
		return err
	}

	// D3：TotalInputs 来自真实输入对象数（每个 ScanInput 执行单元一条）。
	totalSources := len(units)
	if err := s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status() != domain.TaskStatusRunning {
			return nil
		}
		if err := t.SetTotalFiles(totalSources); err != nil {
			return err
		}
		if err := t.SetWarnings(warnings); err != nil {
			return err
		}
		return uow.Tasks().Save(ctx, t)
	}); err != nil {
		return err
	}

	// Raw-First：持久化扫描与展示使用同一引擎语义，直接保留完整原始值与上下文。
	opt := s.cfg.EngineOptions
	// SEC-11：生产扫描强制注入 SecretProvider 派生的 HMAC 指纹器（fail closed）。
	opt.Fingerprint = s.fp.Compute
	// P1.6：Collector 交给 execute 的终态收尾统一发布快照（不再由 scan defer 独立发布）：
	// 正常完成、扫描失败、取消、panic 与持久化失败都经 completeExecution 在 phaseMu 内
	// 与 Task 终态、Cancel 胜出结果一起决定，避免 Task/Session 终态撕裂。
	eng := engine.New(s.rules, opt)
	col := engine.NewCollector(opt)
	if h != nil {
		h.scanCol = col
	}

	// 按实际扫描过的输入身份计数：完整扫描后等于全部执行单元数；取消中断时仅计
	// 已进入引擎处理的输入对象，不虚报未处理项（D3）。
	scannedIDs := make(map[string]struct{}, len(units))
	var loopErr error
	for _, ch := range chunks {
		if err := runCtx.Err(); err != nil {
			loopErr = err
			break
		}
		eng.ScanChunkMeta(col, ch.Source, ch.Path, ch.Text, chunkMetaFor(ch))
		scannedIDs[ch.Source] = struct{}{}
		if err := col.Err(); err != nil {
			loopErr = err
			break
		}
	}
	if loopErr == nil {
		loopErr = col.Err()
	}

	// 本进程用户取消已在 chunk 循环期间提交 Cancelled：保留已扫入 Collector 的部分
	// 结果落库（而非直接 return 丢弃全部已扫描发现），随后按取消语义进入终态收尾。
	// 锁序要求：isLocalCancelled 需取 h.phaseMu，必须在进入 DB 事务前求值（phaseMu → DB）。
	// 取消也可能发生在最后一个 chunk 的 ScanChunkMeta 执行期间（此时循环自然走完、
	// loopErr 仍为 nil），因此同时检查 runCtx.Err()，保证取消胜出时仍走部分结果落库。
	localCancelled := h.isLocalCancelled()
	partialOnCancel := localCancelled &&
		(errors.Is(loopErr, context.Canceled) || (loopErr == nil && errors.Is(runCtx.Err(), context.Canceled)))
	if loopErr != nil && !partialOnCancel {
		return loopErr
	}
	allowCancelledPersist := false
	if partialOnCancel {
		allowCancelledPersist = h.isLocalCancelled()
	} else {
		// P1.6：扫描阶段完整结束（chunk 循环走完且 col.Err()==nil）。
		// 与 Cancel/终态收尾在 phaseMu 下判定先后：若取消已先胜出则按取消早退，
		// scanComplete 保持 false；否则进入不可取消阶段，后续持久化失败不会把
		// scanComplete 改回 false（ScanComplete 表示扫描阶段完整，不代表落库成功）。
		if s.preScanCompleteHook != nil {
			s.preScanCompleteHook()
		}
		if err := runCtx.Err(); err != nil {
			return err
		}
		if h != nil && !h.markScanComplete(runCtx) {
			return runCtx.Err()
		}
		if s.postScanCompleteHook != nil {
			s.postScanCompleteHook()
		}
	}

	// N3：按输入对象计数——每个执行单元对应一个 ScanInput，不按 label/Path 去重。
	processed := len(scannedIDs)
	rawHits := col.RawHits
	efs := col.Findings()
	// D8：Findings 计数 = 已成功持久化条数，与明细行数一致；不提前计数。
	persistedFindings := 0

	// saveProgress 在任务 Running 时走领域 RecordProgress；若本进程用户取消已先落库
	// Cancelled（领域层终态冻结 RecordProgress），经 ScanTaskFromRecord 原样重建任务
	// 状态与时间字段、仅同步进度统计，保证 TotalFindings 与已落库明细行数一致。
	saveProgress := func(ctx context.Context, uow domain.UnitOfWork, t *domain.ScanTask, findingsCount int) error {
		if t.Status() == domain.TaskStatusRunning {
			if err := t.RecordProgress(processed, rawHits, findingsCount); err != nil {
				return err
			}
			return uow.Tasks().Save(ctx, t)
		}
		if allowCancelledPersist && t.Status() == domain.TaskStatusCancelled {
			rec := t.Record()
			rec.ScannedFiles = processed
			rec.TotalRawHits = rawHits
			rec.TotalFindings = findingsCount
			nt, rerr := domain.ScanTaskFromRecord(rec)
			if rerr != nil {
				return rerr
			}
			return uow.Tasks().Save(ctx, nt)
		}
		return nil
	}

	// 聚合结果 → 领域实体，按批次短事务落库。
	var batch []*findingBundle
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		snap := batch
		batch = nil
		dropped := false
		err := s.systemTx(func(uow domain.UnitOfWork) error {
			ctx := context.Background()
			// D2/D8：先查状态——任务已 Failed（Recover 竞争）或其他非允许终态时丢弃本批，
			// 不写结果、不改进度；本进程用户取消胜出（Cancelled）且 partialOnCancel 时
			// 仍允许写入取消前已扫描出的部分结果，防止明细与 TotalFindings 不一致。
			t, err := uow.Tasks().Get(ctx, taskID)
			if err != nil {
				return err
			}
			allowed := t.Status() == domain.TaskStatusRunning ||
				(allowCancelledPersist && t.Status() == domain.TaskStatusCancelled)
			if !allowed {
				dropped = true
				return nil
			}
			for _, p := range snap {
				rec := p.finding.Record()
				// 退役钥指纹迁移（同事务；后端不支持时跳过）。
				if err := s.migrateRetiredFingerprint(ctx, uow, rec.RuleID, p.normalized, rec.FingerprintID); err != nil {
					return err
				}
				if err := s.upsertFingerprint(ctx, uow, rec.FingerprintID, rec.RuleID, taskID, rec.HitCount); err != nil {
					return err
				}
				if err := uow.Findings().Create(ctx, p.finding); err != nil {
					return err
				}
				for _, ev := range p.evidence {
					if err := uow.Evidence().Create(ctx, ev); err != nil {
						return err
					}
				}
				for _, obs := range p.observations {
					if err := uow.Registry().Observe(ctx, obs); err != nil {
						return err
					}
				}
			}
			return saveProgress(ctx, uow, t, persistedFindings+len(snap))
		})
		if err != nil {
			return err
		}
		if dropped {
			// B04：外部终态丢弃批次必须传播为执行错误，禁止继续报成功/Filled。
			return ErrTaskTerminalExternal
		}
		persistedFindings += len(snap)
		return nil
	}

	droppedFindings := 0
	for _, ef := range efs {
		if !partialOnCancel {
			if err := runCtx.Err(); err != nil {
				break
			}
		}
		p, err := s.buildFindingBundle(taskID, byKey, ef)
		if errors.Is(err, ErrFindingDropped) {
			droppedFindings++
			continue
		}
		if err != nil {
			return err
		}
		if p == nil || p.finding == nil {
			continue
		}
		batch = append(batch, p)
		if len(batch) >= s.cfg.BatchSize {
			if err := flush(); err != nil {
				return err
			}
			if !partialOnCancel {
				// 用户取消已发出 Cancelled 终态事件时不再发出 Running 批次事件。
				s.emit(taskID, Event{
					Type:        EventBatch,
					Status:      domain.TaskStatusRunning,
					Processed:   processed,
					TotalInputs: totalSources,
					Findings:    persistedFindings,
					RawHits:     rawHits,
				})
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if droppedFindings > 0 && h != nil && h.scanCol != nil {
		// B15：丢弃必须可见——写入任务告警（终态合并时持久化）。
		h.scanCol.Warnings = append(h.scanCol.Warnings,
			fmt.Sprintf("%d 条发现因无有效规范化值未落库（已计数，不静默丢弃）", droppedFindings))
	}

	// 最终进度；外部终态时传播撕裂错误（B04），不静默跳过。
	externalTerminal := false
	if err := s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status() != domain.TaskStatusRunning &&
			!(allowCancelledPersist && t.Status() == domain.TaskStatusCancelled) {
			externalTerminal = true
			return nil
		}
		return saveProgress(ctx, uow, t, persistedFindings)
	}); err != nil {
		return err
	}
	if externalTerminal {
		return ErrTaskTerminalExternal
	}

	if !partialOnCancel {
		s.emit(taskID, Event{
			Type:        EventProgress,
			Status:      domain.TaskStatusRunning,
			Processed:   processed,
			TotalInputs: totalSources,
			Findings:    persistedFindings,
			RawHits:     rawHits,
		})
	}

	if err := runCtx.Err(); err != nil {
		return err
	}
	if h != nil {
		h.scanCompleted = true
	}
	return nil
}

// zeroUnitError 构造零单元失败错误：保持 errors.Is(err, ErrNoInputs)，
// 并把跳过原因/统计并入错误文本（Wait/FailReason/CLI stderr 均可观察，
// 不得只剩「没有可扫描的输入」而丢弃原因）。无告警时返回裸 ErrNoInputs。
func zeroUnitError(warnings []string) error {
	if len(warnings) == 0 {
		return ErrNoInputs
	}
	return fmt.Errorf("%w: %s", ErrNoInputs, strings.Join(warnings, "; "))
}

// persistZeroUnitWarnings 在任务仍 Running 时持久化零单元的 TotalFiles=0 与
// warnings（终态写入前完成，Failed/Completed 均保留跳过原因/统计）。
// 任务已被外部置终态时返回 ErrTaskTerminalExternal，不覆盖既有终态。
func (s *Service) persistZeroUnitWarnings(taskID domain.TaskID, warnings []string) error {
	return s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status() != domain.TaskStatusRunning {
			return ErrTaskTerminalExternal
		}
		if err := t.SetTotalFiles(0); err != nil {
			return err
		}
		if err := t.SetWarnings(warnings); err != nil {
			return err
		}
		return uow.Tasks().Save(ctx, t)
	})
}

// resolveInputs 输入适配层（Y2-a/Y2-b）：把任务的输入解析为按 ScanInput 身份划分的
// 执行单元，在进入 Engine 之前完成身份绑定与实际内容哈希计算。
//
// 身份规则：
//   - 文本载荷（AddInputs 登记）按 textPayload.inputID（AddInputs 时创建的 ScanInput.ID）
//     绑定；文件任务的文本载荷同样参与扫描（文件+文本混合扫描）。
//   - 文件输入按实际读取的每个文件分组（input.LoadPathSources）：与该文件路径匹配的
//     **全部**既有 ScanInput 清单项各自生成一个执行单元（同 Path 多输入各扫各的，
//     不合并、不用首个胜出）；无清单项时才自动创建 ScanInput。
//   - 每个单元的 chunk Source 固定为 string(inputID)（不是路径），Path 仅作展示。
//   - sha256 一律为实际被扫描内容字节的哈希：文件取实际读取原始字节的哈希
//     （input.FileSource.SHA256），文本取实际送入引擎的文本字节哈希。
//   - roots 为文件/目录/HAR 根路径列表（按顺序加载并合并为同一任务 Collector）。
func (s *Service) resolveInputs(runCtx context.Context, taskID domain.TaskID, inputType domain.InputType, roots []string, budget *input.Budget, warnings *[]string) ([]inputUnit, error) {
	if s.preLoadHook != nil {
		s.preLoadHook()
	}
	s.textMu.Lock()
	var payloads []textPayload
	for _, tp := range s.texts[taskID] {
		if tp.committed {
			payloads = append(payloads, tp)
		}
	}
	s.textMu.Unlock()
	payloadIDs := make(map[domain.InputID]struct{}, len(payloads))
	for _, p := range payloads {
		payloadIDs[p.inputID] = struct{}{}
	}

	var units []inputUnit
	switch inputType {
	case domain.InputTypeFile, domain.InputTypeDirectory, domain.InputTypeHAR:
		if len(roots) == 0 {
			return nil, fmt.Errorf("%w: input_path 必填", domain.ErrInvalidArgument)
		}
		if err := runCtx.Err(); err != nil {
			return nil, err
		}
		// 文本载荷先计入任务预算（失败时尚未产生任何持久化副作用）。
		textUnits := make([]inputUnit, 0, len(payloads))
		for _, p := range payloads {
			u, uerr := makeTextUnit(p, budget)
			if uerr != nil {
				return nil, uerr
			}
			if warnings != nil && len(p.warnings) > 0 {
				*warnings = append(*warnings, p.warnings...)
			}
			if warnings != nil && strings.TrimSpace(p.text) == "" {
				*warnings = append(*warnings, EmptyInputWarning)
			}
			textUnits = append(textUnits, u)
		}
		records, err := s.listInputRecords(taskID)
		if err != nil {
			return nil, err
		}
		// 文件清单索引：规范化路径 → 全部匹配的 ScanInput（不丢弃同 Path 多条）。
		manifest := make(map[string][]domain.ScanInputRecord, len(records))
		for _, r := range records {
			if r.ChunkKind == domain.ChunkText {
				// 文本载荷由 texts 管理（身份即其 inputID）。
				continue
			}
			if _, ok := payloadIDs[r.ID]; ok {
				// Z1 防御：携带文本载荷的输入身份不得再进入文件执行单元，
				// 否则同一 InputID 会出现文件+文本两个单元（byKey 覆盖）。
				continue
			}
			k := canonicalPath(r.Path)
			manifest[k] = append(manifest[k], r)
		}
		s.mu.Lock()
		dirFiles := s.taskDirFiles[taskID]
		s.mu.Unlock()
		var created []*domain.ScanInput
		budgetExhausted := false
		matchedIDs := map[domain.InputID]bool{}
		seenFiles := map[string]bool{} // B06：重叠根同一实际文件只扫一次
		for _, root := range dedupeRoots(roots) {
			if err := runCtx.Err(); err != nil {
				return nil, err
			}
			// 显式文件根（非目录、非目录预展开文件）的空/纯空白内容按
			// completed 0 findings 处理；目录内同类文件仍跳过，目录全空失败关闭。
			explicitRoot := false
			if info, serr := os.Stat(root); serr == nil && !info.IsDir() && !dirFiles[rootIdentityKey(root)] {
				explicitRoot = true
			}
			files, err := input.LoadPathSourcesBudget(runCtx, root, budget)
			if err != nil {
				if runCtx.Err() != nil {
					return nil, runCtx.Err()
				}
				if errors.Is(err, context.Canceled) {
					return nil, fmt.Errorf("service: 读取 %s 失败: %w", root, err)
				}
				if errors.Is(err, input.ErrBudgetExceeded) {
					// 预算耗尽部分保留——已加载 files 继续成单元扫描，
					// 告警明示截断，不再丢弃全部已收集单元；后续 root 不再加载。
					budgetExhausted = true
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf("%s: 资源预算耗尽，已保留此前加载的 %d 个文件继续扫描，其余输入未加载（部分结果）", root, len(files)))
					}
				}
				if warnings != nil {
					*warnings = append(*warnings, fmt.Sprintf("%s: 读取失败（已跳过该输入路径，继续处理其余输入）: %v", root, err))
				}
			}
			for _, fs := range files {
				if err := runCtx.Err(); err != nil {
					return nil, err
				}
				if warnings != nil && len(fs.Warnings) > 0 {
					*warnings = append(*warnings, fs.Warnings...)
				}
				// 自扫描排除（MCP 自身 DB/审计/锁/密钥）：目录子项逐个过清单。
				if s.isExcludedPath(fs.Path) {
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf("%s: 已跳过（服务端自身受保护文件，不扫描）", filepath.Base(fs.Path)))
					}
					continue
				}
				// 硬链接子项：链接数 >1 的文件可能指向白名单外同一内容，跳过并告警。
				if n, lerr := fileLinkCount(fs.Path); lerr == nil && n > 1 {
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf("%s: 已跳过（硬链接文件，链接数 %d）", filepath.Base(fs.Path), n))
					}
					continue
				}
				// B06：重叠输入根（dir + dir/file、同文件两次）同一实际文件去重。
				fileKey := rootIdentityKey(fs.Path)
				if idKey, ierr := fileIdentityKey(fs.Path); ierr == nil && idKey != "" {
					fileKey = idKey
				}
				if seenFiles[fileKey] {
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf("%s: 已跳过（与已扫描输入重叠，去重）", filepath.Base(fs.Path)))
					}
					continue
				}
				seenFiles[fileKey] = true
				if fs.Empty {
					if !explicitRoot {
						if warnings != nil {
							*warnings = append(*warnings, fmt.Sprintf("%s: 无可分析内容（二进制/空文件/解析无片段），未计入有效分析文件", filepath.Base(fs.Path)))
						}
						continue
					}
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf("%s: %s", filepath.Base(fs.Path), EmptyInputWarning))
					}
					if len(fs.Chunks) == 0 {
						fs.Chunks = []input.Chunk{{Source: fs.Path, OriginPath: fs.Path}}
					}
				}
				if len(fs.Chunks) == 0 {
					// 二进制/无可扫描内容：不创建输入、不执行、不计入有效分析文件；告警已收集保留。
					if warnings != nil && len(fs.Warnings) == 0 {
						*warnings = append(*warnings, fmt.Sprintf("%s: 无可分析内容（二进制/空文件/解析无片段），未计入有效分析文件", filepath.Base(fs.Path)))
					}
					continue
				}
				matched := manifest[canonicalPath(fs.Path)]
				if len(matched) == 0 {
					sz := fs.Size
					kind := domain.ChunkFile
					if strings.HasSuffix(strings.ToLower(fs.Path), ".har") {
						kind = domain.ChunkHAREntry
					}
					in, cerr := domain.NewScanInput(taskID, domain.ScanInputOption{
						Path:      fs.Path,
						SHA256:    fs.SHA256, // 自动发现输入：实算内容哈希
						SizeBytes: &sz,
						ChunkKind: kind,
					})
					if cerr != nil {
						return nil, cerr
					}
					created = append(created, in)
					units = append(units, makeInputUnit(in.ID(), fs.Path, fs.SHA256, fs.Chunks))
					continue
				}
				// 同一实际文件命中多条清单项：每条 ScanInput 独立成单元、各自扫描，
				// 证据分别归属各自 InputID（不合并、不按顺序取首个）。
				for _, r := range matched {
					matchedIDs[r.ID] = true
					if r.SHA256 != "" && fs.SHA256 != "" && !strings.EqualFold(r.SHA256, fs.SHA256) && warnings != nil {
						// B08：清单声明哈希与实际内容不符必须告警，不静默。
						*warnings = append(*warnings, fmt.Sprintf("%s: 清单声明 SHA256 与实际内容不符（以实际内容为准）", filepath.Base(fs.Path)))
					}
					units = append(units, makeInputUnit(r.ID, r.Path, fs.SHA256, fs.Chunks))
				}
			}
		}
		_ = budgetExhausted // 后续 root 加载将自然因预算耗尽返回部分/空并告警
		// B08：清单未匹配项显式告警计数，不静默不扫。
		if warnings != nil {
			unmatched := 0
			for _, r := range records {
				if r.ChunkKind == domain.ChunkText {
					continue
				}
				if _, ok := payloadIDs[r.ID]; ok {
					continue
				}
				if !matchedIDs[r.ID] {
					unmatched++
				}
			}
			if unmatched > 0 {
				*warnings = append(*warnings, fmt.Sprintf("%d 条输入清单项未匹配到实际读取文件，未扫描", unmatched))
			}
		}
		if len(created) > 0 {
			if err := s.systemTx(func(uow domain.UnitOfWork) error {
				ctx := context.Background()
				// B08：落库事务内复核任务仍 Running，取消并发时不给终态任务加 inputs。
				t, err := uow.Tasks().Get(ctx, taskID)
				if err != nil {
					return err
				}
				if t.Status() != domain.TaskStatusRunning {
					return ErrTaskTerminalExternal
				}
				for _, in := range created {
					if err := uow.Inputs().Create(ctx, in); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
		if budgetExhausted && len(units) == 0 && len(textUnits) == 0 {
			// 预算耗尽且无任何保留单元：仍失败关闭，不冒充零单元完成。
			return nil, fmt.Errorf("service: 资源预算耗尽且无保留输入: %w", input.ErrBudgetExceeded)
		}
		units = append(units, textUnits...)

	case domain.InputTypeText:
		if len(payloads) == 0 {
			return nil, ErrNoInputs
		}
		for _, p := range payloads {
			u, uerr := makeTextUnit(p, budget)
			if uerr != nil {
				return nil, uerr
			}
			if warnings != nil && len(p.warnings) > 0 {
				*warnings = append(*warnings, p.warnings...)
			}
			if warnings != nil && strings.TrimSpace(p.text) == "" {
				*warnings = append(*warnings, EmptyInputWarning)
			}
			units = append(units, u)
		}

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedInput, inputType)
	}
	// Z1-B：一个 ScanInput.ID 只能对应一个执行单元（不同 ID 同 Path/同内容仍合法）。
	if err := validateUnitIDs(units); err != nil {
		return nil, err
	}
	return units, nil
}

// validateUnitIDs 校验执行单元身份唯一（Z1-B）：空身份或同一 InputID 对应多个
// 执行单元都失败关闭。单个单元内多个 Chunk 共用同一 InputID 合法。
func validateUnitIDs(units []inputUnit) error {
	seen := make(map[domain.InputID]int, len(units))
	for i, u := range units {
		if u.inputID == "" {
			return fmt.Errorf("service: 输入身份缺失")
		}
		if prev, ok := seen[u.inputID]; ok {
			return fmt.Errorf("%w: input_id=%s（单元 %d 与 %d）", ErrInputIdentityConflict, u.inputID, prev, i)
		}
		seen[u.inputID] = i
	}
	return nil
}

// indexUnits 构建 InputID → inputRef 索引并汇总全部 chunk（Z1-B：先校验唯一性，
// 禁止 map 后写覆盖前写）。
func indexUnits(units []inputUnit) (map[string]inputRef, []input.Chunk, error) {
	if err := validateUnitIDs(units); err != nil {
		return nil, nil, err
	}
	byKey := make(map[string]inputRef, len(units))
	var chunks []input.Chunk
	for _, u := range units {
		byKey[string(u.inputID)] = inputRef{id: u.inputID, sha256: u.sha256, path: u.path}
		chunks = append(chunks, u.chunks...)
	}
	return byKey, chunks, nil
}

// makeInputUnit 为一条 ScanInput 构造执行单元：chunk Source 固定为 InputID（进入引擎前绑定）。
func makeInputUnit(id domain.InputID, displayPath, sha string, srcChunks []input.Chunk) inputUnit {
	chunks := make([]input.Chunk, len(srcChunks))
	for i, c := range srcChunks {
		if c.OriginPath == "" {
			c.OriginPath = c.Source
		}
		c.Source = string(id)
		chunks[i] = c
	}
	return inputUnit{inputID: id, path: displayPath, sha256: sha, chunks: chunks}
}

// makeTextUnit 为文本载荷构造执行单元；哈希按实际送入引擎的文本字节计算（Y2-b）。
// 文本载荷计入任务级解码预算（多文件/多载荷共享，超限失败关闭）。
func makeTextUnit(p textPayload, b *input.Budget) (inputUnit, error) {
	id := p.inputID
	if b != nil {
		if err := b.ReserveDecoded(int64(len(p.text))); err != nil {
			return inputUnit{}, fmt.Errorf("service: 文本输入 %s 超出资源预算: %w", p.label, err)
		}
	}
	return inputUnit{
		inputID: id,
		path:    p.label,
		sha256:  sha256Hex([]byte(p.text)),
		chunks: []input.Chunk{{
			Source: string(id), OriginPath: p.label, Path: p.subPath, Text: p.text,
			HTTP: p.httpMeta, ByteBase: p.byteBase,
		}},
	}, nil
}

// chunkMetaFor 把解析层的片段来源语义转换为引擎入参（不做任何路径推断）。
func chunkMetaFor(ch input.Chunk) engine.ChunkMeta {
	m := engine.ChunkMeta{ByteBase: ch.ByteBase, OriginPath: ch.OriginPath}
	if ch.HTTP != nil {
		m.Part = ch.HTTP.Part
		idx := ch.HTTP.EntryIndex
		m.EntryIndex = &idx
		m.ReqMethod = ch.HTTP.ReqMethod
		m.ReqURL = ch.HTTP.ReqURL
		m.RespStatus = ch.HTTP.RespStatus
		m.MimeType = ch.HTTP.MimeType
		m.ReqHeaderNames = ch.HTTP.ReqHeaderNames
		m.ReqBodyParams = ch.HTTP.ReqBodyParams
	}
	return m
}

// listInputRecords 读取任务已登记的 ScanInput 清单（只读事务）。
func (s *Service) listInputRecords(taskID domain.TaskID) ([]domain.ScanInputRecord, error) {
	var out []domain.ScanInputRecord
	err := s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		ins, err := uow.Inputs().ListByTask(ctx, taskID)
		if err != nil {
			return err
		}
		for _, in := range ins {
			out = append(out, in.Record())
		}
		return nil
	})
	return out, err
}

// mergeWarnings 去重并限制告警条数（超出汇总为一条省略提示）。
func mergeWarnings(in []string, max int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	dropped := 0
	for _, w := range in {
		w = strings.TrimSpace(w)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		if max > 0 && len(out) >= max {
			dropped++
			continue
		}
		out = append(out, w)
	}
	if dropped > 0 {
		out = append(out, fmt.Sprintf("另有 %d 条解析/输入告警已省略（上限 %d 条）", dropped, max))
	}
	return out
}

// canonicalPath 清单路径规范化（仅用于「清单项 ↔ 实际读取文件」的关联匹配，
// 绝不用于 Evidence 身份归属；Evidence 只按 ScanInput.ID 关联）。
func canonicalPath(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return filepath.Clean(a)
	}
	return filepath.Clean(p)
}

// upsertFingerprint 累计指纹命中（先于 Finding 创建，满足 FK）。
// B14：按聚合 Finding 的实际命中数累计 total_hits，不再每条只记 1。
func (s *Service) upsertFingerprint(ctx context.Context, uow domain.UnitOfWork, value domain.FingerprintValue, ruleID string, taskID domain.TaskID, hitCount int) error {
	if hitCount < 1 {
		hitCount = 1
	}
	existing, err := uow.Fingerprints().Get(ctx, value)
	if errors.Is(err, domain.ErrNotFound) {
		fp, cerr := domain.NewFingerprint(value, ruleID, fingerprintNormVersion, now(), taskID)
		if cerr != nil {
			return cerr
		}
		if hitCount > 1 {
			if err := fp.RecordHits(now(), taskID, hitCount-1); err != nil {
				return err
			}
		}
		return uow.Fingerprints().Upsert(ctx, fp)
	}
	if err != nil {
		return err
	}
	if err := existing.RecordHits(now(), taskID, hitCount); err != nil {
		return err
	}
	return uow.Fingerprints().Upsert(ctx, existing)
}
