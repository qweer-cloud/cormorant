package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/input"
)

// 文本载荷大小上限：文本载荷常驻内存并参与扫描，入口必须拒绝无界输入。
const (
	// MaxTextPayloadBytes 单个文本载荷上限（4 MiB）。
	MaxTextPayloadBytes = 4 << 20
	// MaxTaskTextBytes 单个任务全部文本载荷累计上限（32 MiB）。
	MaxTaskTextBytes = 32 << 20
)

// textPayload 文本载荷：只在扫描内存中存在，不落明文。
//
// inputID 是该载荷对应的 ScanInput.ID（输入唯一身份，X2）；label 仅作展示路径。
type textPayload struct {
	committed bool // AddInputs 事务提交后才置位；resolveInputs 只用已提交载荷（B13）
	inputID   domain.InputID
	label     string
	sha256    string
	text      string
	subPath   string
	httpMeta  *input.HTTPMeta
	byteBase  *int64
	warnings  []string
}

// CreateTask 创建扫描任务（Pending）。
//
// 校验：input_type 合法（或可推断）；engine/rule 版本由 Service 注入。
// 返回 TaskDTO；错误语义：参数不合法 → domain.ErrInvalidArgument。
func (s *Service) CreateTask(ctx context.Context, req CreateTaskRequest) (*TaskDTO, error) {
	if s.isClosed() {
		return nil, ErrServiceClosed
	}
	inputPaths := dedupeRoots(req.InputPaths)
	inputPath := req.InputPath
	if len(inputPaths) > 0 {
		for _, p := range inputPaths {
			if strings.TrimSpace(p) == "" {
				return nil, fmt.Errorf("%w: input_paths 不能包含空路径", domain.ErrInvalidArgument)
			}
		}
		if inputPath == "" {
			inputPath = inputPaths[0]
		}
	} else if inputPath != "" {
		inputPaths = []string{inputPath}
	}
	inputType := req.InputType
	if inputType == "" {
		if len(inputPaths) > 0 {
			inputType = inferInputType(inputPaths[0])
		} else {
			inputType = inferInputType(inputPath)
		}
	}
	if !inputType.Valid() {
		return nil, fmt.Errorf("%w: 未知 input_type %q", domain.ErrInvalidArgument, inputType)
	}
	snap := req.ConfigSnapshot
	if snap == "" {
		snap = s.defaultSnapshot()
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name:           req.Name,
		Target:         req.Target,
		SessionID:      req.SessionID,
		InputType:      inputType,
		InputPath:      inputPath,
		EngineVersion:  s.cfg.EngineVersion,
		RuleSetVersion: s.cfg.RuleSetVersion,
		ConfigSnapshot: snap,
		SchemaVersion:  s.cfg.SchemaVersion,
		TotalFiles:     req.TotalFiles,
	})
	if err != nil {
		return nil, err
	}
	// 落库前先登记本进程归属：提交后、登记前 Recover 并发看到该 pending
	// 时也能识别为本进程刚创建，不误杀；创建失败则撤销登记。
	s.mu.Lock()
	s.owned[task.ID()] = struct{}{}
	s.mu.Unlock()
	err = s.withTx(ctx, func(uow domain.UnitOfWork) error {
		if err := uow.Tasks().Create(ctx, task); err != nil {
			return err
		}
		// B16：审计 detail 不写任务名等自由文本。
		return s.audit(uow, ctx, domain.AuditTaskCreated, "task", string(task.ID()), map[string]string{
			"input_type": string(inputType),
		})
	})
	if err != nil {
		s.mu.Lock()
		delete(s.owned, task.ID())
		s.mu.Unlock()
		return nil, err
	}
	if len(inputPaths) > 0 || len(req.InitialWarnings) > 0 || len(req.ExpandedDirFiles) > 0 {
		s.mu.Lock()
		if len(inputPaths) > 0 {
			s.taskRoots[task.ID()] = append([]string(nil), inputPaths...)
		}
		if len(req.InitialWarnings) > 0 {
			s.taskWarnings[task.ID()] = append([]string(nil), req.InitialWarnings...)
		}
		if len(req.ExpandedDirFiles) > 0 {
			set := make(map[string]bool, len(req.ExpandedDirFiles))
			for _, p := range req.ExpandedDirFiles {
				set[rootIdentityKey(p)] = true
			}
			s.taskDirFiles[task.ID()] = set
		}
		s.mu.Unlock()
	}
	// TaskDTO 是 TaskDetail 的别名语义（创建后进度为零）。
	return (*TaskDTO)(taskDetail(task.Record())), nil
}

// TaskDTO 任务详情（创建/查询统一视图）。
type TaskDTO = TaskDetail

// dedupeRoots 按规范化路径（大小写不敏感、符号链接展开）去重输入根（B06）：
// 同一文件/目录传两次只扫一次，不重复计数、不触发身份冲突。
func dedupeRoots(in []string) []string {
	if len(in) == 0 {
		return in
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		k := rootIdentityKey(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

func rootIdentityKey(p string) string {
	c := canonicalPath(p)
	if resolved, err := filepath.EvalSymlinks(c); err == nil {
		c = resolved
	}
	return strings.ToLower(filepath.Clean(c))
}

// AddInputs 向 Pending 任务追加输入清单项。
//
// Text 非空：内容登记到扫描内存（不落库），ScanInput 只存哈希与元数据；
// 此时 ChunkKind 只能是 ChunkText（空默认 ChunkText；显式 ChunkFile/ChunkHAREntry
// 与文本载荷语义冲突，返回 domain.ErrInvalidArgument，不静默改写）。
// Text 为空：仅登记文件/HAR 清单元数据（Path/SHA256）；ChunkKind 为空默认 ChunkFile，
// 不允许 ChunkText（AddInputs 不接受空文本载荷——无法扫描的空文本输入应显式拒绝，
// 不能登记成永远不处理的输入）。
// 所有校验先于持久化与 texts 登记完成，非法输入不产生任何部分副作用。
// 任务非 Pending 时返回 domain.ErrInvalidTransition。
func (s *Service) AddInputs(ctx context.Context, taskID domain.TaskID, specs []InputSpec) ([]InputDTO, error) {
	if s.isClosed() {
		return nil, ErrServiceClosed
	}
	if taskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("%w: specs 必填", domain.ErrInvalidArgument)
	}
	type prepared struct {
		in   *domain.ScanInput
		text *textPayload
	}
	var items []prepared
	var newTextBytes int64

	for _, sp := range specs {
		path := sp.Path
		text := sp.Text
		if path == "" && text == "" {
			return nil, fmt.Errorf("%w: path 或 text 至少一项", domain.ErrInvalidArgument)
		}
		if len(text) > MaxTextPayloadBytes {
			return nil, fmt.Errorf("%w: 文本载荷大小 %d 字节超过上限 %d 字节", domain.ErrInvalidArgument, len(text), MaxTextPayloadBytes)
		}
		if path == "" {
			path = "<text>"
		}
		// Z1-A：ChunkKind 必须与内容形态一致（校验发生在任何持久化/内存副作用之前）。
		//   - Text 非空 → 只能是 ChunkText（空则默认 ChunkText；显式文件/HAR 类型拒绝）；
		//   - Text 为空 → 文件/HAR 清单元数据项（空则默认 ChunkFile；ChunkText 拒绝）。
		kind := sp.ChunkKind
		if text != "" {
			if kind == "" {
				kind = domain.ChunkText
			} else if kind != domain.ChunkText {
				return nil, fmt.Errorf("%w: Text 载荷只允许 chunk_kind=%s，收到 %q", domain.ErrInvalidArgument, domain.ChunkText, kind)
			}
		} else {
			if kind == domain.ChunkText {
				return nil, fmt.Errorf("%w: chunk_kind=%s 需要非空 Text（不支持空文本输入）", domain.ErrInvalidArgument, domain.ChunkText)
			}
			if kind == "" {
				kind = domain.ChunkFile
			} else if !kind.Valid() {
				return nil, fmt.Errorf("%w: 未知 chunk_kind %q", domain.ErrInvalidArgument, kind)
			}
		}
		sum := sp.SHA256
		var size *int64
		if text != "" {
			b := sha256.Sum256([]byte(text))
			sum = hex.EncodeToString(b[:])
			n := int64(len(text))
			size = &n
		} else if sp.SizeBytes != nil {
			size = cloneInt64Ptr(sp.SizeBytes)
		}
		if sum == "" {
			return nil, fmt.Errorf("%w: sha256 必填（或提供 text 自动计算）", domain.ErrInvalidArgument)
		}
		in, err := domain.NewScanInput(taskID, domain.ScanInputOption{
			Path:       path,
			SHA256:     sum,
			SizeBytes:  size,
			Encoding:   sp.Encoding,
			ChunkKind:  kind,
			EntryIndex: cloneIntPtr(sp.EntryIndex),
		})
		if err != nil {
			return nil, err
		}
		p := prepared{in: in}
		if text != "" {
			newTextBytes += int64(len(text))
			p.text = &textPayload{
				inputID: in.ID(), label: path, sha256: sum, text: text, subPath: sp.SubPath,
				httpMeta: cloneHTTPMeta(sp.HTTP), byteBase: cloneInt64Ptr(sp.ByteBase),
				warnings: append([]string(nil), sp.Warnings...),
			}
		}
		items = append(items, p)
	}

	var out []InputDTO
	var texts []textPayload
	for _, it := range items {
		if it.text != nil {
			texts = append(texts, *it.text)
		}
	}

	// B13：addMu 串行化本事务与 StartScan 启动事务；textMu 只做短临界区
	// 登记/回滚/提交标记，不再持锁跨 DB 事务，Cancel 清理不被慢事务阻塞。
	s.addMu.Lock()
	defer s.addMu.Unlock()
	s.textMu.Lock()
	var existingTextBytes int64
	for _, tp := range s.texts[taskID] {
		existingTextBytes += int64(len(tp.text))
	}
	if existingTextBytes+newTextBytes > MaxTaskTextBytes {
		s.textMu.Unlock()
		return nil, fmt.Errorf("%w: 任务文本载荷累计 %d 字节超过上限 %d 字节", domain.ErrInvalidArgument, existingTextBytes+newTextBytes, MaxTaskTextBytes)
	}
	if len(texts) > 0 {
		s.texts[taskID] = append(s.texts[taskID], texts...)
	}
	s.textMu.Unlock()
	rollbackTexts := func() {
		if len(texts) == 0 {
			return
		}
		ids := map[domain.InputID]bool{}
		for _, tp := range texts {
			ids[tp.inputID] = true
		}
		s.textMu.Lock()
		kept := s.texts[taskID][:0]
		for _, tp := range s.texts[taskID] {
			if !ids[tp.inputID] {
				kept = append(kept, tp)
			}
		}
		if len(kept) == 0 {
			delete(s.texts, taskID)
		} else {
			s.texts[taskID] = kept
		}
		s.textMu.Unlock()
	}

	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status() != domain.TaskStatusPending {
			return fmt.Errorf("%w: 仅 Pending 可添加输入，当前 %s", domain.ErrInvalidTransition, t.Status())
		}
		existing, err := uow.Inputs().ListByTask(ctx, taskID)
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := uow.Inputs().Create(ctx, it.in); err != nil {
				return err
			}
		}
		// B13：total 只增不减——多根文件数（CreateTask 登记）不被清单项数覆盖；
		// 精确总数由 runner 按执行单元在扫描时写入。
		total := len(existing) + len(items)
		if cur := t.Record().TotalFiles; cur > total {
			total = cur
		}
		if err := t.SetTotalFiles(total); err != nil {
			return err
		}
		return uow.Tasks().Save(ctx, t)
	})
	if err != nil {
		rollbackTexts()
		return nil, err
	}
	// 事务已提交：标记载荷已提交，resolveInputs 此后才可见。
	if len(texts) > 0 {
		ids := map[domain.InputID]bool{}
		for _, tp := range texts {
			ids[tp.inputID] = true
		}
		s.textMu.Lock()
		for i := range s.texts[taskID] {
			if ids[s.texts[taskID][i].inputID] {
				s.texts[taskID][i].committed = true
			}
		}
		s.textMu.Unlock()
	}
	for _, it := range items {
		out = append(out, inputDTO(it.in))
	}
	return out, nil
}

// StartScan 启动任务：Pending → Running，并异步执行扫描（不创建会话）。
//
// 返回时表示状态已切换且执行协程已调度（扫描本身不阻塞调用方）。
// 用 Wait 等待结束。同一任务并发 Start 第二次返回 ErrAlreadyRunning。
// 需要读取扫描会话快照（含完整原始 Value/Context）时使用 StartScanWithSession。
func (s *Service) StartScan(ctx context.Context, taskID domain.TaskID) error {
	_, err := s.startScan(ctx, taskID, false)
	return err
}

// inputRootsFor 返回任务本次扫描的文件/目录/HAR 根路径列表（多根优先，其次 InputPath）。
// 仅用于本进程内扫描；任务终态收尾后清理。锁序：独立 s.mu 短临界区。
func (s *Service) inputRootsFor(taskID domain.TaskID, inputPath string) []string {
	s.mu.Lock()
	roots := s.taskRoots[taskID]
	var cp []string
	if len(roots) > 0 {
		cp = append([]string(nil), roots...)
	}
	s.mu.Unlock()
	if len(cp) > 0 {
		return cp
	}
	if strings.TrimSpace(inputPath) != "" {
		return []string{inputPath}
	}
	return nil
}

// forgetTaskRoots 终态收尾后清除内存中的多根路径表项。
func (s *Service) forgetTaskRoots(taskID domain.TaskID) {
	s.mu.Lock()
	delete(s.taskRoots, taskID)
	delete(s.taskWarnings, taskID)
	delete(s.owned, taskID)
	delete(s.taskDirFiles, taskID)
	s.mu.Unlock()
}

// initialWarningsFor 取出并清除任务的启动前告警（扫描开始时并入）。
func (s *Service) initialWarningsFor(taskID domain.TaskID) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.taskWarnings[taskID]
	delete(s.taskWarnings, taskID)
	return w
}

// startScan 两入口共用的唯一启动实现：runs 占位（并发去重）、可选会话预注册、
// 启动事务、go execute、失败清理。wantSession=true 时仅在此路径创建会话。
func (s *Service) startScan(ctx context.Context, taskID domain.TaskID, wantSession bool) (SessionID, error) {
	if s.isClosed() {
		return "", ErrServiceClosed
	}
	if taskID == "" {
		return "", fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}

	at := now()
	if s.preStartRegisterHook != nil {
		s.preStartRegisterHook()
	}
	// 注册循环：若同任务的无句柄 Cancel 正在事务中（canceling 标记），先等待其决策完成，
	// 再重新判断任务状态。等待不持锁、不跨事务、不影响其他任务；标记关闭后本循环
	// 看到的必然是 Cancel 已提交的结果（成功则 Start 事务因 Cancelled 失败，失败则正常启动）。
	var (
		runCtx context.Context
		cancel context.CancelFunc
		h      *runHandle
		sid    SessionID
		sess   *session
	)
	for {
		s.mu.Lock()
		// 惰性清理过期会话（锁序 s.mu → session.mu）。
		s.sweepSessionsLocked(at)
		if wait := s.canceling[taskID]; wait != nil {
			s.mu.Unlock()
			// B10：等待取消决策时尊重调用方 ctx。
			select {
			case <-wait:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			continue
		}
		if _, ok := s.runs[taskID]; ok {
			s.mu.Unlock()
			return "", ErrAlreadyRunning
		}
		// 先占位，防止并发 Start 双开。此刻起本调用拥有运行资源，
		// 启动失败必须自行清理（X1：谁创建句柄谁负责启动失败回收）。
		runCtx, cancel = context.WithCancel(context.Background())
		h = &runHandle{cancel: cancel, done: make(chan struct{})}
		if wantSession && len(s.sessions) >= maxSessions {
			s.mu.Unlock()
			return "", fmt.Errorf("%w: 会话数已达上限 %d", ErrServiceClosed, maxSessions)
		}
		if wantSession {
			// 会话与 runs 占位同锁登记（先于启动事务与 go execute），
			// 消除 Runner 先完成而会话尚未注册的竞态。
			sid = SessionID(domain.NewULID())
			sess = &session{
				id:     sid,
				taskID: taskID,
				state:  SessionStateOpen,
				ttl:    s.sessionTTL(),
				// expireAt 仅在进入终态/Release 时设置（Open 不参与 TTL 过期）。
			}
			s.sessions[sid] = sess
			h.session = sess
		}
		s.runs[taskID] = h
		s.mu.Unlock()
		break
	}

	if s.preStartTxHook != nil {
		s.preStartTxHook()
	}

	// B13：与 AddInputs 事务串行化，消除 texts 提交窗口。
	s.addMu.Lock()
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if err := t.Start(); err != nil {
			return err
		}
		if err := uow.Tasks().Save(ctx, t); err != nil {
			return err
		}
		return s.audit(uow, ctx, domain.AuditTaskStatusChanged, "task", string(taskID), map[string]string{
			"status": string(domain.TaskStatusRunning),
		})
	})
	s.addMu.Unlock()
	if err != nil {
		// Y1/X1：Worker 未启动，execute 的终结逻辑不会执行——
		// 启动失败路径必须立即完成统一终结：回收 texts/runs/runCtx（cleanupRun），
		// 写入真实启动错误并关闭 done（finishRun）——并发 Wait 及时返回错误，
		// 不再永久阻塞。cleanupRun/finishRun 均幂等，可与 Cancel 并发。
		if sess != nil {
			// 启动失败：终结并移除会话，不留下孤立会话，也不让 Runner 启动。
			sess.abortStart()
			s.mu.Lock()
			if s.sessions[sid] == sess {
				delete(s.sessions, sid)
			}
			s.mu.Unlock()
		}
		s.cleanupRun(taskID, h)
		h.finishRun(err)
		return "", err
	}

	if s.postStartTxHook != nil {
		s.postStartTxHook()
	}
	// 启动成功：清理责任转交 Worker（execute → cleanupRun）。
	// 事件顺序与 Cancel 线性化：若 Cancel 已在启动事务期间提交 Cancelled 并置
	// h.cancelled，则不得再发出过期的 Running 事件（终态事件之后不得出现非终态事件）。
	h.phaseMu.Lock()
	if !h.cancelled {
		s.emit(taskID, Event{Type: EventStatus, Status: domain.TaskStatusRunning})
	}
	h.phaseMu.Unlock()
	go s.execute(runCtx, taskID, h)
	return sid, nil
}

// Cancel 取消 Pending 或 Running 任务。
//
// API 契约（P1.3 第二轮整改 N1；P1.6 统一幂等语义）：
//   - 返回 nil：任务当前状态为 Cancelled（本次取消成功，或此前已取消——重复调用与
//     终态后调用一律幂等 nil，不覆盖既有原因）；
//   - 返回 error：任务最终不是 Cancelled，且状态未被本调用改变：
//     ctx 在接受前已取消 / 参数非法 / 已是 Completed/Failed（ErrInvalidTransition）/
//     已进入不可取消阶段（扫描完整结束或终态收尾中，ErrInvalidTransition）/ 终态写入失败；
//   - 不会出现"返回失败但最终任务已成功取消"或"返回成功但任务不是 Cancelled"的模糊行为。
//
// 语义：
//   - 用户 ctx 在取消请求被接受之前已取消：直接返回 ctx.Err()，不改变任务状态（N1）；
//   - 接受后终态持久化使用独立 Background+超时事务（systemTx），不受用户 ctx 影响（N1）；
//   - 先持久化 Cancelled 终态，再取消扫描 Context——消除 execute 的 systemTx 双写
//     路径竞争（N1 结构根因：旧顺序先 h.cancel 再 withTx(用户 ctx)，ctx 取消时写失败
//     但 execute 仍写成 Cancelled）；
//   - Pending（无活跃 Worker）：排队取消，清理 texts + 关闭订阅（N2）；
//   - Running：texts 清理由 cleanupRun 统一负责，不在这里删（N2：避免与 resolveInputs 读取 texts 竞争）；
//   - StartScan×Cancel 竞争（X1）：Cancel 看到 h!=nil 只发信号；若 StartScan 启动失败，
//     由 StartScan 失败路径的 cleanupRun 回收 texts——两条路径均幂等，不重复删、不残留；
//   - P1.6 终态协议：
//   - Cancel 无活跃句柄时在 s.mu 内登记任务级 canceling 标记，事务与 texts 清理期间
//     不持锁；同任务 StartScan 注册看到标记会等待其关闭后再继续，从而不存在
//     「先读 h==nil、随后新句柄注册并启动扫描」并发窗口，也不阻塞其他任务；
//   - 有活跃句柄时在 h.phaseMu 下复核句柄仍为当前 runs 条目，再完成「判阶段 + 取消事务 +
//     取消信号」；markScanComplete 与 execute 的终态收尾共用同一把 phaseMu；
//   - h.cancelled=true 仅在 Cancelled 事务成功后、持 phaseMu 写入，作为扫描/收尾端统一的
//     取消胜出标记；h.finishing=true 表示扫描/终态收尾已先取得终态权，Cancel 不得改写；
//   - cleanupRun 取 h.phaseMu 后摘除 runs，保证被 Cancel 持有的当前句柄不会在决策中途
//     被移除并替换成新句柄。
func (s *Service) Cancel(ctx context.Context, taskID domain.TaskID, reason string) error {
	if taskID == "" {
		return fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("%w: 取消原因必填", domain.ErrInvalidArgument)
	}

	// N1：接受前检查用户 ctx——已取消则不改变任何状态。
	if err := ctx.Err(); err != nil {
		return err
	}

	for {
		// 重试前复核用户 ctx（等待其他取消操作期间可能已取消）：未接受前不改变任何状态。
		if err := ctx.Err(); err != nil {
			return err
		}
		// 检查同任务是否已有无句柄 Cancel 在事务中；有则等待其完成后重试。
		s.mu.Lock()
		if wait := s.canceling[taskID]; wait != nil {
			s.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		h := s.runs[taskID]
		if h == nil {
			// 无活跃句柄：登记任务级取消标记（阻止同任务 StartScan 注册）后释放 s.mu 做事务。
			// 标记的清理统一放在 cancelWithoutHandle 的 defer 中：成功、失败、ctx 取消、
			// 测试钩子 panic 或事务 panic 都会关闭完成通道，不会永久阻塞同任务后续 StartScan。
			wait := make(chan struct{})
			s.canceling[taskID] = wait
			s.mu.Unlock()
			return s.cancelWithoutHandle(taskID, reason, wait)
		}
		s.mu.Unlock()

		if s.preCancelPhaseLockHook != nil {
			s.preCancelPhaseLockHook()
		}
		// B10：phaseMu 等待尊重 ctx（TryLock 轮询，避免取消请求本身挂死）。
		for !h.phaseMu.TryLock() {
			if err := ctx.Err(); err != nil {
				return err
			}
			time.Sleep(time.Millisecond)
		}
		// 复核 h 仍是当前 runs 条目：cleanupRun 也必须持 phaseMu 才能摘除，因此复核通过后
		// h 在本次决策期间不会被移除、也不会出现同任务的新句柄绕过本临界区。
		s.mu.Lock()
		cur := s.runs[taskID]
		s.mu.Unlock()
		if cur != h {
			h.phaseMu.Unlock()
			continue
		}
		if h.finishing {
			h.phaseMu.Unlock()
			// 已完成扫描/已取得终态权：仅对已 Cancelled 幂等 nil，否则拒绝改写。
			return s.cancelAfterFinishing(taskID)
		}
		if h.cancelled {
			// 重复 Cancel：首次取消已提交并发出信号，幂等 nil（保留首次原因）。
			h.phaseMu.Unlock()
			return nil
		}
		err := s.cancelTaskTx(taskID, reason)
		if err != nil {
			h.phaseMu.Unlock()
			return err
		}
		// 取消胜出：在仍持 phaseMu 时写入统一胜出标记并发出取消信号。
		// 此后 markScanComplete 必然看到 cancelled 或 runCtx 取消；execute 收尾按取消处理。
		h.cancelled = true
		h.setCancelReason(reason)
		h.cancel()
		h.phaseMu.Unlock()

		s.emit(taskID, Event{Type: EventStatus, Status: domain.TaskStatusCancelled, FailReason: reason})
		s.closeSubs(taskID)
		return nil
	}
}

// cancelWithoutHandle 无活跃运行句柄时的取消路径：在已登记的同任务 canceling 标记
// 保护下完成「取消事务 → texts 清理 → 事件/订阅收尾」。
//
// 标记清理由 defer 保证：无论事务失败、返回错误、测试钩子 panic 还是事务内部 panic，
// 完成通道都恰好关闭一次，同任务 StartScan 不会永久等待。成功时事件在标记释放前发出，
// 使等待者醒来后看到的是已经确定的终态与已清理的订阅。
func (s *Service) cancelWithoutHandle(taskID domain.TaskID, reason string, wait chan struct{}) error {
	defer s.endCancelMark(taskID, wait)
	if s.postCancelNilLookupHook != nil {
		s.postCancelNilLookupHook()
	}
	if err := s.cancelTaskTx(taskID, reason); err != nil {
		return err
	}
	// 取消事务成功：标记尚未清除，同任务 StartScan 仍在等待，安全清理 texts。
	s.textMu.Lock()
	delete(s.texts, taskID)
	s.textMu.Unlock()
	s.forgetTaskRoots(taskID)
	s.emit(taskID, Event{Type: EventStatus, Status: domain.TaskStatusCancelled, FailReason: reason})
	s.closeSubs(taskID)
	return nil
}

// endCancelMark 清除任务级取消标记并关闭完成通道（幂等；仅当仍为登记的同一通道时关闭）。
func (s *Service) endCancelMark(taskID domain.TaskID, wait chan struct{}) {
	s.mu.Lock()
	if s.canceling[taskID] == wait {
		delete(s.canceling, taskID)
		close(wait)
	}
	s.mu.Unlock()
}

// cancelTaskTx 持久化任务 Cancelled 终态（独立 systemTx；已 Cancelled 时幂等 nil）。
// 调用方负责：无句柄分支登记了同任务 canceling 标记（阻止注册），活跃句柄分支持
// runHandle.phaseMu 串行化与终态收尾的顺序；事务内不获取 Service.mu。
func (s *Service) cancelTaskTx(taskID domain.TaskID, reason string) error {
	return s.systemTx(func(uow domain.UnitOfWork) error {
		ctx := context.Background()
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		if t.Status() == domain.TaskStatusCancelled {
			// 幂等：目标态已达成，不覆盖既有终态原因（D4）。
			return nil
		}
		if err := t.Cancel(reason); err != nil {
			return err
		}
		if err := uow.Tasks().Save(ctx, t); err != nil {
			return err
		}
		return s.audit(uow, ctx, domain.AuditTaskStatusChanged, "task", string(taskID), map[string]string{
			"status": string(domain.TaskStatusCancelled),
			"reason": reason,
		})
	})
}

// cancelAfterFinishing 处理不可取消阶段（扫描已完成/正在写终态）的 Cancel：
// 仅当任务已是 Cancelled 时幂等返回 nil；其余返回 ErrInvalidTransition，不修改任务。
func (s *Service) cancelAfterFinishing(taskID domain.TaskID) error {
	var cancelled bool
	err := s.systemTx(func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(context.Background(), taskID)
		if err != nil {
			return err
		}
		cancelled = t.Status() == domain.TaskStatusCancelled
		return nil
	})
	if err != nil {
		return err
	}
	if cancelled {
		return nil
	}
	return fmt.Errorf("%w: 任务已完成扫描或正在写入终态，不可取消", domain.ErrInvalidTransition)
}

// Wait 等待任务执行协程结束。
//
// B09 语义：以持久化终态为判据——Completed/Cancelled 返回 nil，Failed 返回
// 带原因的错误，Pending/Running（无本进程句柄）返回 ErrTaskNotFinished，
// 不存在返回 domain.ErrNotFound，DB 查询失败原样返回，空 taskID 返回
// ErrInvalidArgument。ctx 取消返回 ctx.Err()（不取消扫描本身）。
func (s *Service) Wait(ctx context.Context, taskID domain.TaskID) error {
	if taskID == "" {
		return fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	s.mu.Lock()
	h := s.runs[taskID]
	s.mu.Unlock()
	if h == nil {
		return s.persistedTerminal(taskID)
	}
	if s.preWaitHook != nil {
		s.preWaitHook()
	}
	select {
	case <-h.done:
		if err := h.waitErr(); err != nil {
			return err
		}
		// 句柄无错误但任务可能已被外部置 Failed：以 DB 终态复核（B04/B09）。
		return s.persistedTerminal(taskID)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// persistedTerminal 按 DB 终态判定 Wait 结果（见 Wait 语义）。
func (s *Service) persistedTerminal(taskID domain.TaskID) error {
	var status domain.TaskStatus
	var reason string
	ctx := context.Background()
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		status = t.Status()
		reason = t.FailReason()
		return nil
	})
	if err != nil {
		return err
	}
	switch status {
	case domain.TaskStatusCompleted, domain.TaskStatusCancelled:
		return nil
	case domain.TaskStatusFailed:
		if reason == "" {
			reason = "failed"
		}
		return fmt.Errorf("service: 任务失败: %s", reason)
	default:
		return fmt.Errorf("%w: 当前状态 %s", ErrTaskNotFinished, status)
	}
}

// GetTask 查询任务详情（含进度与统计）。
func (s *Service) GetTask(ctx context.Context, taskID domain.TaskID) (*TaskDetail, error) {
	var rec domain.ScanTaskRecord
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		t, err := uow.Tasks().Get(ctx, taskID)
		if err != nil {
			return err
		}
		rec = t.Record()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return taskDetail(rec), nil
}

// ListTasks 查询任务列表/历史（持久化数据，按创建时间倒序）。
func (s *Service) ListTasks(ctx context.Context, f domain.TaskFilter) ([]TaskSummary, error) {
	var out []TaskSummary
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		ts, err := uow.Tasks().List(ctx, f)
		if err != nil {
			return err
		}
		for _, t := range ts {
			out = append(out, taskSummary(t.Record()))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListFindings 查询 Finding（可按任务/规则/分级过滤）。
func (s *Service) ListFindings(ctx context.Context, f domain.FindingFilter) ([]FindingDTO, error) {
	var out []FindingDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		fs, err := uow.Findings().List(ctx, f)
		if err != nil {
			return err
		}
		for _, f := range fs {
			out = append(out, findingDTO(f))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListInputs 查询任务输入清单。
func (s *Service) ListInputs(ctx context.Context, taskID domain.TaskID) ([]InputDTO, error) {
	var out []InputDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		ins, err := uow.Inputs().ListByTask(ctx, taskID)
		if err != nil {
			return err
		}
		for _, in := range ins {
			out = append(out, inputDTO(in))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Recover 将残留 Pending/Running 任务标记为 Failed(interrupted)（崩溃恢复）。
// SQLite Open 已做同样清理；本方法幂等，Service 启动时可显式调用。返回恢复条数。
//
// 边界（D2/P1.3 整改）：
//   - 跳过本进程 s.runs 中仍在执行的任务（活跃 Worker 不是残留，不得误标）；
//   - 跳过本进程刚创建未启动的 pending（owned 登记），也跳过本 Service 构造后
//     才创建的 pending——它可能属于同库另一存活进程正处创建→启动窗口，
//     pending 无 Worker 心跳可判活，宁可留待下次启动恢复也不误杀；
//   - 其余 Pending/Running 且无活跃句柄 = 进程异常退出遗留（或终态落库失败
//     滞留，D7），恢复为 Failed(interrupted) 并审计，释放并发名额；
//   - Recover 不启动 Worker，不会重复执行任务；
//   - 多进程边界：s.runs/owned 仅本进程有效——直接调用方不得用本方法清理其他进程的任务。
//     应用启动路径（app.Open）与 sqlite.Open 已通过跨进程写者租约门控恢复：只有租约
//     独占（无其他存活实例持有写者租约）时才执行恢复；跨进程只读查询走 OpenReadOnly。
func (s *Service) Recover(ctx context.Context) (int, error) {
	n := 0
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		ts, err := uow.Tasks().List(ctx, domain.TaskFilter{
			Statuses: []domain.TaskStatus{domain.TaskStatusPending, domain.TaskStatusRunning},
		})
		if err != nil {
			return err
		}
		for _, t := range ts {
			id := t.ID()
			from := t.Status()
			s.mu.Lock()
			active := s.runs[id] != nil
			_, owned := s.owned[id]
			s.mu.Unlock()
			if active || owned {
				// 本进程在跑或刚创建未启动：不是残留，跳过（D2）。
				continue
			}
			if from == domain.TaskStatusPending && t.CreatedAt().After(s.startedAt) {
				continue
			}
			if err := t.MarkInterrupted(); err != nil {
				// 理论上 Pending/Running→Failed(interrupted) 合法；失败则跳过避免整批回滚。
				continue
			}
			if err := uow.Tasks().Save(ctx, t); err != nil {
				return err
			}
			if err := s.audit(uow, ctx, domain.AuditTaskStatusChanged, "task", string(id), map[string]string{
				"status":      string(domain.TaskStatusFailed),
				"from_status": string(from),
				"reason_code": domain.FailReasonInterrupted,
			}); err != nil {
				return err
			}
			n++
			s.forgetTaskRoots(id)
		}
		return nil
	})
	return n, err
}

// inferInputType 按路径推断输入类型。
func inferInputType(path string) domain.InputType {
	if strings.TrimSpace(path) == "" {
		return domain.InputTypeText
	}
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return domain.InputTypeDirectory
	}
	if strings.HasSuffix(strings.ToLower(path), ".har") {
		return domain.InputTypeHAR
	}
	return domain.InputTypeFile
}

// runHandle 一个在跑的扫描执行。
//
// 生命周期（Y1）：done 由 finishRun 经 sync.Once 恰好关闭一次——Worker 正常结束、
// 失败、取消（execute）以及 StartScan 启动失败路径都经过 finishRun；错误在
// done 关闭之前写入（setErr / finishRun(err)），Wait 读取不会看到半完成状态。
type runHandle struct {
	cancel context.CancelFunc
	done   chan struct{}

	// session 仅 StartScanWithSession 路径非 nil；生命周期独立于 runs 句柄，
	// execute 不负责释放（由调用方 ReleaseSession 或 TTL 到期）。
	session *session

	// phaseMu 是单次运行终态的唯一线性化锁：Cancel 的「判阶段 + 取消事务 + 取消信号」、
	// scan 进入不可取消阶段（markScanComplete）以及 execute 的「写 Task 终态 + 发布
	// Session 终态」均在同一临界区内决定先后。锁序：phaseMu → DB 事务 / phaseMu →
	// session.mu / phaseMu → textMu → Service.mu；禁止反向。
	phaseMu sync.Mutex
	// finishing：扫描完整结束或 execute 已取得终态权（不可再 Cancel）；cancelled：
	// Cancel 已成功提交 Cancelled 并取得取消权。二者均只在 phaseMu 内读写。
	finishing bool
	cancelled bool
	// scanComplete/scanCol/scanCompleted 仅由 execute 所在的扫描协程写入，
	// 并在 completeExecution 持 phaseMu 时读取用于构建 Session 终态。
	scanComplete  bool
	scanCompleted bool
	scanCol       *engine.Collector

	finishOnce sync.Once

	mu           sync.Mutex
	err          error
	cancelReason string // D4：用户取消原因（Cancel 先于 ctx 取消写入）
}

// markScanComplete 在扫描阶段（chunk 循环与 col.Err 检查）完整结束后调用：
// 在 phaseMu 内确认未被取消且未进入终态后才置 finishing=true 并记录
// scanComplete=true，返回 true；若 Cancel 已先胜出（cancelled 或 runCtx 已取消）
// 则返回 false，调用方按取消早退且 scanComplete 保持 false。与 Cancel、
// completeExecution 共用 phaseMu，三者有唯一先后。
func (h *runHandle) markScanComplete(runCtx context.Context) bool {
	if h == nil {
		return true
	}
	h.phaseMu.Lock()
	defer h.phaseMu.Unlock()
	if h.cancelled || (runCtx != nil && runCtx.Err() != nil) {
		return false
	}
	h.finishing = true
	h.scanComplete = true
	return true
}

func (h *runHandle) setErr(err error) {
	h.mu.Lock()
	if h.err == nil {
		h.err = err
	}
	h.mu.Unlock()
}

func (h *runHandle) waitErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

// finishRun 统一终结运行句柄（Y1）：记录（首个）错误并关闭 done，幂等。
//
// 调用约束：
//   - 必须在最终结果/错误已写入之后调用（err 在此写入，或此前已 setErr）；
//   - 资源回收由 cleanupRun 负责，调用方应先 cleanupRun 再 finishRun，
//     使 Wait 返回时运行资源已释放；
//   - 重复调用安全：sync.Once 保证 done 只关闭一次。
func (h *runHandle) finishRun(err error) {
	h.finishOnce.Do(func() {
		if err != nil {
			h.setErr(err)
		}
		close(h.done)
	})
}

// setCancelReason 记录用户取消原因（首个有效原因胜出，不被后续覆盖）。
// isLocalCancelled 返回本进程 Cancel 是否已成功提交取消胜出（h.cancelled）。
// 用于区分用户主动取消（允许保留已扫描部分结果）与外部 Recover/跨进程 Failed。
func (h *runHandle) isLocalCancelled() bool {
	if h == nil {
		return false
	}
	h.phaseMu.Lock()
	defer h.phaseMu.Unlock()
	return h.cancelled
}

func (h *runHandle) setCancelReason(reason string) {
	h.mu.Lock()
	if h.cancelReason == "" {
		h.cancelReason = reason
	}
	h.mu.Unlock()
}

// getCancelReason 返回用户取消原因（可能为空）。
func (h *runHandle) getCancelReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cancelReason
}

// cleanupRun 任务执行结束 / 启动失败后的资源回收（D6/X1/Y1）：释放文本明文载荷、
// 取消 runCtx（释放 WithCancel 关联资源）、从 runs 摘除句柄。
//
// 职责边界（Y1）：cleanupRun 只负责运行资源回收，不关闭 done；done 的唯一关闭方
// 是 finishRun（sync.Once）。两者均由同一责任方成对调用：
//   - Worker 路径：execute 收尾 defer 中先 cleanupRun 再 finishRun；
//   - StartScan 启动失败路径：cleanupRun 后 finishRun(err)。
//
// 幂等：delete 空键无害；h.cancel() 可重入；runs 仅当 cur==h 时摘除（不误删新句柄）。
// Cancel 持 phaseMu 完成决策/cancelTaskTx 期间 cleanupRun 等待；摘除前复核仍为当前
// 句柄，保证 Cancel 已锁定的 h 不会在决策中途被同任务新句柄替换。
// 锁序：phaseMu → textMu → Service.mu（与 completeExecution 的 phaseMu 临界区互斥）。
func (s *Service) cleanupRun(taskID domain.TaskID, h *runHandle) {
	if h == nil {
		return
	}
	h.phaseMu.Lock()
	defer h.phaseMu.Unlock()
	s.textMu.Lock()
	delete(s.texts, taskID)
	s.textMu.Unlock()
	h.cancel()
	s.mu.Lock()
	if cur := s.runs[taskID]; cur == h {
		delete(s.runs, taskID)
	}
	s.mu.Unlock()
	s.forgetTaskRoots(taskID)
}

// sha256Hex 计算十六进制 SHA-256。
func sha256Hex(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// now 便于测试替换（未导出）。
var now = time.Now

// ListEvidence 查询任务的全部证据（只读，返回数据库实际保存的原始上下文/URL；按创建/发现顺序）。
func (s *Service) ListEvidence(ctx context.Context, taskID domain.TaskID) ([]EvidenceDTO, error) {
	if taskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	var out []EvidenceDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		es, err := uow.Evidence().ListByTask(ctx, taskID)
		if err != nil {
			return err
		}
		for _, e := range es {
			out = append(out, evidenceDTO(e.Record()))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetFingerprint 查询指纹聚合记录（共享实体，跨任务累计命中；不含明文）。
func (s *Service) GetFingerprint(ctx context.Context, value domain.FingerprintValue) (*FingerprintDTO, error) {
	if value == "" {
		return nil, fmt.Errorf("%w: fingerprint 必填", domain.ErrInvalidArgument)
	}
	var out FingerprintDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		f, err := uow.Fingerprints().Get(ctx, value)
		if err != nil {
			return err
		}
		out = fingerprintDTO(f.Record())
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// cloneHTTPMeta 复制文本载荷的 HTTP 来源语义（输入隔离，不与调用方共享引用）。
func cloneHTTPMeta(m *input.HTTPMeta) *input.HTTPMeta {
	if m == nil {
		return nil
	}
	c := *m
	return &c
}
