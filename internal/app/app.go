// Package app 是 CLI 与 GUI 共用的产品集成层：把 Service 的任务生命周期、
// SQLite 持久化（Finding/Evidence/Fingerprint/任务历史）、会话快照与报告渲染
// 串成一条可运行调用链。
//
// Raw-First 数据边界：
//   - 引擎提取到的原始值与完整上下文进入 Finding / Evidence 并持久化到 SQLite；
//   - 会话快照、History、报告与导出直接返回数据库/快照中保存的原始内容；
//   - 不存在明文/掩码视图切换开关或二次掩码；旧库中已被掩码的历史行按原存储内容返回，
//     不伪造恢复；本地数据库、备份与导出文件须由用户妥善保护。
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/input"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/rule"
	"cormorant/internal/secretstore"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

// Version 报告版本号（单一来源，CLI/GUI/MCP 共用）。每修一版末位加一。
const Version = "0.3.4"

// BuildTime 构建时间，发布构建经 -ldflags "-X cormorant/internal/app.BuildTime=<RFC3339>" 注入。
var BuildTime string

// VersionString 版本 + build 时间（未注入时只有版本号）。
func VersionString() string {
	if BuildTime == "" {
		return Version
	}
	return Version + " (build " + BuildTime + ")"
}

// Options 构造 Runtime 的参数。
type Options struct {
	// DBPath SQLite 数据库路径；空则 ResolveDBPath()。
	DBPath string
	// Rules 启用的规则集；nil 则 rule.All()，非 nil 空切片表示显式 0 条规则。
	Rules []*rule.Rule
	// EngineOptions 扫描行为（MinConfidence/HideTentative/NoContext/ContextWidth）。
	EngineOptions engine.Options
	// Fingerprint 指纹服务；空则从 SecretProvider 加载（失败关闭）。
	Fingerprint    *fingerprint.Service
	EngineVersion  string
	RuleSetVersion string
	Actor          domain.Actor
	// SessionSnapshotLimitBytes 会话快照容量上限（≤0 使用默认 32MiB；测试/受控
	// 部署可用于验证快照截断时的统计与输出语义）。
	SessionSnapshotLimitBytes int
}

// Runtime 持有 SQLite Store 与 Service 实例，是 CLI/GUI 的进程级运行时。
type Runtime struct {
	store    *sqlite.Store
	svc      *service.Service
	dbPath   string
	ruleDesc map[string]string
}

// ResolveDBPath 解析产品数据库路径：
//   - CORMORANT_DB 优先（显式指定）；
//   - 否则落在密钥目录（CORMORANT_SECRET_DIR 或平台数据目录）下的 cormorant.db，
//     使配置/测试隔离目录同时隔离历史数据。
func ResolveDBPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("CORMORANT_DB")); p != "" {
		return p, nil
	}
	if d := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR")); d != "" {
		return filepath.Join(d, "cormorant.db"), nil
	}
	dir, err := platformDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cormorant.db"), nil
}

// platformDataDir 平台默认数据目录（与 secretstore 的密钥目录约定保持一致）。
func platformDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			return "", fmt.Errorf("LOCALAPPDATA 未设置，无法确定数据目录")
		}
		return filepath.Join(local, "Cormorant"), nil
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "cormorant"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("无法确定用户目录")
	}
	return filepath.Join(home, ".local", "share", "cormorant"), nil
}

// Open 打开（或创建）SQLite 数据库与 Service；仅当本实例持有跨进程写者租约时执行
// 启动恢复（残留 Pending/Running → Failed(interrupted)），不干扰其他存活进程正在运行的任务。
func Open(opt Options) (*Runtime, error) {
	dbPath := strings.TrimSpace(opt.DBPath)
	if dbPath == "" {
		p, err := ResolveDBPath()
		if err != nil {
			return nil, err
		}
		dbPath = p
	}
	fp := opt.Fingerprint
	if fp == nil {
		var err error
		fp, err = secretstore.LoadFingerprintService()
		if err != nil {
			return nil, fmt.Errorf("密钥不可用，拒绝扫描: %w", err)
		}
	}
	store, err := sqlite.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("打开本地数据库失败: %w", err)
	}
	// 密钥-数据库绑定（C-04）：未知钥/账本不一致 fail closed，绝不静默换钥。
	if fp.KeyID() != "" {
		if err := store.BindFingerprintKeys(context.Background(), fp.KeyID(), fp.RetiredKeyIDs()); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("指纹密钥与数据库绑定校验失败，拒绝扫描: %w", err)
		}
	}
	svc, err := service.New(store, fp, service.Config{
		EngineVersion:             opt.EngineVersion,
		RuleSetVersion:            opt.RuleSetVersion,
		Rules:                     opt.Rules,
		EngineOptions:             opt.EngineOptions,
		Actor:                     opt.Actor,
		SessionSnapshotLimitBytes: opt.SessionSnapshotLimitBytes,
	})
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	rules := opt.Rules
	if rules == nil {
		rules = rule.All()
	}
	ruleDesc := make(map[string]string, len(rules))
	for _, ru := range rules {
		if ru != nil {
			ruleDesc[ru.ID] = ru.Description
		}
	}
	rt := &Runtime{store: store, svc: svc, dbPath: dbPath, ruleDesc: ruleDesc}
	// 启动恢复：仅在持有跨进程写者租约（无其他存活写者实例）时经 Service.Recover
	// 幂等收敛一次；租约被其他活跃实例持有时跳过，绝不误杀对端 pending/running 任务。
	if store.OwnsWriterLease() {
		if _, err := svc.Recover(context.Background()); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("启动恢复失败: %w", err)
		}
	}
	return rt, nil
}

// OpenReadOnly 以纯只读方式打开已存在的数据库构造 Runtime（供 history / TaskReport 等
// 只读查询使用）：不创建库文件、不执行迁移、不执行 recoverInterrupted 或 Service.Recover、
// 不切换 WAL。底层 SQLite 连接为 mode=ro + query_only(1)。文件不存在时返回包装
// os.ErrNotExist 的错误（可用 errors.Is(err, os.ErrNotExist) 判断）。
func OpenReadOnly(dbPath string) (*Runtime, error) {
	p := strings.TrimSpace(dbPath)
	if p == "" {
		var err error
		p, err = ResolveDBPath()
		if err != nil {
			return nil, err
		}
	}
	store, err := sqlite.OpenReadOnly(p)
	if err != nil {
		return nil, fmt.Errorf("打开本地数据库失败: %w", err)
	}
	fp, err := secretstore.LoadFingerprintService()
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("密钥不可用，拒绝打开: %w", err)
	}
	if fp.KeyID() != "" {
		if err := store.VerifyFingerprintKeys(context.Background(), fp.KeyID(), fp.RetiredKeyIDs()); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("指纹密钥与数据库绑定校验失败，拒绝打开: %w", err)
		}
	}
	svc, err := service.New(store, fp, service.Config{})
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	rules := rule.All()
	ruleDesc := make(map[string]string, len(rules))
	for _, ru := range rules {
		if ru != nil {
			ruleDesc[ru.ID] = ru.Description
		}
	}
	return &Runtime{store: store, svc: svc, dbPath: p, ruleDesc: ruleDesc}, nil
}

// Service 返回内部 Service（GUI 订阅事件、直接查询用）。
func (r *Runtime) Service() *service.Service { return r.svc }

// DBPath 返回当前数据库路径。
func (r *Runtime) DBPath() string { return r.dbPath }

// Close 先关闭 Service（取消在跑任务并等待收尾，B03 关闭屏障），再关闭数据库。
// 安全擦除债务未清时 store.Close 返回错误，调用方必须告警（不得静默）。
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.svc != nil {
		err = r.svc.Close(context.Background())
	}
	if r.store != nil {
		if cerr := r.store.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// FingerprintKeyStats 返回各 key_id 的指纹行数（销毁退役钥前确认计数为 0）。
func (r *Runtime) FingerprintKeyStats(ctx context.Context) (map[string]int64, error) {
	return r.store.FingerprintKeyStats(ctx)
}

// History 查询任务历史（按创建时间倒序，持久化原始记录；仅内部受控调用使用）。
func (r *Runtime) History(ctx context.Context, limit int) ([]service.TaskSummary, error) {
	return r.svc.ListTasks(ctx, domain.TaskFilter{Limit: limit})
}

// HistoryView 返回历史展示视图 DTO（直接复制持久化字段，不做报告脱敏），
// 与持久化 TaskSummary 解耦且不修改 SQLite 中的原始记录。
func (r *Runtime) HistoryView(ctx context.Context, limit int) ([]present.SafeTaskSummaryDTO, error) {
	list, err := r.svc.ListTasks(ctx, domain.TaskFilter{Limit: limit})
	if err != nil {
		return nil, err
	}
	return present.TaskSummaries(list), nil
}

// ListRegistry 查询跨任务注册表（双状态筛选，CLI/GUI 共用）。
func (r *Runtime) ListRegistry(ctx context.Context, f domain.RegistryFilter) ([]service.RegistryDTO, error) {
	return r.svc.ListRegistry(ctx, f)
}

// MarkRegistryVerdict 批量标记真实性（人的裁决；AI 标记走 Service 层）。
func (r *Runtime) MarkRegistryVerdict(ctx context.Context, keys []domain.DedupKey, verdict domain.Verdict, note string) ([]service.RegistryDTO, error) {
	return r.svc.MarkVerdict(ctx, keys, verdict, service.MarkActorHuman, note)
}

// MarkRegistryReport 批量流转报告进度（ready 只能门禁写入，此处会被拒）。
func (r *Runtime) MarkRegistryReport(ctx context.Context, keys []domain.DedupKey, status domain.ReportStatus, note string) ([]service.RegistryDTO, error) {
	return r.svc.MarkReportStatus(ctx, keys, status, note)
}

// BackfillRegistry 为旧 Finding 回填注册表（幂等），返回回填 Finding 数。
func (r *Runtime) BackfillRegistry(ctx context.Context) (int, error) {
	return r.svc.BackfillRegistry(ctx)
}

// TextInput 文本载荷输入（内容参与本次扫描并按 Raw-First 持久化提取结果）。
type TextInput struct {
	// Path 展示标签（如 "<stdin>" / "<text>" / "<text#2>"）；空默认 "<text>"。
	Path string
	// SubPath 载荷内定位子路径（如 stdin HAR 条目路径）；仅内存扫描用，不落库。
	SubPath string
	Text    string
	// HTTP 与 ByteBase 为解析层给出的来源语义（stdin HAR 条目：HTTP 非 nil；
	// 纯文本：ByteBase 可为 0 表示正文偏移即原始文本字节偏移）。不落库。
	HTTP     *input.HTTPMeta
	ByteBase *int64
	// Warnings 是解析层对该文本载荷产生的告警（如 HAR 部分损坏/解码降级）。
	Warnings []string
}

// ScanRequest 一次扫描请求（CLI 的参数解析结果 / GUI 的界面输入）。
type ScanRequest struct {
	Name       string
	InputPaths []string // 文件/目录/HAR 根路径（可为空：纯文本扫描）
	InputType  domain.InputType
	Texts      []TextInput
	// ExcludeEnv 排除 .env/.env.* 环境配置文件（默认纳入，秘密明文落库）。
	ExcludeEnv bool
	// IncludeHidden 显式包含全部隐藏文件/目录（.git 等；符号链接仍跳过）。
	IncludeHidden bool
}

// Run 一次已启动的扫描任务句柄（TaskID + 会话标识）。
type Run struct {
	rt        *Runtime
	TaskID    domain.TaskID
	SessionID service.SessionID
	// extraWarnings 目录预展开阶段产生的跳过/纳入统计告警，Result 时并入报告。
	extraWarnings []string
}

// Result 一次扫描的完整结果（任务详情 + 会话快照 + 报告视图）。
type Result struct {
	TaskID    domain.TaskID
	SessionID service.SessionID
	Detail    *service.TaskDetail
	Session   *service.SessionFindingsResult
	Report    *report.Report
}

// Start 创建任务、登记输入并启动扫描（创建会话）。
//
// 空/纯空白文本按 completed 0 findings + warning；无任何输入时由扫描以 ErrNoInputs 失败关闭。
func (r *Runtime) Start(ctx context.Context, req ScanRequest) (*Run, error) {
	inputPaths := req.InputPaths
	inputType := req.InputType
	texts := req.Texts
	var extraWarnings []string
	var expandedDirFiles []string
	displayPath := ""
	if req.ExcludeEnv || req.IncludeHidden {
		// 选项需传到 input 层：Service 接口无此通道，
		// 故在 app 层按 input 规则预展开目录根为显式文件列表再交给 Service；
		// 文件内容仍由 Service 经 input 加载（预算/哈希/HAR 解析不变）。
		// 展开阶段的跳过/纳入统计告警经 Run.extraWarnings 并入报告。
		opts := input.DirOptions{ExcludeEnv: req.ExcludeEnv, IncludeHidden: req.IncludeHidden}
		var expanded []string
		for _, root := range req.InputPaths {
			files, warns, err := input.EnumeratePathFiles(ctx, root, opts)
			if err != nil {
				// 根不存在/不可读等：保留原根交给 Service 按既有语义告警隔离。
				expanded = append(expanded, root)
				continue
			}
			expanded = append(expanded, files...)
			if info, serr := os.Stat(root); serr == nil && info.IsDir() {
				// 目录展开文件不是显式文件根：空/纯空白仍按目录无内容跳过。
				expandedDirFiles = append(expandedDirFiles, files...)
			}
			extraWarnings = append(extraWarnings, warns...)
		}
		// displayPath 仅在展开非空时设置：CreateTask 在 InputPaths 为空时会
		// 把 InputPath 当作根路径，全部排除时那会按默认规则重扫目录。
		if len(expanded) > 0 && len(req.InputPaths) > 0 {
			displayPath = req.InputPaths[0]
		}
		inputPaths = expanded
		if len(inputPaths) == 0 && len(texts) == 0 {
			// 显式开关下全部输入被排除/跳过：以 InitialWarnings 为标记，
			// Service 零单元 Completed 并保存 warnings，Stats 来源数为 0，
			// 不用占位载荷。部分排除时 InitialWarnings 只是统计告警：
			// 若剩余输入全部加载失败/被跳过/无内容，Service 仍 Failed。
			extraWarnings = append([]string{"全部输入已被排除或跳过，无可扫描内容（以下为空结果）"}, extraWarnings...)
			inputType = domain.InputTypeText
		}
	}
	// 空文本载荷与显式空文件统一：completed 0 findings + warning。
	// 纯空白文本仍登记为 spec 扫描（Service 附同一告警）；空文本以
	// InitialWarnings 为标记走零单元完成。坏 HAR/二进制文本不在此列
	// （由上层解析失败关闭，不以空文本形式进入）。
	hasEmptyText := false
	for _, tx := range texts {
		if tx.Text == "" {
			hasEmptyText = true
		}
	}
	if hasEmptyText {
		extraWarnings = append(extraWarnings, service.EmptyInputWarning)
		if len(inputPaths) == 0 && inputType == "" {
			inputType = domain.InputTypeText
		}
	}
	dto, err := r.svc.CreateTask(ctx, service.CreateTaskRequest{
		Name:             req.Name,
		InputType:        inputType,
		InputPath:        displayPath,
		InputPaths:       inputPaths,
		InitialWarnings:  extraWarnings,
		ExpandedDirFiles: expandedDirFiles,
	})
	extraWarnings = nil // 已交 Service 持久化，Result 不再重复并入
	if err != nil {
		return nil, err
	}
	var specs []service.InputSpec
	for _, t := range texts {
		if t.Text == "" {
			continue
		}
		specs = append(specs, service.InputSpec{
			Path:      t.Path,
			Text:      t.Text,
			ChunkKind: domain.ChunkText,
			SubPath:   t.SubPath,
			HTTP:      t.HTTP,
			ByteBase:  t.ByteBase,
			Warnings:  append([]string(nil), t.Warnings...),
		})
	}
	if len(specs) > 0 {
		if _, err := r.svc.AddInputs(ctx, dto.ID, specs); err != nil {
			// B07：多步创建失败不留孤儿 Pending 任务。
			_ = r.svc.DeleteTask(context.Background(), dto.ID)
			return nil, err
		}
	}
	sid, err := r.svc.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		_ = r.svc.DeleteTask(context.Background(), dto.ID)
		return nil, err
	}
	return &Run{rt: r, TaskID: dto.ID, SessionID: sid, extraWarnings: extraWarnings}, nil
}

// Wait 等待任务执行协程结束（返回扫描/终态落库错误；用户取消被接受时返回 nil）。
func (run *Run) Wait(ctx context.Context) error {
	return run.rt.svc.Wait(ctx, run.TaskID)
}

// Cancel 取消任务（等价于 Service.Cancel）。
func (run *Run) Cancel(ctx context.Context, reason string) error {
	return run.rt.svc.Cancel(ctx, run.TaskID, reason)
}

// Result 读取任务详情、会话快照并构造报告视图（Raw-First：始终返回完整原始值）。
// 会话释放或读取失败时仍返回带 Detail 的部分 Result 与非 nil 错误。
func (run *Run) Result(ctx context.Context) (*Result, error) {
	res := &Result{TaskID: run.TaskID, SessionID: run.SessionID}
	detail, err := run.rt.svc.GetTask(ctx, run.TaskID)
	if err != nil {
		return nil, err
	}
	res.Detail = detail
	sess, err := run.rt.svc.SessionFindings(ctx, run.TaskID, run.SessionID, service.SessionFindingsOption{})
	if err != nil {
		return res, err
	}
	res.Session = sess
	rep, err := run.rt.buildReport(ctx, run.TaskID, sess)
	if err != nil {
		return res, err
	}
	res.Report = rep
	rep.Warnings = append([]string(nil), detail.Warnings...)
	if len(run.extraWarnings) > 0 {
		rep.Warnings = append(append([]string(nil), run.extraWarnings...), rep.Warnings...)
	}
	return res, nil
}

// RunScan 同步执行一次完整扫描：Start → Wait → Result。
func (r *Runtime) RunScan(ctx context.Context, req ScanRequest) (*Result, error) {
	run, err := r.Start(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := run.Wait(ctx); err != nil {
		return nil, err
	}
	return run.Result(ctx)
}

// History 同步查询历史（纯只读路径：不执行恢复/迁移，不干扰其他进程的 running 任务）。
func History(ctx context.Context, dbPath string, limit int) ([]service.TaskSummary, error) {
	rt, err := OpenReadOnly(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer rt.Close()
	return rt.History(ctx, limit)
}

// HistoryView 无 Runtime 的历史只读视图：直接返回持久化原始字段的展示 DTO（纯只读，不触发恢复）。
func HistoryView(ctx context.Context, dbPath string, limit int) ([]present.SafeTaskSummaryDTO, error) {
	rt, err := OpenReadOnly(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer rt.Close()
	return rt.HistoryView(ctx, limit)
}

// TaskReport 从 SQLite 持久化数据重建历史任务的报告视图（Raw-First）。
// Value/Locations.Context/ReqURL 直接取数据库中实际保存的内容，不二次掩码、
// 不伪造恢复旧掩码行，也不修改 SQLite 或原始持久化数据。
func (r *Runtime) TaskReport(ctx context.Context, taskID domain.TaskID) (*report.Report, error) {
	detail, err := r.svc.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	inputs, err := r.svc.ListInputs(ctx, taskID)
	if err != nil {
		return nil, err
	}
	idPath := make(map[domain.InputID]string, len(inputs))
	for _, in := range inputs {
		idPath[in.ID] = in.Path
	}
	evs, err := r.svc.ListEvidence(ctx, taskID)
	if err != nil {
		return nil, err
	}
	evByFinding := make(map[domain.FindingID][]service.EvidenceDTO, len(evs))
	for _, e := range evs {
		evByFinding[e.FindingID] = append(evByFinding[e.FindingID], e)
	}
	findings, err := r.svc.ListFindings(ctx, domain.FindingFilter{TaskID: taskID})
	if err != nil {
		return nil, err
	}
	fs := make([]*engine.Finding, 0, len(findings))
	byType := make(map[string]int, 8)
	effective := 0
	unknownCount := 0
	for _, f := range findings {
		eves := evByFinding[f.ID]
		locs := make([]engine.Location, 0, len(eves))
		for _, e := range eves {
			src := idPath[e.InputID]
			if src == "" {
				src = string(e.InputID)
			}
			loc := engine.Location{
				Source:     src,
				Part:       string(e.Part),
				ReqMethod:  e.ReqMethod,
				ReqURL:     e.ReqURL,
				RespStatus: e.RespStatus,
				MimeType:   e.MimeType,
				JSONPath:   e.JSONPath,
				Line:       e.Line,
				Column:     e.Column,
				Context:    e.Context,
			}
			if e.EntryIndex != nil {
				v := *e.EntryIndex
				loc.EntryIndex = &v
			}
			if e.ByteOffset != nil {
				v := *e.ByteOffset
				loc.ByteOffset = &v
			}
			locs = append(locs, loc)
		}
		var meta map[string]string
		if len(f.Meta) > 0 {
			meta = make(map[string]string, len(f.Meta))
			for k, v := range f.Meta {
				meta[k] = v
			}
		}
		// 有效命中总数以落库 hit_count 为准（不受 Evidence 位置上限影响）。
		// 旧库行 hit_count=0 表示从未记录完整命中数：不得用 Evidence 条数或 1
		// 伪造 Count，也不得声称 truncated=false；明确标记未知。
		count := f.HitCount
		countUnknown := count <= 0
		truncated := false
		truncUnknown := false
		if countUnknown {
			count = 0
			truncUnknown = true
			unknownCount++
		} else {
			truncated = f.LocationsTruncated || count > len(locs)
			effective += count
		}
		fs = append(fs, &engine.Finding{
			Fingerprint:               string(f.FingerprintID),
			RuleID:                    f.RuleID,
			Type:                      f.Category,
			Tier:                      string(f.Tier),
			Description:               r.ruleDesc[f.RuleID],
			Value:                     f.Value,
			Confidence:                f.MatchConfidence,
			Tentative:                 f.Tentative,
			Placeholder:               f.Placeholder,
			Count:                     count,
			CountUnknown:              countUnknown,
			Locations:                 locs,
			LocationsTruncated:        truncated,
			LocationsTruncatedUnknown: truncUnknown,
			Meta:                      meta,
		})
		byType[f.Category]++
	}
	// 与引擎/会话快照一致的稳定排序：Confidence↓, Count↓, Tier↑, RuleID↑。
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		return a.RuleID < b.RuleID
	})
	return &report.Report{
		Version:     Version,
		GeneratedAt: time.Now().Format(time.RFC3339),
		Warnings:    append([]string(nil), detail.Warnings...),
		Stats: report.Stats{
			Sources:              len(inputs),
			RawHits:              detail.TotalRawHits,
			EffectiveHits:        effective,
			Findings:             len(fs),
			TotalFindings:        len(fs),
			VisibleEffectiveHits: effective,
			StatsIncomplete:      unknownCount > 0,
			UnknownFindingCount:  unknownCount,
			ByType:               byType,
		},
		Findings: fs,
	}, nil
}

// buildReport 把会话快照转换为报告视图（CLI 与 GUI 共用同一转换，保证同输入同结果）：
//   - Location.Source 由 ScanInput.ID 映射回输入展示路径（文件路径 / <text> / <stdin>）；
//   - Value / Context / ReqURL 直接取会话快照中的原始内容；
//   - Stats 来自快照的只读统计（Sources/Chunks/RawHits/Findings/ByType）。
func (r *Runtime) buildReport(ctx context.Context, taskID domain.TaskID, sess *service.SessionFindingsResult) (*report.Report, error) {
	inputs, err := r.svc.ListInputs(ctx, taskID)
	if err != nil {
		return nil, err
	}
	idPath := make(map[domain.InputID]string, len(inputs))
	for _, in := range inputs {
		idPath[in.ID] = in.Path
	}
	fs := make([]*engine.Finding, 0, len(sess.Findings))
	byType := make(map[string]int, 8)
	visibleEffective := 0
	for _, sf := range sess.Findings {
		locs := make([]engine.Location, 0, len(sf.Locations))
		for _, l := range sf.Locations {
			src := l.Source
			if p, ok := idPath[domain.InputID(l.Source)]; ok && p != "" {
				src = p
			}
			loc := engine.Location{
				Source:     src,
				Path:       l.Path,
				JSONPath:   l.JSONPath,
				Line:       l.Line,
				Column:     l.Column,
				Context:    l.Context,
				Part:       l.Part,
				ReqMethod:  l.ReqMethod,
				ReqURL:     l.ReqURL,
				RespStatus: l.RespStatus,
				MimeType:   l.MimeType,
			}
			if l.EntryIndex != nil {
				v := *l.EntryIndex
				loc.EntryIndex = &v
			}
			if l.ByteOffset != nil {
				v := *l.ByteOffset
				loc.ByteOffset = &v
			}
			locs = append(locs, loc)
		}
		var meta map[string]string
		if len(sf.Meta) > 0 {
			meta = make(map[string]string, len(sf.Meta))
			for k, v := range sf.Meta {
				meta[k] = v
			}
		}
		fs = append(fs, &engine.Finding{
			Fingerprint:        sf.Fingerprint,
			RuleID:             sf.RuleID,
			Type:               sf.Type,
			Tier:               sf.Tier,
			Description:        sf.Description,
			Value:              sf.Value,
			Normalized:         sf.Normalized,
			Confidence:         sf.Confidence,
			Tentative:          sf.Tentative,
			Placeholder:        sf.Placeholder,
			Count:              sf.Count,
			Locations:          locs,
			LocationsTruncated: sf.LocationsTruncated,
			Meta:               meta,
		})
		byType[sf.Type]++
		visibleEffective += sf.Count
	}
	totalFindings := len(fs) + sess.DroppedFindingCount
	if totalFindings < len(fs) {
		totalFindings = len(fs)
	}
	return &report.Report{
		Version:     Version,
		GeneratedAt: time.Now().Format(time.RFC3339),
		Stats: report.Stats{
			Sources:                  sess.Sources,
			Chunks:                   sess.Chunks,
			RawHits:                  sess.RawHits,
			EffectiveHits:            sess.EffectiveHits,
			Findings:                 len(fs),
			TotalFindings:            totalFindings,
			VisibleEffectiveHits:     visibleEffective,
			Truncated:                sess.Truncated,
			DroppedFindingCount:      sess.DroppedFindingCount,
			DroppedEffectiveHitCount: sess.DroppedEffectiveHitCount,
			DroppedRawHitCount:       sess.DroppedRawHitCount,
			ByType:                   byType,
		},
		Findings: fs,
	}, nil
}
