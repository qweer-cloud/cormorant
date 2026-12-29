package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
)

// 默认值。
const (
	// DefaultEngineVersion 写入任务元数据的引擎版本（对齐 cli.Version 语义）。
	DefaultEngineVersion = "0.3.0"
	// DefaultRuleSetVersion 内置规则集版本标签（可复现性快照用）。
	DefaultRuleSetVersion = "builtin-v1"
	// DefaultBatchSize 扫描结果落库批次大小。
	DefaultBatchSize = 32
	// DefaultSchemaVersion 写入 scan_tasks.schema_version 的值。
	DefaultSchemaVersion = 1
)

// Config Service 构造参数。零值字段取默认。
type Config struct {
	EngineVersion  string
	RuleSetVersion string
	SchemaVersion  int
	BatchSize      int
	Rules          []*rule.Rule   // nil 则 rule.All()；非 nil 空切片表示显式 0 条规则
	EngineOptions  engine.Options // 扫描行为（MinConfidence/HideTentative/…）
	Actor          domain.Actor   // 审计操作者，默认 ActorSystem

	// SessionTTL 会话终态保留时间（自进入 Filled/Failed/Cancelled 或显式 Released 起；
	// Open 会话不参与过期清理）；≤0 取 DefaultSessionTTL。
	SessionTTL time.Duration
	// SessionSnapshotLimitBytes 每个会话快照载荷字节上限（保守堆估算）；
	// ≤0 取 DefaultSessionSnapshotLimit（32 MiB）。
	SessionSnapshotLimitBytes int
	// ExcludedPaths 自身敏感文件/目录（MCP DB/WAL/审计/锁/密钥目录等）：
	// 目录扫描枚举到这些路径或其子项时逐个跳过并告警，绝不扫描。
	ExcludedPaths []string
}

// Service 扫描任务管理与业务编排门面。并发安全。
type Service struct {
	store domain.Store
	fp    *fingerprint.Service
	cfg   Config
	rules []*rule.Rule

	// mu 保护 runs、sessions 与 canceling；锁内只做短临界区操作，不得持锁做 I/O/事务。
	mu       sync.Mutex
	runs     map[domain.TaskID]*runHandle
	sessions map[SessionID]*session
	// canceling 无活跃句柄的 Cancel 在事务期间登记的任务级完成通道：同任务 StartScan
	// 注册先等待该通道关闭，避免注册绕过取消决策；不影响其他任务，也不跨事务持锁。
	canceling map[domain.TaskID]chan struct{}
	// taskRoots 多输入根路径（CLI 一次扫描多个文件/目录/HAR 时由 CreateTaskRequest.InputPaths
	// 提供）：仅本进程内存保存，随任务运行结束清理；任务历史/恢复不依赖它（不重跑任务）。
	// 受 mu 保护。
	taskRoots map[domain.TaskID][]string
	// taskWarnings CreateTaskRequest.InitialWarnings 的内存暂存，受 mu 保护。
	taskWarnings map[domain.TaskID][]string
	// startedAt 本 Service 构造时刻；owned 本进程 CreateTask 创建的任务。
	// Recover 据此区分崩溃残留 pending 与本进程刚创建未启动的 pending，
	// 后者绝不误杀（受 mu 保护，终态收尾时清除）。
	startedAt time.Time
	owned     map[domain.TaskID]struct{}
	// taskDirFiles 目录预展开文件集（规范化路径），受 mu 保护。
	taskDirFiles map[domain.TaskID]map[string]bool

	subMu  sync.Mutex
	subs   map[domain.TaskID]map[int]*subscription
	nextID int
	// lastEvents 每任务最近事件（终态重放用，B11）；有界保留。
	lastEvents    map[domain.TaskID]Event
	lastEventKeys []domain.TaskID

	// addMu 串行化 AddInputs 事务与 StartScan 启动事务（B13），
	// 使 texts 提交标记与任务状态判定无窗口；不阻塞 Cancel 清理（textMu）。
	addMu sync.Mutex
	// closed/closeOnce 关闭屏障（B03）。
	closed    bool
	closeOnce sync.Once
	// excludedPaths 规范化后的自扫描排除清单（mu 保护）。
	excludedPaths []string

	textMu sync.Mutex
	texts  map[domain.TaskID][]textPayload

	// preLoadHook 测试钩子：resolveInputs 读 texts 前调用（N2 同步屏障测试）。
	// 仅测试构建经 export_test.go 设置；生产路径为 nil。
	preLoadHook func()

	// preStartTxHook 测试钩子：StartScan 注册 runs 句柄后、开启启动事务前调用
	// （X1 同步屏障：制造 StartScan×Cancel 确定性竞争）。仅测试构建设置。
	preStartTxHook func()

	// preWaitHook 测试钩子：Wait 取得运行句柄后、进入 select 前调用
	// （Y1 同步屏障：确认 Wait 已持句柄再触发 StartScan 失败）。仅测试构建设置。
	preWaitHook func()

	// preSessionCopyHook 测试钩子：SessionFindings 取得快照指针后、深拷贝前调用
	// （同步屏障：确定性覆盖 Get 取 ref 后与 Release 并发）。仅测试构建设置。
	preSessionCopyHook func()

	// postScanCompleteHook 测试钩子：scan 阶段完整结束并进入不可取消阶段后、
	// 后续持久化前调用（同步屏障：确定性覆盖扫描完成与 Cancel 竞争）。仅测试构建设置。
	postScanCompleteHook func()

	// 以下为 P1.6 第三轮终态协议确定性测试钩子（仅测试构建设置，生产路径 nil）。
	// preStartRegisterHook：StartScan 进入注册等待/登记循环前调用。
	preStartRegisterHook func()
	// postCancelNilLookupHook：Cancel 在无活跃句柄分支登记取消标记后、取消事务前调用。
	postCancelNilLookupHook func()
	// preCancelPhaseLockHook：Cancel 取得活跃句柄后、锁 phaseMu 前调用。
	preCancelPhaseLockHook func()
	// preScanCompleteHook：scan 完成 chunk 与 col.Err 检查后、markScanComplete 前调用。
	preScanCompleteHook func()
	// postTerminalClaimHook：execute 终态协议持 phaseMu 取得终态权后、写 Task 前调用。
	postTerminalClaimHook func()
	// postTerminalTaskWriteHook：终态 Task 写入后、Session 终态发布前（仍持 phaseMu）调用。
	postTerminalTaskWriteHook func()
	// postStartTxHook：StartScan 启动事务提交后、发出 Running 事件前调用。
	postStartTxHook func()
}

// New 构造 Service。store 与 fp 必填。
func New(store domain.Store, fp *fingerprint.Service, cfg Config) (*Service, error) {
	if store == nil {
		return nil, ErrMissingStore
	}
	if fp == nil {
		return nil, ErrMissingFingerprint
	}
	if cfg.EngineVersion == "" {
		cfg.EngineVersion = DefaultEngineVersion
	}
	if cfg.RuleSetVersion == "" {
		cfg.RuleSetVersion = DefaultRuleSetVersion
	}
	if cfg.SchemaVersion == 0 {
		cfg.SchemaVersion = DefaultSchemaVersion
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.Actor == "" {
		cfg.Actor = domain.ActorSystem
	}
	rules := cfg.Rules
	if rules == nil {
		rules = rule.All()
	}
	svc := &Service{
		store:        store,
		fp:           fp,
		cfg:          cfg,
		rules:        rules,
		runs:         make(map[domain.TaskID]*runHandle),
		sessions:     make(map[SessionID]*session),
		canceling:    make(map[domain.TaskID]chan struct{}),
		taskRoots:    make(map[domain.TaskID][]string),
		taskWarnings: make(map[domain.TaskID][]string),
		startedAt:    time.Now(),
		owned:        make(map[domain.TaskID]struct{}),
		taskDirFiles: make(map[domain.TaskID]map[string]bool),
		subs:         make(map[domain.TaskID]map[int]*subscription),
		lastEvents:   make(map[domain.TaskID]Event),
		texts:        make(map[domain.TaskID][]textPayload),
	}
	svc.SetExcludedPaths(cfg.ExcludedPaths)
	return svc, nil
}

// SetExcludedPaths 设置自扫描排除清单（MCP 启动时注入自身 DB/WAL/SHM/
// 审计/锁/密钥路径）。路径按 canonicalPath 规范化后保存。
func (s *Service) SetExcludedPaths(paths []string) {
	out := make([]string, 0, len(paths))
	seen := map[string]bool{}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		c := canonicalPath(p)
		k := strings.ToLower(c)
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	s.mu.Lock()
	s.excludedPaths = out
	s.mu.Unlock()
}

// isExcludedPath 判断实际文件路径是否命中排除清单（等于或位于被排除目录内）。
// 比较大小写不敏感（Windows 路径语义；Linux 上仅多跳过大小写变体同名文件，
// 对自保护清单是 fail-closed 方向）。
func (s *Service) isExcludedPath(p string) bool {
	s.mu.Lock()
	ex := append([]string(nil), s.excludedPaths...)
	s.mu.Unlock()
	if len(ex) == 0 {
		return false
	}
	c := canonicalPath(p)
	for _, e := range ex {
		if strings.EqualFold(c, e) {
			return true
		}
		if len(c) > len(e) && strings.EqualFold(c[:len(e)], e) &&
			(c[len(e)] == '/' || c[len(e)] == '\\') {
			return true
		}
	}
	return false
}

func (s *Service) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Close 关闭屏障（B03）：标记关闭、取消全部在跑任务并等待其收尾
// （或 ctx 超时）。幂等。关闭后 CreateTask/AddInputs/StartScan 一律拒绝。
// 调用方（app.Runtime.Close）应在关闭 DB 前调用本方法。
func (s *Service) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var handles []*runHandle
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		for _, h := range s.runs {
			handles = append(handles, h)
		}
		s.mu.Unlock()
		for _, h := range handles {
			h.cancel()
		}
	})
	// 等待全部句柄收尾（重复 Close 也等待同一批/当前批）。
	s.mu.Lock()
	cur := make([]*runHandle, 0, len(s.runs))
	for _, h := range s.runs {
		cur = append(cur, h)
	}
	s.mu.Unlock()
	seen := map[*runHandle]bool{}
	for _, h := range append(handles, cur...) {
		if seen[h] {
			continue
		}
		seen[h] = true
		select {
		case <-h.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// withTx 在统一事务边界内执行 fn。
//
// 契约：
//   - fn 返回错误 → Rollback 并返回该错误（fail-stop，不 Commit）；
//   - Commit 前若 ctx 已取消 → Rollback 并返回 ctx.Err()（双后端语义一致）；
//   - Commit 成功后不再 Rollback；Commit 失败原样返回。
//
// 调用方不得在 fn 外持有 UnitOfWork。
func (s *Service) withTx(ctx context.Context, fn func(domain.UnitOfWork) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	uow, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = uow.Rollback()
		}
	}()
	if err := fn(uow); err != nil {
		return err
	}
	// 统一 fail-stop：业务 ctx 已取消则不得 Commit。
	// Memory 的 Commit 忽略 ctx、SQLite 将取消后的 Commit 视为 doomed——
	// Service 层在这里抹平差异，两个后端同为回滚。
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := uow.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// withReadTx 纯读查询事务：Store 支持只读入口时走 deferred/read-only
// 快照（不抢写锁、不占单写者名额）；不支持时回退普通事务（内存/测试替身）。
// 只读单元以 Rollback 结束。fn 内不得写。
func (s *Service) withReadTx(ctx context.Context, fn func(domain.UnitOfWork) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ro, ok := s.store.(domain.ReadOnlyStore)
	if !ok {
		return s.withTx(ctx, fn)
	}
	uow, err := ro.BeginReadOnly(ctx)
	if err != nil {
		return err
	}
	if err := fn(uow); err != nil {
		_ = uow.Rollback()
		return err
	}
	return uow.Rollback()
}

// systemTx 供扫描执行路径使用的事务：独立 Background+超时，
// 不受用户取消的扫描 Context 影响（终态/最后一批结果仍须落库）。
func (s *Service) systemTx(fn func(domain.UnitOfWork) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), systemTxTimeout)
	defer cancel()
	return s.withTx(ctx, fn)
}

// systemTxTimeout 系统事务（进度/结果/终态）超时。
const systemTxTimeout = 15 * time.Second

// defaultSnapshot 生成配置快照 JSON（可复现性，B26）：含排序后的规则 ID
// 全集与其 SHA-256、引擎/规则集/schema 版本，同快照必对应同规则集。
func (s *Service) defaultSnapshot() string {
	ids := make([]string, 0, len(s.rules))
	for _, r := range s.rules {
		if r != nil {
			ids = append(ids, r.ID)
		}
	}
	sort.Strings(ids)
	h := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	type snap struct {
		MinConfidence  int      `json:"min_confidence"`
		HideTentative  bool     `json:"hide_tentative"`
		NoContext      bool     `json:"no_context"`
		ContextWidth   int      `json:"context_width"`
		BatchSize      int      `json:"batch_size"`
		RuleCount      int      `json:"rule_count"`
		RuleIDs        []string `json:"rule_ids"`
		RuleSetHash    string   `json:"rule_set_hash"`
		EngineVersion  string   `json:"engine_version"`
		RuleSetVersion string   `json:"rule_set_version"`
		SchemaVersion  int      `json:"schema_version"`
	}
	b, err := json.Marshal(snap{
		MinConfidence:  s.cfg.EngineOptions.MinConfidence,
		HideTentative:  s.cfg.EngineOptions.HideTentative,
		NoContext:      s.cfg.EngineOptions.NoContext,
		ContextWidth:   s.cfg.EngineOptions.ContextWidth,
		BatchSize:      s.cfg.BatchSize,
		RuleCount:      len(ids),
		RuleIDs:        ids,
		RuleSetHash:    hex.EncodeToString(h[:]),
		EngineVersion:  s.cfg.EngineVersion,
		RuleSetVersion: s.cfg.RuleSetVersion,
		SchemaVersion:  s.cfg.SchemaVersion,
	})
	if err != nil {
		return "{}"
	}
	return string(b)
}

// audit 写一条审计事件（不含明文）。
func (s *Service) audit(uow domain.UnitOfWork, ctx context.Context, action domain.AuditAction, targetKind, targetID string, detail map[string]string) error {
	ev, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor:      s.cfg.Actor,
		Action:     action,
		TargetKind: targetKind,
		TargetID:   targetID,
		Detail:     detail,
	})
	if err != nil {
		return fmt.Errorf("service: 构造审计事件失败: %w", err)
	}
	return uow.Audit().Create(ctx, ev)
}
