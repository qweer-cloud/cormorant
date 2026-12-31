package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

// serviceAPI 抽象 Backend 调用的 Service 能力（*service.Service 原生满足；测试可装饰 spy 记录 Limit 等）。
type serviceAPI interface {
	CreateTask(ctx context.Context, req service.CreateTaskRequest) (*service.TaskDTO, error)
	AddInputs(ctx context.Context, taskID domain.TaskID, specs []service.InputSpec) ([]service.InputDTO, error)
	StartScan(ctx context.Context, taskID domain.TaskID) error
	Cancel(ctx context.Context, taskID domain.TaskID, reason string) error
	Wait(ctx context.Context, taskID domain.TaskID) error
	GetTask(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error)
	ListTasks(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error)
	ListFindings(ctx context.Context, f domain.FindingFilter) ([]service.FindingDTO, error)
	ListEvidence(ctx context.Context, taskID domain.TaskID) ([]service.EvidenceDTO, error)
	ListInputs(ctx context.Context, taskID domain.TaskID) ([]service.InputDTO, error)
	GetFinding(ctx context.Context, id domain.FindingID) (*service.FindingDTO, error)
	GetEvidence(ctx context.Context, id domain.EvidenceID) (*service.EvidenceDTO, error)
	ListEvidenceByFinding(ctx context.Context, findingID domain.FindingID) ([]service.EvidenceDTO, error)
	ListRegistry(ctx context.Context, f domain.RegistryFilter) ([]service.RegistryDTO, error)
	GetRegistry(ctx context.Context, key domain.DedupKey) (*service.RegistryDTO, error)
	MarkVerdict(ctx context.Context, keys []domain.DedupKey, verdict domain.Verdict, actor service.MarkActor, note string) ([]service.RegistryDTO, error)
	MarkReportStatus(ctx context.Context, keys []domain.DedupKey, status domain.ReportStatus, note string) ([]service.RegistryDTO, error)
	CheckReportGate(ctx context.Context, items []service.ReportItem, opts service.GateOptions) (*service.GateResult, error)
	ApplyReportGate(ctx context.Context, items []service.ReportItem, opts service.GateOptions) (*service.GateResult, error)
}

// targetServiceAPI 多目标能力（*service.Service 实现；旧测试 stub 未实现时
// 相关工具返回 SERVICE_UNAVAILABLE 而非 panic）。
type targetServiceAPI interface {
	ListTargetSummaries(ctx context.Context) ([]service.TargetSummary, error)
	SetTargetNote(ctx context.Context, target, note string) error
	ClaimUnassigned(ctx context.Context, target string) (int, error)
	DedupKeysByFindings(ctx context.Context, ids []domain.FindingID) (map[domain.FindingID][]string, error)
}

var _ serviceAPI = (*service.Service)(nil)

// BackendConfig 是 MCP 业务门面的配置（预算与权限仅由人类启动配置决定，不暴露给工具入参提权）。
type BackendConfig struct {
	Service        serviceAPI
	Audit          auditSink
	Scopes         ScopeConfig
	PathChecker    *pathChecker
	Rules          []*rule.Rule
	RuleSetVersion string
	MaxQueryRows   int
	QueryTimeout   time.Duration
	MaxRunning     int
	Stderr         io.Writer
	// SelfPaths 自身受保护路径（DB/WAL/SHM/审计/锁/密钥，D-05）。
	SelfPaths []string
	// Target 配置预绑目标（--target），连接级绑定不可被 set_target 改绑。
	Target string
}

const (
	maxRunningCap       = 64
	maxConcurrentTools  = 32
	maxConcurrentParses = 4
	maxPageBytes        = 8 << 20 // 分页字节预算（D-10）
	idemCreatingTTL     = 2 * time.Minute
	idemMaxEntries      = 10000
	auditAppendTimeout  = 10 * time.Second
)

type idemEntry struct {
	paramsHash string
	taskID     string
	createdAt  time.Time
	creating   bool
	done       chan struct{}
}

// Backend 实现 MCP 工具的纯业务逻辑（权限、预算、游标、审计先于明文、字段投影）。
type Backend struct {
	cfg            BackendConfig
	rulesDedup     []*rule.Rule
	ruleIDs        map[string]bool
	nameToRuleIDs  map[string][]string
	sortedRuleIDs  []string
	sortedRuleName []string

	idemMu sync.Mutex
	idem   map[string]idemEntry

	// D-15 并发/速率限制与 D-12 运行占位。
	sem        chan struct{}
	parseSem   chan struct{}
	runningMu  sync.Mutex
	reserved   int
	rateMu     sync.Mutex
	rateTokens float64
	rateLast   time.Time
	denyMu     sync.Mutex
	lastDeny   map[string]time.Time

	// 多目标连接绑定（服务端状态，不靠 agent 上下文）。
	targetMu     sync.Mutex
	boundTarget  string
	boundSource  string
	sessionID    string
	sensitiveIDs map[string]bool
}

func NewBackend(cfg BackendConfig) (*Backend, error) {
	if cfg.Service == nil {
		return nil, errors.New("mcp: Backend 缺少 Service")
	}
	if err := validateToolRegistry(toolRegistry); err != nil {
		return nil, err
	}
	if !cfg.Scopes.Profile.valid() {
		return nil, errors.New("mcp: --mcp-profile 必须是 readonly、standard 或 full")
	}
	if cfg.Scopes.effectiveProfile() == profileFull && cfg.Scopes.ReadOnly {
		return nil, errors.New("mcp: --mcp-profile=full 与 --read-only 冲突（full 表示全部工具，--read-only 移除写任务工具），请只保留其一")
	}
	if cfg.MaxQueryRows <= 0 {
		cfg.MaxQueryRows = 2000
	}
	if cfg.MaxQueryRows > 50000 {
		cfg.MaxQueryRows = 50000
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 5 * time.Second
	}
	if cfg.MaxRunning <= 0 {
		cfg.MaxRunning = 4
	}
	if cfg.MaxRunning > maxRunningCap {
		cfg.MaxRunning = maxRunningCap
	}
	if cfg.PathChecker != nil && len(cfg.SelfPaths) > 0 {
		cfg.PathChecker.SetExcludedPaths(cfg.SelfPaths)
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.RuleSetVersion == "" {
		cfg.RuleSetVersion = service.DefaultRuleSetVersion
	}

	srcRules := cfg.Rules
	if len(srcRules) == 0 {
		srcRules = rule.All()
	}
	dedup := make([]*rule.Rule, 0, len(srcRules))
	seenID := make(map[string]bool)
	nameMap := make(map[string][]string)
	idSet := make(map[string]bool)
	for _, r := range srcRules {
		if r == nil || seenID[r.ID] {
			continue
		}
		seenID[r.ID] = true
		idSet[r.ID] = true
		dedup = append(dedup, r)
		if !containsString(nameMap[r.Name], r.ID) {
			nameMap[r.Name] = append(nameMap[r.Name], r.ID)
		}
	}
	sortedIDs := make([]string, 0, len(idSet))
	for id := range idSet {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	sortedNames := make([]string, 0, len(nameMap))
	for name := range nameMap {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)

	sensitiveIDs := map[string]bool{}
	for _, r := range dedup {
		if r.Sensitive {
			sensitiveIDs[r.ID] = true
		}
	}
	b := &Backend{
		cfg:            cfg,
		sensitiveIDs:   sensitiveIDs,
		sessionID:      "s-" + newRequestID()[:12],
		rulesDedup:     dedup,
		ruleIDs:        idSet,
		nameToRuleIDs:  nameMap,
		sortedRuleIDs:  sortedIDs,
		sortedRuleName: sortedNames,
		idem:           make(map[string]idemEntry),
		sem:            make(chan struct{}, maxConcurrentTools),
		parseSem:       make(chan struct{}, maxConcurrentParses),
		rateTokens:     600,
		rateLast:       time.Now(),
		lastDeny:       make(map[string]time.Time),
	}
	if cfg.Target != "" {
		t := normalizeTarget(cfg.Target)
		if t == "" {
			return nil, errors.New("mcp: --target 不是合法域名")
		}
		b.boundTarget, b.boundSource = t, "config"
	}
	return b, nil
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func (b *Backend) scopeAllowed(scope string) bool {
	return b.cfg.Scopes.HasScope(scope)
}

// acquire 工具调用并发+速率门禁（D-15）：并发超限等待 ctx，速率超限拒绝。
func (b *Backend) acquire(ctx context.Context) (func(), *toolError) {
	b.rateMu.Lock()
	now := time.Now()
	b.rateTokens += now.Sub(b.rateLast).Seconds() * 100 // 100/s 补充
	if b.rateTokens > 600 {
		b.rateTokens = 600
	}
	b.rateLast = now
	if b.rateTokens < 1 {
		b.rateMu.Unlock()
		return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, nil)
	}
	b.rateTokens--
	b.rateMu.Unlock()
	select {
	case b.sem <- struct{}{}:
		return func() { <-b.sem }, nil
	case <-ctx.Done():
		return nil, mapQueryStoreError(ctx, int(b.cfg.QueryTimeout.Milliseconds()), ctx.Err())
	}
}

// auditAvailable 副作用前审计预检（D-09）。
func (b *Backend) auditAvailable() *toolError {
	if b.cfg.Audit == nil {
		return newAuditToolError(newAuditError("open", errors.New("audit sink is not configured")))
	}
	if av, ok := b.cfg.Audit.(interface{ Available() error }); ok {
		if err := av.Available(); err != nil {
			return newAuditToolError(err)
		}
	}
	return nil
}

// writeDenyAudit 权限拒绝审计（D-08，限流 1 次/秒/工具，best-effort）。
func (b *Backend) writeDenyAudit(ctx context.Context, tool, scope string) {
	if b.cfg.Audit == nil {
		return
	}
	b.denyMu.Lock()
	if time.Since(b.lastDeny[tool]) < time.Second {
		b.denyMu.Unlock()
		return
	}
	b.lastDeny[tool] = time.Now()
	b.denyMu.Unlock()
	rec := auditRecord{
		Ts: formatTime(time.Now()), RequestID: newRequestID(), Tool: tool,
		GrantedScope: scope, Decision: "deny", FieldsReturned: []string{},
		ErrorCode: "PERMISSION_DENIED",
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	actx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if cs, ok := b.cfg.Audit.(interface {
		AppendAndSyncContext(context.Context, []byte) error
	}); ok {
		_ = cs.AppendAndSyncContext(actx, line)
	} else {
		_ = b.cfg.Audit.AppendAndSync(line)
	}
}

// projectInputPath 默认只返回 basename（D-07 最小披露）；raw 诊断开启时全路径。
func projectInputPath(p string, full bool) string {
	if full || p == "" {
		return p
	}
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 && i+1 < len(p) {
		return p[i+1:]
	}
	return p
}

// sanitizeConfigSnapshot 默认只保留已知安全键（D-07）；raw 时原样。
func sanitizeConfigSnapshot(snap string, full bool) string {
	if full || snap == "" {
		return snap
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(snap), &m); err != nil {
		return "{}"
	}
	allowed := map[string]bool{
		"min_confidence": true, "hide_tentative": true, "no_context": true,
		"context_width": true, "batch_size": true, "rule_count": true,
		"rule_ids": true, "rule_set_hash": true, "engine_version": true,
		"rule_set_version": true, "schema_version": true,
	}
	out := map[string]any{}
	for k, v := range m {
		if allowed[k] {
			out[k] = v
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func idsHash(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (b *Backend) writeDiag(reqID string, err error) {
	if err == nil {
		return
	}
	writeStderrDiag(b.cfg.Stderr, reqID, err)
}

func (b *Backend) timeoutDetails() map[string]any {
	return map[string]any{"timeout_ms": int(b.cfg.QueryTimeout.Milliseconds())}
}

func (b *Backend) permissionError(scope, howToEnable string) *toolError {
	return b.permissionErrorCtx(context.Background(), "", scope, howToEnable)
}

func (b *Backend) permissionErrorCtx(ctx context.Context, tool, scope, howToEnable string) *toolError {
	if tool != "" {
		b.writeDenyAudit(ctx, tool, scope)
	}
	d := map[string]any{"required_scope": scope}
	if howToEnable != "" {
		d["how_to_enable"] = howToEnable
	}
	return newToolError("PERMISSION_DENIED", d, nil)
}

// requireRawDiagnostics 检查统一诊断原文开关 include_fail_reason 的权限（raw:findings）。
func (b *Backend) requireRawDiagnostics(includeFailReason bool) *toolError {
	return b.requireRawDiagnosticsCtx(context.Background(), "", includeFailReason)
}

func (b *Backend) requireRawDiagnosticsCtx(ctx context.Context, tool string, includeFailReason bool) *toolError {
	if includeFailReason && !b.scopeAllowed(scopeRawFindings) {
		return b.permissionErrorCtx(ctx, tool, scopeRawFindings, "--allow-raw-values")
	}
	return nil
}

func (b *Backend) requireRawFindings(includeValues bool) *toolError {
	return b.requireRawFindingsCtx(context.Background(), "", includeValues)
}

func (b *Backend) requireRawFindingsCtx(ctx context.Context, tool string, includeValues bool) *toolError {
	if includeValues && !b.scopeAllowed(scopeRawFindings) {
		return b.permissionErrorCtx(ctx, tool, scopeRawFindings, "--allow-raw-values")
	}
	return nil
}

func projectFailReason(raw string, included bool) *string {
	if !included {
		return nil
	}
	v := raw
	return &v
}

func projectWarnings(raw []string, included bool) []string {
	if !included {
		return summarizeWarnings(raw)
	}
	out := make([]string, 0, len(raw))
	out = append(out, raw...)
	return out
}

func (b *Backend) buildTaskSummaryItem(ts service.TaskSummary, includeFail bool) TaskSummaryItem {
	target := ts.Target
	if target == "" {
		target = unassignedTarget
	}
	return TaskSummaryItem{
		TaskID:             string(ts.ID),
		Name:               ts.Name,
		Target:             target,
		SessionID:          ts.SessionID,
		Status:             string(ts.Status),
		IsTerminal:         ts.Status.IsTerminal(),
		InputType:          string(ts.InputType),
		InputPath:          projectInputPath(ts.InputPath, includeFail),
		CreatedAt:          formatTime(ts.CreatedAt),
		StartedAt:          formatTimePtr(ts.StartedAt),
		FinishedAt:         formatTimePtr(ts.FinishedAt),
		TotalFindings:      ts.TotalFindings,
		TotalRawHits:       ts.TotalRawHits,
		TotalFiles:         ts.TotalFiles,
		ScannedFiles:       ts.ScannedFiles,
		EngineVersion:      ts.EngineVersion,
		RuleSetVersion:     ts.RuleSetVersion,
		FailReason:         projectFailReason(ts.FailReason, includeFail),
		FailReasonCategory: failReasonCategory(string(ts.Status), ts.FailReason, ts.Warnings),
		FailReasonIncluded: includeFail,
		Warnings:           projectWarnings(ts.Warnings, includeFail),
	}
}

type auditOpts struct {
	targetIDsHash string
	reqURLChars   int
}

// writeAuditBeforePlaintext 在返回原始明文之前写入放行审计并确认持久化
// （失败 fail-closed）。D-08：记录披露对象哈希与 req_url 字符数。
func (b *Backend) writeAuditBeforePlaintext(reqID, toolName, grantedScope, taskID, findingID, evidenceID string, fields []string, itemCount, contextChars int, contextTruncated bool) *toolError {
	return b.writeAuditCtx(context.Background(), reqID, toolName, grantedScope, taskID, findingID, evidenceID, fields, itemCount, contextChars, contextTruncated, auditOpts{})
}

func (b *Backend) writeAuditCtx(ctx context.Context, reqID, toolName, grantedScope, taskID, findingID, evidenceID string, fields []string, itemCount, contextChars int, contextTruncated bool, opts auditOpts) *toolError {
	if b.cfg.Audit == nil {
		return newAuditToolErrorWithTask(newAuditError("open", errors.New("audit sink is not configured")), taskID)
	}
	if fields == nil {
		fields = make([]string, 0)
	}
	rec := auditRecord{
		Ts:                   formatTime(time.Now()),
		RequestID:            reqID,
		Tool:                 toolName,
		GrantedScope:         grantedScope,
		Decision:             "allow",
		TargetTaskID:         taskID,
		TargetFindingID:      findingID,
		TargetEvidenceID:     evidenceID,
		FieldsReturned:       fields,
		ItemCount:            itemCount,
		ContextCharsReturned: contextChars,
		ContextTruncated:     contextTruncated,
		ErrorCode:            "",
		TargetIDsHash:        opts.targetIDsHash,
		ReqURLChars:          opts.reqURLChars,
	}
	bline, err := json.Marshal(rec)
	if err != nil {
		return newAuditToolErrorWithTask(newAuditError("write", err), taskID)
	}
	actx, cancel := context.WithTimeout(ctx, auditAppendTimeout)
	defer cancel()
	if cs, ok := b.cfg.Audit.(interface {
		AppendAndSyncContext(context.Context, []byte) error
	}); ok {
		err = cs.AppendAndSyncContext(actx, bline)
	} else {
		err = b.cfg.Audit.AppendAndSync(bline)
	}
	if err != nil {
		return newAuditToolErrorWithTask(err, taskID)
	}
	return nil
}

func toDomainTaskStatuses(xs []string) []domain.TaskStatus {
	out := make([]domain.TaskStatus, 0, len(xs))
	for _, s := range xs {
		out = append(out, domain.TaskStatus(s))
	}
	return out
}

func toDomainTiers(xs []string) []domain.Tier {
	out := make([]domain.Tier, 0, len(xs))
	for _, s := range xs {
		out = append(out, domain.Tier(s))
	}
	return out
}

func toDomainSeverities(xs []string) []domain.Severity {
	out := make([]domain.Severity, 0, len(xs))
	for _, s := range xs {
		out = append(out, domain.Severity(s))
	}
	return out
}

func toDomainFindingStatuses(xs []string) []domain.FindingStatus {
	out := make([]domain.FindingStatus, 0, len(xs))
	for _, s := range xs {
		out = append(out, domain.FindingStatus(s))
	}
	return out
}

func intPtrFromInt64(p *int64) *int {
	if p == nil {
		return nil
	}
	v := int(*p)
	return &v
}

func intPtr(v int) *int { return &v }

func sortedCopyStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// Analyze 提交本地路径/内联文本分析任务（§7.1、§7.2、§7.3、§10.3）。
func (b *Backend) Analyze(ctx context.Context, in AnalyzeInput) (*AnalyzeOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameAnalyze); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeAnalyzeInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawDiagnosticsCtx(ctx, "analyze", norm.IncludeFailReason); te != nil {
		return nil, te
	}
	if !b.scopeAllowed(scopeTaskOps) {
		return nil, b.permissionErrorCtx(ctx, "analyze", scopeTaskOps, "")
	}
	// D-09：副作用前预检审计可用性（include_fail_reason 时）。
	if norm.IncludeFailReason {
		if te := b.auditAvailable(); te != nil {
			return nil, te
		}
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	// 路径词法与预判检查（白名单外直接 PATH_FORBIDDEN，不触盘）。
	cleanPaths := make([]string, 0)
	if len(norm.Paths) > 0 {
		if b.cfg.PathChecker == nil {
			return nil, newToolError("PATH_FORBIDDEN", map[string]any{
				"path_index": 0, "reason": "outside_allowed_roots",
				"allowed_roots": []string{},
				"how_to_enable": "在 MCP 客户端配置 args 中添加 --allow-read-root <盘符绝对路径的真实目录>（可重复），或设置环境变量 CORMORANT_ALLOW_READ_ROOTS（多个目录以系统路径分隔符分隔），重启 MCP 后 paths 须落在 allowed_roots 内；纯内联 inputs 不需要白名单",
			}, nil)
		}
		var perr *toolError
		cleanPaths, perr = b.cfg.PathChecker.CheckPaths(norm.Paths)
		if perr != nil {
			return nil, perr
		}
		if cleanPaths == nil {
			cleanPaths = make([]string, 0)
		}
	}

	// 多目标归属：显式声明/连接绑定/自动推断，未声明进 unassigned 暂存。
	explicitTarget := ""
	if in.Target != nil {
		explicitTarget = *in.Target
	}
	scanTarget, scanTargetSource, tte := b.resolveScanTarget(explicitTarget, cleanPaths, norm.Inputs)
	if tte != nil {
		return nil, tte
	}

	// D-15：幂等预检在内联解析之前——重复大 HAR 不再重复付出解析成本。
	var dedup bool
	taskID := domain.TaskID("")
	inputsRegistered := 0
	if norm.ClientRequestID != "" {
		tid, reused, idemTE := b.resolveIdempotency(ctx, reqID, norm, cleanPaths, nil)
		if idemTE != nil {
			return nil, idemTE
		}
		if reused {
			taskID = tid
			dedup = true
		}
	}

	// 内联预解析（解析并发受限；失败回滚幂等占位，不产生孤儿任务）。
	specs := make([]service.InputSpec, 0)
	var initialWarnings []string
	if !dedup {
		select {
		case b.parseSem <- struct{}{}:
		case <-ctx.Done():
			b.rollbackIdemReservation(norm.ClientRequestID)
			return nil, mapQueryStoreError(ctx, int(b.cfg.QueryTimeout.Milliseconds()), ctx.Err())
		}
		var pte *toolError
		specs, initialWarnings, pte = prepareInlineInputs(ctx, norm.Inputs, len(cleanPaths) > 0)
		<-b.parseSem
		if pte != nil {
			b.rollbackIdemReservation(norm.ClientRequestID)
			return nil, pte
		}
		if specs == nil {
			specs = make([]service.InputSpec, 0)
		}
		inputsRegistered = len(specs)
	}

	if !dedup {
		// D-12：runningMu 串行化「计数+占位+创建+启动」，并发 analyze 不能同时
		// 通过上限检查；reserved 计入本进程已占位未落 DB 的名额。
		b.runningMu.Lock()
		runningLocked := true
		reservedHeld := false
		defer func() {
			if runningLocked {
				if reservedHeld {
					b.reserved--
				}
				b.runningMu.Unlock()
			} else if reservedHeld {
				b.runningMu.Lock()
				b.reserved--
				b.runningMu.Unlock()
			}
		}()
		rows, err := b.cfg.Service.ListTasks(queryCtx, domain.TaskFilter{
			Statuses: []domain.TaskStatus{domain.TaskStatusPending, domain.TaskStatusRunning},
			Limit:    b.cfg.MaxRunning,
		})
		if err != nil {
			b.rollbackIdemReservation(norm.ClientRequestID)
			return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		if len(rows)+b.reserved >= b.cfg.MaxRunning {
			cur := len(rows) + b.reserved
			b.rollbackIdemReservation(norm.ClientRequestID)
			return nil, newToolError("TOO_MANY_RUNNING_TASKS", map[string]any{
				"max_running": b.cfg.MaxRunning, "current_running": cur,
			}, nil)
		}
		b.reserved++
		reservedHeld = true

		name := norm.Name
		if strings.TrimSpace(name) == "" {
			name = fmt.Sprintf("mcp-analyze-%s", time.Now().UTC().Format("20060102-150405"))
		}
		dto, err := b.cfg.Service.CreateTask(queryCtx, service.CreateTaskRequest{
			Name:            name,
			Target:          scanTarget,
			SessionID:       b.sessionID,
			InputPaths:      cleanPaths,
			InitialWarnings: initialWarnings,
		})
		if err != nil {
			b.rollbackIdemReservation(norm.ClientRequestID)
			return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
		taskID = dto.ID

		if len(specs) > 0 {
			if _, err := b.cfg.Service.AddInputs(queryCtx, taskID, specs); err != nil {
				b.rollbackIdemReservation(norm.ClientRequestID)
				_ = b.cfg.Service.Cancel(context.Background(), taskID, "analyze submission failed")
				if isContextTimeout(queryCtx, err) {
					te := mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
					te.Details["task_id"] = string(taskID)
					return nil, te
				}
				if errors.Is(err, domain.ErrInvalidArgument) || errors.Is(err, domain.ErrInvalidTransition) {
					return nil, newToolError("INVALID_ARGUMENT", map[string]any{"field": "inputs", "reason": "range", "task_id": string(taskID)}, err)
				}
				return nil, newToolError("INVALID_INPUT_CONTENT", map[string]any{"input_index": 0, "reason_code": "no_analyzable_content", "task_id": string(taskID)}, err)
			}
		}

		// 最终路径 reparse/白名单复查紧邻 StartScan 前执行（缩小 TOCTOU 窗口，#19 契约）。
		if len(cleanPaths) > 0 && b.cfg.PathChecker != nil {
			if rerr := b.cfg.PathChecker.RecheckFinalPaths(cleanPaths); rerr != nil {
				b.rollbackIdemReservation(norm.ClientRequestID)
				_ = b.cfg.Service.Cancel(context.Background(), taskID, "analyze submission failed")
				return nil, rerr
			}
		}

		if err := b.cfg.Service.StartScan(queryCtx, taskID); err != nil {
			b.rollbackIdemReservation(norm.ClientRequestID)
			_ = b.cfg.Service.Cancel(context.Background(), taskID, "analyze submission failed")
			if errors.Is(err, service.ErrAlreadyRunning) {
				return nil, newToolError("TASK_ALREADY_RUNNING", map[string]any{"task_id": string(taskID)}, err)
			}
			if isContextTimeout(queryCtx, err) {
				te := mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
				te.Details["task_id"] = string(taskID)
				return nil, te
			}
			if errors.Is(err, domain.ErrInvalidArgument) || errors.Is(err, domain.ErrInvalidTransition) {
				return nil, newToolError("INVALID_ARGUMENT", map[string]any{"field": "paths", "reason": "range", "task_id": string(taskID)}, err)
			}
			return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000, "task_id": string(taskID)}, err)
		}
		b.commitIdemReservation(norm.ClientRequestID, taskID)
		runningLocked = false
		b.runningMu.Unlock()
	}

	waitTimedOut := false
	if norm.Wait {
		waitCtx, wCancel := context.WithTimeout(ctx, time.Duration(norm.WaitTimeoutMS)*time.Millisecond)
		wErr := b.cfg.Service.Wait(waitCtx, taskID)
		wCancel()
		switch {
		case wErr == nil:
		case errors.Is(wErr, context.DeadlineExceeded), errors.Is(wErr, service.ErrTaskNotFinished):
			waitTimedOut = true
		case ctx.Err() != nil:
			return nil, mapQueryStoreError(ctx, int(b.cfg.QueryTimeout.Milliseconds()), ctx.Err())
		default:
			// 任务失败等终态错误不吞：继续查详情返回真实状态（D-13）。
		}
	}

	// D-13：等待后新建查询上下文，不复用入口已过期的 queryCtx。
	freshCtx, freshCancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	detail, err := b.cfg.Service.GetTask(freshCtx, taskID)
	freshCancel()
	if err != nil {
		return nil, mapQueryStoreError(freshCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}

	if norm.IncludeFailReason && (detail.FailReason != "" || len(detail.Warnings) > 0) {
		fields := make([]string, 0, 2)
		if detail.FailReason != "" {
			fields = append(fields, "fail_reason")
		}
		if len(detail.Warnings) > 0 {
			fields = append(fields, "warnings")
		}
		if ate := b.writeAuditCtx(ctx, reqID, "analyze", scopeRawFindings, string(taskID), "", "", fields, 1, 0, false, auditOpts{}); ate != nil {
			return nil, ate
		}
	}

	isTerminal := detail.Status.IsTerminal()
	return &AnalyzeOutput{
		TaskID:             string(detail.ID),
		Name:               detail.Name,
		Status:             string(detail.Status),
		InputType:          string(detail.InputType),
		CreatedAt:          formatTime(detail.CreatedAt),
		StartedAt:          formatTimePtr(detail.StartedAt),
		FinishedAt:         formatTimePtr(detail.FinishedAt),
		IsTerminal:         isTerminal,
		ResultsFinal:       isTerminal,
		TotalFiles:         detail.TotalFiles,
		ScannedFiles:       detail.ScannedFiles,
		TotalFindings:      detail.TotalFindings,
		InputsRegistered:   inputsRegistered,
		Deduplicated:       dedup,
		WaitTimedOut:       waitTimedOut,
		FailReason:         projectFailReason(detail.FailReason, norm.IncludeFailReason),
		FailReasonCategory: failReasonCategory(string(detail.Status), detail.FailReason, detail.Warnings),
		FailReasonIncluded: norm.IncludeFailReason,
		Warnings:           projectWarnings(detail.Warnings, norm.IncludeFailReason),
		ScopeLevel:         "metadata",
		Target:             scanTarget,
		BindingSource:      scanTargetSource,
	}, nil
}

type idemKeyEntry struct {
	taskID string
	reused bool
}

// resolveIdempotency 处理幂等键的查询、并发占位与同键并发等待。
func (b *Backend) resolveIdempotency(ctx context.Context, reqID string, norm normalizedAnalyze, cleanPaths []string, specs []service.InputSpec) (domain.TaskID, bool, *toolError) {
	// 规范化业务扫描参数（排除 wait/wait_timeout_ms/include_fail_reason）。
	sortedPaths := sortedCopyStrings(cleanPaths)
	for i := range sortedPaths {
		sortedPaths[i] = strings.ToLower(sortedPaths[i])
	}
	canonInputs := append([]InlineInput(nil), norm.Inputs...)
	sort.Slice(canonInputs, func(i, j int) bool {
		if canonInputs[i].Path != canonInputs[j].Path {
			return canonInputs[i].Path < canonInputs[j].Path
		}
		return canonInputs[i].Text < canonInputs[j].Text
	})
	canon := struct {
		Name   string
		Paths  []string
		Inputs []InlineInput
	}{
		Name:   norm.Name,
		Paths:  sortedPaths,
		Inputs: canonInputs,
	}
	hash := computeFilterHash(canon)

	for {
		b.idemMu.Lock()
		// 清理过期（24h）条目并控制上限 10,000（简单 FIFO 淘汰最旧）。
		now := time.Now()
		for k, e := range b.idem {
			if !e.creating && now.Sub(e.createdAt) > 24*time.Hour {
				delete(b.idem, k)
			}
			// D-12：creating 占位 TTL 回收，创建者挂死不再永久毒化幂等键。
			if e.creating && now.Sub(e.createdAt) > idemCreatingTTL {
				if e.done != nil {
					close(e.done)
				}
				delete(b.idem, k)
			}
		}
		if len(b.idem) >= idemMaxEntries {
			if _, exists := b.idem[norm.ClientRequestID]; !exists {
				var oldestKey string
				var oldest time.Time
				for k, e := range b.idem {
					if !e.creating && (oldestKey == "" || e.createdAt.Before(oldest)) {
						oldestKey = k
						oldest = e.createdAt
					}
				}
				if oldestKey != "" {
					delete(b.idem, oldestKey)
				} else {
					// D-12：全为 creating 时拒绝新占位，不再无界插入。
					b.idemMu.Unlock()
					return "", false, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, nil)
				}
			}
		}

		if e, ok := b.idem[norm.ClientRequestID]; ok {
			if e.creating {
				ch := e.done
				b.idemMu.Unlock()
				select {
				case <-ch:
					continue
				case <-ctx.Done():
					return "", false, mapQueryStoreError(ctx, int(b.cfg.QueryTimeout.Milliseconds()), ctx.Err())
				}
			}
			b.idemMu.Unlock()
			if e.paramsHash != hash {
				// D-21：不回真实 original_task_id（枚举辅助）。
				return "", false, newToolError("IDEMPOTENCY_CONFLICT", map[string]any{
					"client_request_id": norm.ClientRequestID,
				}, nil)
			}
			return domain.TaskID(e.taskID), true, nil
		}

		// 占位防止并发同键同时建任务。
		b.idem[norm.ClientRequestID] = idemEntry{
			paramsHash: hash,
			createdAt:  now,
			creating:   true,
			done:       make(chan struct{}),
		}
		b.idemMu.Unlock()
		return "", false, nil
	}
}

func (b *Backend) commitIdemReservation(key string, taskID domain.TaskID) {
	if key == "" {
		return
	}
	b.idemMu.Lock()
	defer b.idemMu.Unlock()
	e, ok := b.idem[key]
	if ok && e.creating {
		e.taskID = string(taskID)
		e.creating = false
		if e.done != nil {
			close(e.done)
			e.done = nil
		}
		b.idem[key] = e
	}
}

func (b *Backend) rollbackIdemReservation(key string) {
	if key == "" {
		return
	}
	b.idemMu.Lock()
	defer b.idemMu.Unlock()
	e, ok := b.idem[key]
	if ok && e.creating {
		if e.done != nil {
			close(e.done)
		}
		delete(b.idem, key)
	}
}

// GetTaskStatus 查询单个任务状态与进度（按 include_fail_reason 投影诊断字段）。
func (b *Backend) GetTaskStatus(ctx context.Context, in GetTaskStatusInput) (*GetTaskStatusOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameGetTaskStatus); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeGetTaskStatusInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawDiagnosticsCtx(ctx, "get_task_status", norm.IncludeFailReason); te != nil {
		return nil, te
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	detail, err := b.cfg.Service.GetTask(queryCtx, domain.TaskID(norm.TaskID))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, newToolError("TASK_NOT_FOUND", map[string]any{"task_id": norm.TaskID}, err)
		}
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}

	if norm.IncludeFailReason && (detail.FailReason != "" || len(detail.Warnings) > 0) {
		fields := make([]string, 0, 2)
		if detail.FailReason != "" {
			fields = append(fields, "fail_reason")
		}
		if len(detail.Warnings) > 0 {
			fields = append(fields, "warnings")
		}
		if ate := b.writeAuditCtx(ctx, reqID, "get_task_status", scopeRawFindings, string(detail.ID), "", "", fields, 1, 0, false, auditOpts{}); ate != nil {
			return nil, ate
		}
	}

	progStatus := string(detail.Progress.Status)
	if progStatus == "" {
		progStatus = string(detail.Status)
	}
	isTerm := detail.Status.IsTerminal()
	return &GetTaskStatusOutput{
		TaskID:             string(detail.ID),
		Name:               detail.Name,
		Status:             string(detail.Status),
		IsTerminal:         isTerm,
		ResultsFinal:       isTerm,
		InputType:          string(detail.InputType),
		InputPath:          projectInputPath(detail.InputPath, norm.IncludeFailReason),
		CreatedAt:          formatTime(detail.CreatedAt),
		StartedAt:          formatTimePtr(detail.StartedAt),
		FinishedAt:         formatTimePtr(detail.FinishedAt),
		TotalFindings:      detail.TotalFindings,
		TotalRawHits:       detail.TotalRawHits,
		TotalFiles:         detail.TotalFiles,
		ScannedFiles:       detail.ScannedFiles,
		EngineVersion:      detail.EngineVersion,
		RuleSetVersion:     detail.RuleSetVersion,
		FailReason:         projectFailReason(detail.FailReason, norm.IncludeFailReason),
		FailReasonCategory: failReasonCategory(string(detail.Status), detail.FailReason, detail.Warnings),
		FailReasonIncluded: norm.IncludeFailReason,
		Warnings:           projectWarnings(detail.Warnings, norm.IncludeFailReason),
		Progress: ProgressItem{
			TotalInputs: detail.Progress.TotalInputs,
			Processed:   detail.Progress.Processed,
			Status:      progStatus,
			Findings:    detail.Progress.Findings,
			RawHits:     detail.Progress.RawHits,
		},
		ConfigSnapshot: sanitizeConfigSnapshot(detail.ConfigSnapshot, norm.IncludeFailReason),
		SchemaVersion:  detail.SchemaVersion,
	}, nil
}

// CancelTask 按 §9.3 取消竞态协议取消任务并确认终态。
func (b *Backend) CancelTask(ctx context.Context, in CancelTaskInput) (*CancelTaskOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameCancelTask); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeCancelTaskInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawDiagnosticsCtx(ctx, "cancel_task", norm.IncludeFailReason); te != nil {
		return nil, te
	}
	if !b.scopeAllowed(scopeTaskOps) {
		return nil, b.permissionErrorCtx(ctx, "cancel_task", scopeTaskOps, "")
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	taskID := domain.TaskID(norm.TaskID)
	prev, err := b.cfg.Service.GetTask(queryCtx, taskID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, newToolError("TASK_NOT_FOUND", map[string]any{"task_id": norm.TaskID}, err)
		}
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	previousStatus := string(prev.Status)
	alreadyCancelled := prev.Status == domain.TaskStatusCancelled

	cancelCtx, cCancel := context.WithTimeout(ctx, 10*time.Second)
	err = b.cfg.Service.Cancel(cancelCtx, taskID, norm.Reason)
	cCancel()
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, newToolError("TASK_NOT_FOUND", map[string]any{"task_id": norm.TaskID}, err)
		}
		if errors.Is(err, domain.ErrInvalidTransition) {
			curStatus := previousStatus
			curTerm := prev.Status.IsTerminal()
			if cur, gErr := b.cfg.Service.GetTask(queryCtx, taskID); gErr == nil && cur != nil {
				curStatus = string(cur.Status)
				curTerm = cur.Status.IsTerminal()
			}
			return nil, newToolError("TASK_NOT_CANCELLABLE", map[string]any{
				"task_id":         norm.TaskID,
				"previous_status": previousStatus,
				"current_status":  curStatus,
				"is_terminal":     curTerm,
			}, err)
		}
		// 取消返回非预期错误（如超时抖动）：先探明真实状态，已 cancelled 则按已接受成功处理。
		probeCtx, pCancel := context.WithTimeout(ctx, 2*time.Second) // D-14：尊重客户端取消
		probe, pErr := b.cfg.Service.GetTask(probeCtx, taskID)
		pCancel()
		if pErr == nil && probe != nil && probe.Status == domain.TaskStatusCancelled {
			// 视为已接受成功，继续下方确认流程。
		} else {
			return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, err)
		}
	}

	workerFinished := false
	if norm.WaitTimeoutMS > 0 {
		waitCtx, wCancel := context.WithTimeout(ctx, time.Duration(norm.WaitTimeoutMS)*time.Millisecond) // D-14
		wErr := b.cfg.Service.Wait(waitCtx, taskID)
		wCancel()
		if wErr == nil {
			workerFinished = true
		} else if errors.Is(wErr, context.DeadlineExceeded) {
			workerFinished = false
		} else {
			if cur, gErr := b.cfg.Service.GetTask(queryCtx, taskID); gErr == nil && cur != nil && cur.Status.IsTerminal() {
				workerFinished = true
			}
		}
	}

	// D-13：等待后新建查询上下文。
	freshCtx, freshCancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	finalDetail, gErr := b.cfg.Service.GetTask(freshCtx, taskID)
	freshCancel()
	if gErr != nil {
		return nil, mapQueryStoreError(freshCtx, int(b.cfg.QueryTimeout.Milliseconds()), gErr)
	}

	if norm.IncludeFailReason && finalDetail.FailReason != "" {
		if ate := b.writeAuditCtx(ctx, reqID, "cancel_task", scopeRawFindings, string(taskID), "", "", []string{"fail_reason"}, 1, 0, false, auditOpts{}); ate != nil {
			return nil, ate
		}
	}

	return &CancelTaskOutput{
		TaskID:             string(taskID),
		PreviousStatus:     previousStatus,
		Status:             string(finalDetail.Status),
		IsTerminal:         finalDetail.Status.IsTerminal(),
		CancelAccepted:     true,
		AlreadyCancelled:   alreadyCancelled,
		WorkerFinished:     workerFinished,
		FailReason:         projectFailReason(finalDetail.FailReason, norm.IncludeFailReason),
		FailReasonCategory: failReasonCategory(string(finalDetail.Status), finalDetail.FailReason, finalDetail.Warnings),
		FailReasonIncluded: norm.IncludeFailReason,
		FinishedAt:         formatTimePtr(finalDetail.FinishedAt),
	}, nil
}

// ListTasks 按递减预算 Limit=rem+1 拉取并用内存 keyset 游标分页。
func (b *Backend) ListTasks(ctx context.Context, in ListTasksInput) (*ListTasksOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameListTasks); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeListTasksInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawDiagnosticsCtx(ctx, "list_tasks", norm.IncludeFailReason); te != nil {
		return nil, te
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	queryTarget := b.effectiveQueryTarget(in.Target)
	filterCanon := struct {
		Statuses          []string
		IncludeFailReason bool
		Target            string
	}{
		Statuses:          sortedCopyStrings(norm.Statuses),
		IncludeFailReason: norm.IncludeFailReason,
		Target:            queryTarget,
	}
	hash := computeFilterHash(filterCanon)
	// D-10：先解码校验游标再查询，无效游标不付出全量查询成本。
	var cursorT time.Time
	var cursorID string
	hasCursor := norm.Cursor != ""
	if hasCursor {
		var cte *toolError
		cursorT, cursorID, cte = decodeCursor(norm.Cursor, "list_tasks", hash)
		if cte != nil {
			return nil, cte
		}
	}

	maxRows := b.cfg.MaxQueryRows
	rem := maxRows
	buf := make([]service.TaskSummary, 0)
	fetchCap := rem + 1
	rows, err := b.cfg.Service.ListTasks(queryCtx, domain.TaskFilter{
		Statuses: toDomainTaskStatuses(norm.Statuses),
		Target:   queryTarget,
		Limit:    fetchCap,
	})
	if err != nil {
		if isContextTimeout(queryCtx, err) {
			return nil, newToolError("QUERY_TIMEOUT", b.timeoutDetails(), err)
		}
		return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, err)
	}
	if len(rows) > rem {
		return nil, newToolError("RESULT_SET_TOO_LARGE", map[string]any{
			"max_query_rows": maxRows, "scope_hint": "narrow_filters",
		}, nil)
	}
	buf = append(buf, rows...)
	rem -= len(rows)

	sort.Slice(buf, func(i, j int) bool {
		if buf[i].CreatedAt.Equal(buf[j].CreatedAt) {
			return string(buf[i].ID) > string(buf[j].ID)
		}
		return buf[i].CreatedAt.After(buf[j].CreatedAt)
	})

	startIdx := 0
	if hasCursor {
		startIdx = keysetStartIndexTasks(buf, cursorT, cursorID)
	}
	if startIdx > len(buf) {
		startIdx = len(buf)
	}
	endIdx := min(startIdx+norm.Limit, len(buf))
	page := buf[startIdx:endIdx]
	// D-10 分页字节预算：超限截断本页（has_more 续读），单条超限明确报错。
	{
		used := 0
		cut := len(page)
		for i, ts := range page {
			sz := len(ts.Name) + len(ts.InputPath) + len(ts.FailReason) + 256
			for _, w := range ts.Warnings {
				sz += len(w)
			}
			if used+sz > maxPageBytes {
				if i == 0 {
					return nil, newToolError("RESULT_SET_TOO_LARGE", map[string]any{
						"max_query_rows": maxRows, "scope_hint": "narrow_filters",
					}, nil)
				}
				cut = i
				break
			}
			used += sz
		}
		page = page[:cut]
		endIdx = startIdx + cut
	}
	hasMore := endIdx < len(buf)

	var nextCursor *string
	if hasMore && len(page) > 0 {
		last := page[len(page)-1]
		cs := encodeCursor("list_tasks", hash, last.CreatedAt, string(last.ID))
		nextCursor = &cs
	}

	items := make([]TaskSummaryItem, 0, len(page))
	fieldsSet := map[string]bool{}
	for _, ts := range page {
		items = append(items, b.buildTaskSummaryItem(ts, norm.IncludeFailReason))
		if norm.IncludeFailReason {
			if ts.FailReason != "" {
				fieldsSet["fail_reason"] = true
			}
			if len(ts.Warnings) > 0 {
				fieldsSet["warnings"] = true
			}
		}
	}
	if norm.IncludeFailReason {
		fields := make([]string, 0, 2)
		if fieldsSet["fail_reason"] {
			fields = append(fields, "fail_reason")
		}
		if fieldsSet["warnings"] {
			fields = append(fields, "warnings")
		}
		taskIDs := make([]string, 0, len(page))
		for _, ts := range page {
			taskIDs = append(taskIDs, string(ts.ID))
		}
		if ate := b.writeAuditCtx(ctx, reqID, "list_tasks", scopeRawFindings, "", "", "", fields, len(page), 0, false, auditOpts{targetIDsHash: idsHash(taskIDs)}); ate != nil {
			return nil, ate
		}
	}

	return &ListTasksOutput{
		Items:              items,
		FailReasonIncluded: norm.IncludeFailReason,
		Returned:           len(items),
		TotalMatching:      len(buf),
		TotalMatchingExact: false, // D-11：无快照事务，总数可随并发写入漂移，不冒充精确
		HasMore:            hasMore,
		NextCursor:         nextCursor,
	}, nil
}

// buildEffectiveRuleIDs 校验 rule_ids/categories 并计算有效 SQL RuleIDs（交集规则）。
// 返回 (ruleIDs, isEmptyIntersection, toolError)；isEmptyIntersection 为 true 表示合法过滤但交集为空。
func (b *Backend) buildEffectiveRuleIDs(ruleIDsIn, catsIn []string) ([]string, bool, *toolError) {
	if len(ruleIDsIn) > 0 {
		unknown := make([]string, 0)
		for _, id := range ruleIDsIn {
			if !b.ruleIDs[id] {
				unknown = append(unknown, id)
			}
		}
		if len(unknown) > 0 {
			return nil, false, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "rule_ids", "reason": "range", "allowed_values": b.sortedRuleIDs,
			}, nil)
		}
	}
	catIDsMap := make(map[string]bool)
	if len(catsIn) > 0 {
		unknownCats := make([]string, 0)
		for _, name := range catsIn {
			ids, ok := b.nameToRuleIDs[name]
			if !ok {
				unknownCats = append(unknownCats, name)
				continue
			}
			for _, id := range ids {
				catIDsMap[id] = true
			}
		}
		if len(unknownCats) > 0 {
			return nil, false, newToolError("INVALID_ARGUMENT", map[string]any{
				"field": "categories", "reason": "unknown_category",
				"allowed_values": b.sortedRuleName,
			}, nil)
		}
	}

	ruleSet := make(map[string]bool)
	switch {
	case len(ruleIDsIn) > 0 && len(catsIn) > 0:
		for _, id := range ruleIDsIn {
			if catIDsMap[id] {
				ruleSet[id] = true
			}
		}
		if len(ruleSet) == 0 {
			return nil, true, nil
		}
	case len(ruleIDsIn) > 0:
		for _, id := range ruleIDsIn {
			ruleSet[id] = true
		}
	case len(catsIn) > 0:
		for id := range catIDsMap {
			ruleSet[id] = true
		}
	default:
		return nil, false, nil
	}
	out := make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, false, nil
}

// buildFindingItem 投影一条 finding。非敏感规则（sensitive=false，如
// js_api_endpoint）value/meta 默认可见（URL 秘密参数打码），不依赖
// --allow-raw-values；敏感规则仍须 include_values=true 且已授权 raw。
func (b *Backend) buildFindingItem(d service.FindingDTO, includeValues bool) FindingItem {
	var valPtr *string
	var metaMap map[string]any
	sensitive := b.sensitiveIDs[d.RuleID]
	if !sensitive || includeValues {
		v := d.Value
		if !sensitive && !includeValues {
			v = report.MaskValue(d.RuleID, v)
		}
		valPtr = &v
		metaMap = engine.TypedMeta(d.Meta)
		if metaMap == nil {
			metaMap = map[string]any{}
		}
	}
	return FindingItem{
		FindingID:                 string(d.ID),
		TaskID:                    string(d.TaskID),
		FingerprintID:             string(d.FingerprintID),
		RuleID:                    d.RuleID,
		Category:                  d.Category,
		Tier:                      string(d.Tier),
		MatchConfidence:           d.MatchConfidence,
		Severity:                  string(d.Severity),
		ValidationStatus:          string(d.ValidationStatus),
		ExposureContext:           string(d.ExposureContext),
		Status:                    string(d.Status),
		Placeholder:               d.Placeholder,
		Tentative:                 d.Tentative,
		HitCount:                  d.HitCount,
		LocationsTruncated:        d.LocationsTruncated,
		CountUnknown:              d.CountUnknown,
		LocationsTruncatedUnknown: d.LocationsTruncatedUnknown,
		FoundAt:                   formatTime(d.FoundAt),
		Value:                     valPtr,
		Meta:                      metaMap,
		DedupKeys:                 []string{},
	}
}

// filterFindingsByQ 关键词过滤：匹配 rule_id/category；非敏感规则
// （如 js_api_endpoint）另匹配 value 与 meta，敏感规则的 value/meta
// 不参与，避免把过滤当秘密猜测 oracle。返回披露级别不变。
func (b *Backend) filterFindingsByQ(rows []service.FindingDTO, q string) []service.FindingDTO {
	needle := strings.ToLower(q)
	sensitive := map[string]bool{}
	for _, r := range b.rulesDedup {
		if r.Sensitive {
			sensitive[r.ID] = true
		}
	}
	out := rows[:0]
	for _, d := range rows {
		hit := strings.Contains(strings.ToLower(d.RuleID), needle) ||
			strings.Contains(strings.ToLower(d.Category), needle)
		if !hit && !sensitive[d.RuleID] {
			hit = strings.Contains(strings.ToLower(d.Value), needle)
			for k, v := range d.Meta {
				if hit {
					break
				}
				hit = strings.Contains(strings.ToLower(k), needle) ||
					strings.Contains(strings.ToLower(v), needle)
			}
		}
		if hit {
			out = append(out, d)
		}
	}
	return out
}

// ListFindings 多条件过滤、task_ids 存在性全量预检与递减预算 SQL Limit 分页。
func (b *Backend) ListFindings(ctx context.Context, in ListFindingsInput) (*ListFindingsOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameListFindings); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeListFindingsInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawFindingsCtx(ctx, "list_findings", norm.IncludeValues); te != nil {
		return nil, te
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	effRuleIDs, emptyIntersection, rte := b.buildEffectiveRuleIDs(norm.RuleIDs, norm.Categories)
	if rte != nil {
		return nil, rte
	}

	queryTarget := b.effectiveQueryTarget(in.Target)
	if in.Target == nil && (norm.TaskID != "" || len(norm.TaskIDs) > 0) {
		queryTarget = "" // 显式任务范围优先，不叠加目标作用域
	}
	includeRefs := in.IncludeReferences != nil && *in.IncludeReferences
	filterCanon := struct {
		TaskID            string
		TaskIDs           []string
		RuleIDs           []string
		EmptyIntersection bool
		Tiers             []string
		Severities        []string
		Statuses          []string
		MinConfidence     int
		Q                 string
		IncludeValues     bool
		Target            string
		IncludeReferences bool
	}{
		TaskID:            norm.TaskID,
		TaskIDs:           sortedCopyStrings(norm.TaskIDs),
		RuleIDs:           sortedCopyStrings(effRuleIDs),
		EmptyIntersection: emptyIntersection,
		Tiers:             sortedCopyStrings(norm.Tiers),
		Severities:        sortedCopyStrings(norm.Severities),
		Statuses:          sortedCopyStrings(norm.Statuses),
		MinConfidence:     norm.MinConfidence,
		Q:                 norm.Q,
		IncludeValues:     norm.IncludeValues,
		Target:            queryTarget,
		IncludeReferences: includeRefs,
	}
	hash := computeFilterHash(filterCanon)
	var cursorT time.Time
	var cursorID string
	hasCursor := norm.Cursor != ""
	if hasCursor {
		var cte *toolError
		cursorT, cursorID, cte = decodeCursor(norm.Cursor, "list_findings", hash)
		if cte != nil {
			return nil, cte
		}
	}

	// 任务存在性预检（收集全部缺失 task ID）。
	var subTaskIDs []string
	singleTaskOnly := false
	switch {
	case norm.TaskID != "":
		subTaskIDs = []string{norm.TaskID}
		singleTaskOnly = true
	case len(norm.TaskIDs) > 0:
		seen := map[string]bool{}
		for _, tid := range norm.TaskIDs {
			if !seen[tid] {
				seen[tid] = true
				subTaskIDs = append(subTaskIDs, tid)
			}
		}
	default:
		subTaskIDs = []string{""}
	}

	missingTaskIDs := make([]string, 0)
	if subTaskIDs[0] != "" {
		for _, tid := range subTaskIDs {
			_, err := b.cfg.Service.GetTask(queryCtx, domain.TaskID(tid))
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					missingTaskIDs = append(missingTaskIDs, tid)
					continue
				}
				if isContextTimeout(queryCtx, err) {
					return nil, newToolError("QUERY_TIMEOUT", b.timeoutDetails(), err)
				}
				return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, err)
			}
		}
		if len(missingTaskIDs) > 0 {
			if singleTaskOnly {
				return nil, newToolError("TASK_NOT_FOUND", map[string]any{"task_id": missingTaskIDs[0]}, nil)
			}
			return nil, newToolError("TASK_NOT_FOUND", map[string]any{"missing_task_ids": missingTaskIDs}, nil)
		}
	}

	maxRows := b.cfg.MaxQueryRows
	rem := maxRows
	buf := make([]service.FindingDTO, 0)

	if emptyIntersection {
		// 规则交集为空，无匹配记录，无需执行 SQL 子查询。
		rem = maxRows
	} else {
		for _, subTID := range subTaskIDs {
			if queryCtx.Err() != nil {
				return nil, newToolError("QUERY_TIMEOUT", b.timeoutDetails(), queryCtx.Err())
			}
			fetchCap := rem + 1
			rows, err := b.cfg.Service.ListFindings(queryCtx, domain.FindingFilter{
				TaskID:        domain.TaskID(subTID),
				Target:        queryTarget,
				RuleIDs:       append([]string(nil), effRuleIDs...),
				Tiers:         toDomainTiers(norm.Tiers),
				Severities:    toDomainSeverities(norm.Severities),
				Statuses:      toDomainFindingStatuses(norm.Statuses),
				MinConfidence: norm.MinConfidence,
				Limit:         fetchCap,
			})
			if err != nil {
				if isContextTimeout(queryCtx, err) {
					return nil, newToolError("QUERY_TIMEOUT", b.timeoutDetails(), err)
				}
				return nil, newToolError("SERVICE_UNAVAILABLE", map[string]any{"retry_after_ms": 1000}, err)
			}
			if len(rows) > rem {
				return nil, newToolError("RESULT_SET_TOO_LARGE", map[string]any{
					"max_query_rows": maxRows, "scope_hint": "narrow_filters",
				}, nil)
			}
			buf = append(buf, rows...)
			rem -= len(rows)
		}
	}

	if norm.Q != "" {
		buf = b.filterFindingsByQ(buf, norm.Q)
	}
	referencesHidden := 0
	if !includeRefs {
		kept := buf[:0]
		for _, d := range buf {
			if isReferenceFinding(d) {
				referencesHidden++
				continue
			}
			kept = append(kept, d)
		}
		buf = kept
	}

	sort.Slice(buf, func(i, j int) bool {
		if buf[i].FoundAt.Equal(buf[j].FoundAt) {
			return string(buf[i].ID) < string(buf[j].ID)
		}
		return buf[i].FoundAt.Before(buf[j].FoundAt)
	})

	startIdx := 0
	if hasCursor {
		startIdx = keysetStartIndexFindings(buf, cursorT, cursorID)
	}
	if startIdx > len(buf) {
		startIdx = len(buf)
	}
	endIdx := min(startIdx+norm.Limit, len(buf))
	page := buf[startIdx:endIdx]
	{
		used := 0
		cut := len(page)
		for i, d := range page {
			sz := 512
			if norm.IncludeValues {
				sz += len(d.Value) * 2
				for k, v := range d.Meta {
					sz += len(k) + len(v)*2
				}
			}
			if used+sz > maxPageBytes {
				if i == 0 {
					return nil, newToolError("RESULT_SET_TOO_LARGE", map[string]any{
						"max_query_rows": maxRows, "scope_hint": "narrow_filters",
					}, nil)
				}
				cut = i
				break
			}
			used += sz
		}
		page = page[:cut]
		endIdx = startIdx + cut
	}
	hasMore := endIdx < len(buf)

	var nextCursor *string
	if hasMore && len(page) > 0 {
		last := page[len(page)-1]
		cs := encodeCursor("list_findings", hash, last.FoundAt, string(last.ID))
		nextCursor = &cs
	}

	items := make([]FindingItem, 0, len(page))
	for _, d := range page {
		items = append(items, b.buildFindingItem(d, norm.IncludeValues))
	}
	if len(page) > 0 {
		ids := make([]domain.FindingID, 0, len(page))
		for _, d := range page {
			ids = append(ids, d.ID)
		}
		if ts, ok := b.cfg.Service.(targetServiceAPI); ok {
			if keyMap, kerr := ts.DedupKeysByFindings(queryCtx, ids); kerr == nil {
				for i, d := range page {
					if ks := keyMap[d.ID]; len(ks) > 0 {
						items[i].DedupKeys = ks
					}
				}
			}
		}
	}

	if norm.IncludeValues {
		fields := []string{}
		hasValue, hasMeta := false, false
		findingIDs := make([]string, 0, len(page))
		for _, d := range page {
			findingIDs = append(findingIDs, string(d.ID))
			if d.Value != "" {
				hasValue = true
			}
			if len(d.Meta) > 0 {
				hasMeta = true
			}
		}
		if hasValue {
			fields = append(fields, "value")
		}
		if hasMeta {
			fields = append(fields, "meta")
		}
		if ate := b.writeAuditCtx(ctx, reqID, "list_findings", scopeRawFindings, norm.TaskID, "", "", fields, len(items), 0, false, auditOpts{targetIDsHash: idsHash(findingIDs)}); ate != nil {
			return nil, ate
		}
	}

	return &ListFindingsOutput{
		Items:               items,
		Returned:            len(items),
		TotalMatching:       len(buf),
		TotalMatchingExact:  false, // D-11：无快照事务，不冒充精确
		HasMore:             hasMore,
		NextCursor:          nextCursor,
		ValueFieldsIncluded: norm.IncludeValues,
		ReferencesHidden:    referencesHidden,
	}, nil
}

// GetFinding 单查 Finding 并按 evidence_limit 返回按 ID 升序的轻量证据引用。
func (b *Backend) GetFinding(ctx context.Context, in GetFindingInput) (*GetFindingOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameGetFinding); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeGetFindingInput(in)
	if te != nil {
		return nil, te
	}
	if te := b.requireRawFindingsCtx(ctx, "get_finding", norm.IncludeValues); te != nil {
		return nil, te
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	if norm.TaskID != "" {
		if _, err := b.cfg.Service.GetTask(queryCtx, domain.TaskID(norm.TaskID)); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, newToolError("TASK_NOT_FOUND", map[string]any{"task_id": norm.TaskID}, err)
			}
			return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
		}
	}

	d, err := b.cfg.Service.GetFinding(queryCtx, domain.FindingID(norm.FindingID))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, newToolError("FINDING_NOT_FOUND", map[string]any{"finding_id": norm.FindingID}, err)
		}
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	if norm.TaskID != "" && string(d.TaskID) != norm.TaskID {
		return nil, newToolError("FINDING_NOT_FOUND", map[string]any{"finding_id": norm.FindingID}, nil)
	}

	evs, err := b.cfg.Service.ListEvidenceByFinding(queryCtx, d.ID)
	if err != nil {
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	// D-22：证据引用总量有界（引擎上限 20，异常数据截断计数不全量保留引用）。
	totalRefsAll := len(evs)
	if len(evs) > 1000 {
		evs = evs[:1000]
	}
	sort.Slice(evs, func(i, j int) bool { return string(evs[i].ID) < string(evs[j].ID) })

	n := min(norm.EvidenceLimit, len(evs))
	refs := make([]EvidenceRefItem, 0, n)
	for _, e := range evs[:n] {
		jsonPath := e.JSONPath
		if !norm.IncludeValues {
			jsonPath = "" // D-07：证据定位路径归 raw 披露
		}
		refs = append(refs, EvidenceRefItem{
			EvidenceID: string(e.ID),
			FindingID:  string(e.FindingID),
			TaskID:     string(e.TaskID),
			InputID:    string(e.InputID),
			Part:       string(e.Part),
			ReqMethod:  e.ReqMethod,
			RespStatus: e.RespStatus,
			MimeType:   e.MimeType,
			JSONPath:   jsonPath,
			Line:       e.Line,
			Column:     e.Column,
			ByteOffset: intPtrFromInt64(e.ByteOffset),
			EntryIndex: e.EntryIndex,
			FoundAt:    formatTime(e.FoundAt),
		})
	}
	totalRefs := totalRefsAll

	fi := b.buildFindingItem(*d, norm.IncludeValues)
	if ts, ok := b.cfg.Service.(targetServiceAPI); ok {
		if keyMap, kerr := ts.DedupKeysByFindings(queryCtx, []domain.FindingID{d.ID}); kerr == nil {
			if ks := keyMap[d.ID]; len(ks) > 0 {
				fi.DedupKeys = ks
			}
		}
	}
	detailItem := FindingDetailItem(fi)

	if norm.IncludeValues {
		fields := []string{}
		if d.Value != "" {
			fields = append(fields, "value")
		}
		if len(d.Meta) > 0 {
			fields = append(fields, "meta")
		}
		if ate := b.writeAuditCtx(ctx, reqID, "get_finding", scopeRawFindings, string(d.TaskID), string(d.ID), "", fields, 1, 0, false, auditOpts{}); ate != nil {
			return nil, ate
		}
	}

	return &GetFindingOutput{
		Finding:             detailItem,
		EvidenceRefs:        refs,
		EvidenceReturned:    len(refs),
		EvidenceTruncated:   totalRefs > len(refs),
		ValueFieldsIncluded: norm.IncludeValues,
	}, nil
}

// windowRunes 按 rune 计算窗口切片（D-22：流式扫描 rune 边界，不全量转 []rune）。
func windowRunes(s string, off, maxChars int) (part string, total, ret int, truncated, hasMore bool, nextOff *int, ok bool) {
	// 第一遍计数总 rune 数（不分配）。
	for range s {
		total++
	}
	if off < 0 || off > total {
		return "", total, 0, false, false, nil, false
	}
	end := min(off+maxChars, total)
	// 第二遍定位字节边界。
	startByte, endByte := len(s), len(s)
	idx := 0
	for i := range s {
		if idx == off {
			startByte = i
		}
		if idx == end {
			endByte = i
			break
		}
		idx++
	}
	if off == total {
		startByte = len(s)
	}
	if end == total {
		endByte = len(s)
	}
	part = s[startByte:endByte]
	ret = end - off
	truncated = ret < total
	hasMore = off+ret < total
	if hasMore {
		n := off + ret
		nextOff = &n
	}
	return part, total, ret, truncated, hasMore, nextOff, true
}

// GetEvidence 在 L2 raw:evidence 权限与审计落盘成功的前提下返回原始 context/req_url 窗口。
func (b *Backend) GetEvidence(ctx context.Context, in GetEvidenceInput) (*GetEvidenceOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameGetEvidence); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	reqID := newRequestID()
	norm, te := normalizeGetEvidenceInput(in)
	if te != nil {
		return nil, te
	}
	if !b.scopeAllowed(scopeRawEvidence) {
		return nil, b.permissionErrorCtx(ctx, "get_evidence", scopeRawEvidence, "--allow-raw-evidence")
	}
	queryCtx, cancel := context.WithTimeout(ctx, b.cfg.QueryTimeout)
	defer cancel()

	ev, err := b.cfg.Service.GetEvidence(queryCtx, domain.EvidenceID(norm.EvidenceID))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, newToolError("EVIDENCE_NOT_FOUND", map[string]any{"evidence_id": norm.EvidenceID}, err)
		}
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), err)
	}
	if norm.TaskID != "" && string(ev.TaskID) != norm.TaskID {
		return nil, newToolError("EVIDENCE_NOT_FOUND", map[string]any{"evidence_id": norm.EvidenceID}, nil)
	}
	if norm.ExpectedFindingID != "" && string(ev.FindingID) != norm.ExpectedFindingID {
		// D-21：不回 actual_finding_id。
		return nil, newToolError("EVIDENCE_FINDING_MISMATCH", map[string]any{
			"evidence_id": norm.EvidenceID,
		}, nil)
	}

	ctxPart, ctxTotal, ctxRet, ctxTrunc, ctxMore, ctxNext, ok := windowRunes(ev.Context, norm.Offset, norm.MaxChars)
	if !ok {
		return nil, newToolError("INVALID_ARGUMENT", map[string]any{"field": "offset", "reason": "out_of_range"}, nil)
	}
	uPart, uTotal, uRet, uTrunc, uMore, uNext, ok := windowRunes(ev.ReqURL, norm.ReqURLOffset, norm.MaxChars)
	if !ok {
		return nil, newToolError("INVALID_ARGUMENT", map[string]any{"field": "req_url_offset", "reason": "out_of_range"}, nil)
	}

	// D-22：ListInputs 失败明确报错，不以 InputID 冒充 input_path。
	inputPath := ""
	inPaths, lErr := b.cfg.Service.ListInputs(queryCtx, ev.TaskID)
	if lErr != nil {
		return nil, mapQueryStoreError(queryCtx, int(b.cfg.QueryTimeout.Milliseconds()), lErr)
	}
	for _, inDTO := range inPaths {
		if inDTO.ID == ev.InputID {
			inputPath = inDTO.Path
			break
		}
	}

	// 审计先于明文：未成功落盘审计绝不返回原始 context/req_url。
	evFields := []string{}
	if ctxRet > 0 {
		evFields = append(evFields, "context")
	}
	if uRet > 0 {
		evFields = append(evFields, "req_url")
	}
	if ate := b.writeAuditCtx(ctx, reqID, "get_evidence", scopeRawEvidence, string(ev.TaskID), string(ev.FindingID), string(ev.ID),
		evFields, 1, ctxRet+uRet, ctxTrunc || uTrunc, auditOpts{reqURLChars: uRet}); ate != nil {
		return nil, ate
	}

	return &GetEvidenceOutput{
		EvidenceID:           string(ev.ID),
		FindingID:            string(ev.FindingID),
		TaskID:               string(ev.TaskID),
		InputID:              string(ev.InputID),
		InputPath:            inputPath,
		SourceSHA256:         ev.SourceSHA256,
		Part:                 string(ev.Part),
		EntryIndex:           ev.EntryIndex,
		ReqMethod:            ev.ReqMethod,
		ReqURL:               uPart,
		ReqURLOffset:         norm.ReqURLOffset,
		ReqURLHasMore:        uMore,
		ReqURLNextOffset:     uNext,
		ReqURLTotalChars:     uTotal,
		ReqURLReturnedChars:  uRet,
		ReqURLTruncated:      uTrunc,
		RespStatus:           ev.RespStatus,
		MimeType:             ev.MimeType,
		JSONPath:             ev.JSONPath,
		Line:                 ev.Line,
		Column:               ev.Column,
		ByteOffset:           intPtrFromInt64(ev.ByteOffset),
		RuleID:               ev.RuleID,
		FoundAt:              formatTime(ev.FoundAt),
		Context:              ctxPart,
		ContextTotalChars:    ctxTotal,
		ContextOffset:        norm.Offset,
		ContextReturnedChars: ctxRet,
		ContextTruncated:     ctxTrunc,
		HasMore:              ctxMore,
		NextOffset:           ctxNext,
		ContentScopeNote:     "Context 为引擎按窗口生成的原始上下文片段（默认 ContextWidth 约 110 字符）而非整份原始响应体全文，且单 Finding 位置上限为 20 条；续读判断请分别只看 has_more 与 req_url_has_more。",
	}, nil
}

// ListRules 返回当前生效规则集（按规则 ID 去重保留首条）与适用范围说明。
func (b *Backend) ListRules(ctx context.Context, in ListRulesInput) (*ListRulesOutput, *toolError) {
	if te := b.requireToolTier(ctx, toolNameListRules); te != nil {
		return nil, te
	}
	release, ate := b.acquire(ctx)
	if ate != nil {
		return nil, ate
	}
	defer release()
	out := make([]RuleItem, 0, len(b.rulesDedup))
	for _, r := range b.rulesDedup {
		out = append(out, RuleItem{
			RuleID:      r.ID,
			Name:        r.Name,
			Tier:        string(r.Tier),
			Description: r.Description,
			Sensitive:   r.Sensitive,
			Priority:    r.Priority,
		})
	}
	scopeNotes := []string{
		"现有 rule.Rule 无文件扩展名级适用范围字段：除 JS 端点外规则面向所有可分析文本片段；JS 端点分析按 JS MIME、.js/.mjs/.cjs 扩展名、URL .js 或代码特征触发。",
		"Rule 本身无固有 severity 字段：severity 由 service 按规则 ID 在 Finding 级推导基线风险，因此规则列表不伪造每规则固定 severity。",
		"自动扫描支持 file/directory/har/text 输入类型；Domain 枚举中的 stdin/json 不被 runner 自动扫描支持。",
	}
	return &ListRulesOutput{
		Rules:          out,
		Count:          len(out),
		RuleSetVersion: b.cfg.RuleSetVersion,
		ScopeNotes:     scopeNotes,
	}, nil
}
