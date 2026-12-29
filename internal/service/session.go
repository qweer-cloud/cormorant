package service

import (
	"context"
	"fmt"
	"sync"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
)

// SessionID 会话标识（ULID）。会话由 StartScanWithSession 创建，仅供启动方或
// 受信任的同任务调用方在有效期内读取快照。
type SessionID string

// SessionState 会话状态。
//
//	Open → Filled / Failed / Cancelled（由 Set/发布决定）
//	任意非终态 → Released（显式释放）或 Expired（TTL 到期）
//	Released / Expired 为吸收终态，不得相互改写。
type SessionState string

const (
	// SessionStateOpen 已创建但快照尚未发布：禁止读取结果。
	SessionStateOpen SessionState = "open"
	// SessionStateFilled 快照已发布（正常完成或空结果）。
	SessionStateFilled SessionState = "filled"
	// SessionStateFailed 扫描/执行失败；可能带部分快照，也可能无快照。
	SessionStateFailed SessionState = "failed"
	// SessionStateCancelled 扫描被取消；可能带部分快照，也可能无快照。
	SessionStateCancelled SessionState = "cancelled"
	// SessionStateReleased 调用方显式释放（终态）。
	SessionStateReleased SessionState = "released"
	// SessionStateExpired 超过保留时间（终态）。
	SessionStateExpired SessionState = "expired"
)

const (
	// DefaultSessionTTL 会话默认最长保留时间（自进入终态起；Open 不参与过期清理）。
	DefaultSessionTTL = 30 * time.Minute
	// DefaultSessionSnapshotLimit 会话快照载荷默认上限（32 MiB）。
	DefaultSessionSnapshotLimit = 32 << 20
	// maxSessions 会话表总量上限（B12），超限拒绝新会话而非无界增长。
	maxSessions = 256
	// maxTotalSnapshotBytes 全部会话快照保守估算总量上限（B12，128 MiB）。
	maxTotalSnapshotBytes = 128 << 20
)

// SessionLocation 会话快照中的展示位置（与 engine.Location 对应，Raw-First 原始内容）。
// 来源语义（HTTP/部位/字节偏移）只由解析层传入，普通文件保持空值。
type SessionLocation struct {
	Source     string `json:"source,omitempty"`
	Path       string `json:"path,omitempty"`
	JSONPath   string `json:"json_path,omitempty"`
	Line       int    `json:"line,omitempty"`
	Column     int    `json:"column,omitempty"`
	Context    string `json:"context,omitempty"`
	Part       string `json:"part,omitempty"`
	EntryIndex *int   `json:"entry_index,omitempty"`
	ReqMethod  string `json:"req_method,omitempty"`
	ReqURL     string `json:"req_url,omitempty"`
	RespStatus int    `json:"resp_status,omitempty"`
	MimeType   string `json:"mime_type,omitempty"`
	ByteOffset *int64 `json:"byte_offset,omitempty"`
}

// SessionFinding 会话快照中的一条 Finding（值拷贝，不引用 Collector 内部对象）。
//
// Raw-First：Value 保存完整原始发现值，Locations 保存完整原始 Context/ReqURL。
// Normalized 仅作为指纹规范化中间量保留（json:"-"，不参与展示脱敏）。
type SessionFinding struct {
	Fingerprint string            `json:"fingerprint"`
	RuleID      string            `json:"rule_id"`
	Type        string            `json:"type"`
	Tier        string            `json:"tier"`
	Description string            `json:"description,omitempty"`
	Value       string            `json:"value"`
	Confidence  int               `json:"confidence"`
	Tentative   bool              `json:"tentative,omitempty"`
	Placeholder bool              `json:"placeholder,omitempty"`
	Count       int               `json:"count"`
	Locations   []SessionLocation `json:"locations"`
	// LocationsTruncated 表示 Count > len(Locations)（位置列表按上限折叠）。
	LocationsTruncated bool              `json:"locations_truncated,omitempty"`
	Meta               map[string]string `json:"meta,omitempty"`
	Normalized         string            `json:"-"`
}

// SessionFindingsOption 查询选项。
// Raw-First 下不再存在 明文显示开关 开关，SessionFindings 始终返回完整原始值副本。
type SessionFindingsOption struct{}

// SessionFindingsResult 会话快照只读视图（每次调用返回独立深拷贝）。
type SessionFindingsResult struct {
	SessionID                SessionID        `json:"session_id"`
	TaskID                   domain.TaskID    `json:"task_id"`
	State                    SessionState     `json:"state"`
	Findings                 []SessionFinding `json:"findings"`
	Truncated                bool             `json:"truncated"`
	ScanComplete             bool             `json:"scan_complete"`
	DroppedFindingCount      int              `json:"dropped_finding_count"`
	DroppedEffectiveHitCount int              `json:"dropped_effective_hit_count"`
	// DroppedRawHitCount 是被截断 Finding 对应的原始命中数（Finding.RawCount 之和，
	// 含同指纹候选），不是有效命中 Count 的别名。
	DroppedRawHitCount int `json:"dropped_raw_hit_count"`
	// 以下为只读统计（与报告视图同源，来自 Collector；不改变容量截断口径）：
	Sources       int `json:"sources"`
	Chunks        int `json:"chunks"`
	RawHits       int `json:"raw_hits"`
	EffectiveHits int `json:"effective_hits"`
}

// snapshot 不可变快照：发布后任何路径都不得修改其内容。
//
// Dropped* 口径：仅统计 Collector 已发现范围内、因会话容量上限未保存的数量，
// 不代表完整扫描任务的丢失总量。
type snapshot struct {
	usedBytes            int // 保守堆估算（全局配额记账）
	findings             []SessionFinding
	truncated            bool
	scanComplete         bool
	droppedFindings      int
	droppedEffectiveHits int
	droppedRawHits       int
	// 扫描统计（展示/报告视图用；与容量截断无关）。
	sources       int
	chunks        int
	rawHits       int
	effectiveHits int
}

// session 会话状态与快照由同一把 sync.Mutex 保护（唯一同步原语）。
//
// 线性化点 = 持有 mu 并读写 state/snap 的那一刻；禁止无锁读取 state 或 snap，
// 禁止引入第二个同步原语保护同一组字段。
type session struct {
	mu       sync.Mutex
	id       SessionID
	taskID   domain.TaskID
	state    SessionState
	snap     *snapshot
	ttl      time.Duration // 创建时固定：自进入终态/Released 起的保留时间
	expireAt time.Time     // 仅终态（Filled/Failed/Cancelled/Released）开始计时
}

// sessionTTL 返回生效的会话保留时间。
func (s *Service) sessionTTL() time.Duration {
	if s.cfg.SessionTTL > 0 {
		return s.cfg.SessionTTL
	}
	return DefaultSessionTTL
}

// sessionSnapshotLimit 返回生效的快照载荷上限（字节）。
func (s *Service) sessionSnapshotLimit() int {
	if s.cfg.SessionSnapshotLimitBytes > 0 {
		return s.cfg.SessionSnapshotLimitBytes
	}
	return DefaultSessionSnapshotLimit
}

// publish 在 Open 状态发布快照并进入指定终态；终态（Released/Expired）优先。
//
// 规则（锁内原子完成）：
//   - state == Open：一次性写入 state 与 snap（同一次临界区），并从此刻起计算 TTL；
//   - state ∈ {Released, Expired}：丢弃新快照，不改 state/snap，返回 ErrSessionClosed；
//   - 其他（已发布过）：幂等丢弃，返回 ErrSessionClosed（不覆盖已发布快照）。
//
// 接受的状态为 Filled / Failed / Cancelled；snap 可为 nil（无快照终态）。
func (sess *session) publish(snap *snapshot, state SessionState) error {
	if state != SessionStateFilled && state != SessionStateFailed && state != SessionStateCancelled {
		state = SessionStateFailed
	}
	at := now()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.state != SessionStateOpen {
		return ErrSessionClosed
	}
	sess.state = state
	sess.snap = snap
	sess.startTTL(at)
	return nil
}

// startTTL 在锁内以进入终态的时刻开始计算保留期（ttl<=0 仅供直接构造的测试对象）。
func (sess *session) startTTL(at time.Time) {
	if sess.ttl > 0 {
		sess.expireAt = at.Add(sess.ttl)
	}
}

// expireLocked 在持锁状态下把终态会话（Filled/Failed/Cancelled）且已过保留期的
// 会话转为 Expired 并清快照引用。
// Open 不参与过期清理（扫描在途可超过 TTL）；Released/Expired 为吸收终态，不被改写。
func (sess *session) expireLocked(at time.Time) {
	if sess.state == SessionStateOpen || sess.state == SessionStateReleased || sess.state == SessionStateExpired {
		return
	}
	if !at.Before(sess.expireAt) {
		sess.state = SessionStateExpired
		sess.snap = nil
	}
}

// read 读取当前状态与不可变快照指针（锁内只取指针，不拷贝内容）。
//
//	Open → ErrSessionNotReady（不返回快照内容）
//	Released → ErrSessionReleased；Expired → ErrSessionExpired
//	Filled/Failed/Cancelled 且 snap==nil → ErrSessionNoSnapshot
func (sess *session) read(at time.Time) (SessionState, *snapshot, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.expireLocked(at)
	switch sess.state {
	case SessionStateOpen:
		return sess.state, nil, ErrSessionNotReady
	case SessionStateReleased:
		return sess.state, nil, ErrSessionReleased
	case SessionStateExpired:
		return sess.state, nil, ErrSessionExpired
	}
	if sess.snap == nil {
		return sess.state, nil, ErrSessionNoSnapshot
	}
	return sess.state, sess.snap, nil
}

// release 显式释放：置 Released 并清除会话对快照的引用；幂等。
// 不修改已发布快照内容；不承诺内存清零。
func (sess *session) release(at time.Time) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.expireLocked(at)
	if sess.state == SessionStateReleased || sess.state == SessionStateExpired {
		return
	}
	sess.state = SessionStateReleased
	sess.snap = nil
	if sess.expireAt.IsZero() {
		// Open 直接释放：从释放时刻起计算保留期（保持与终态相同的保留语义）。
		sess.startTTL(at)
	}
}

// stateSnapshot 仅供测试/观测：返回当前状态（持锁）。
func (sess *session) stateSnapshot() SessionState {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.state
}

// abortStart 启动事务失败时终结尚未运行的会话（清引用、标记终态）。
func (sess *session) abortStart() {
	at := now()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.state == SessionStateOpen {
		sess.state = SessionStateFailed
		sess.snap = nil
		sess.startTTL(at)
	}
}

// sweepSessionsLocked 惰性清理：推进终态到期并在超过保留宽限期后删除条目。
// Open 会话不参与 TTL 过期/清理（扫描在途可超过 TTL），仅在进入终态或显式
// Released 后开始计时。调用方必须持有 s.mu；锁序固定为 s.mu → session.mu。
func (s *Service) sweepSessionsLocked(at time.Time) {
	if len(s.sessions) == 0 {
		return
	}
	ttl := s.sessionTTL()
	for id, sess := range s.sessions {
		sess.mu.Lock()
		sess.expireLocked(at)
		remove := false
		if sess.state == SessionStateReleased || sess.state == SessionStateExpired {
			// 终态后保留到 expireAt+TTL 以便重复 Release/读取得到确定错误，
			// 之后删除条目以限制会话表增长。
			remove = !at.Before(sess.expireAt.Add(ttl))
		}
		sess.mu.Unlock()
		if remove {
			delete(s.sessions, id)
		}
	}
}

// StartScanWithSession 启动任务并预注册会话，返回 SessionID。
//
// 会话与运行句柄在同一临界区内登记（先于启动事务与 go execute），
// 因此不会出现 Runner 先完成而会话尚未注册的竞态；启动事务失败时
// 回收运行资源并移除会话（不留下孤立会话，也不启动 Runner）。
func (s *Service) StartScanWithSession(ctx context.Context, taskID domain.TaskID) (SessionID, error) {
	return s.startScan(ctx, taskID, true)
}

// SessionFindings 读取会话快照（返回独立深拷贝，含完整原始 Value/Context/ReqURL）。
//
// 访问控制：sessionID 必须属于 taskID（不匹配返回 ErrSessionForbidden），
// 仅非终态且已发布快照的会话可读；Open → ErrSessionNotReady。
// 快照被容量截断时仍返回已保存的原始快照及 Truncated/Dropped* 统计，不因缺少开关而拒绝。
func (s *Service) SessionFindings(ctx context.Context, taskID domain.TaskID, id SessionID, opt SessionFindingsOption) (*SessionFindingsResult, error) {
	_ = opt
	if taskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	if id == "" {
		return nil, fmt.Errorf("%w: session_id 必填", domain.ErrInvalidArgument)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	at := now()
	sess, err := s.lookupSession(taskID, id, at)
	if err != nil {
		return nil, err
	}
	state, ref, err := sess.read(at)
	if err != nil {
		return nil, err
	}
	if s.preSessionCopyHook != nil {
		s.preSessionCopyHook()
	}
	return &SessionFindingsResult{
		SessionID:                id,
		TaskID:                   taskID,
		State:                    state,
		Findings:                 copySnapshotFindings(ref),
		Truncated:                ref.truncated,
		ScanComplete:             ref.scanComplete,
		DroppedFindingCount:      ref.droppedFindings,
		DroppedEffectiveHitCount: ref.droppedEffectiveHits,
		DroppedRawHitCount:       ref.droppedRawHits,
		Sources:                  ref.sources,
		Chunks:                   ref.chunks,
		RawHits:                  ref.rawHits,
		EffectiveHits:            ref.effectiveHits,
	}, nil
}

// ReleaseSession 显式释放会话（幂等）：此后禁止新的读取并清除会话对快照的引用。
//
// 已取得快照引用的并发读取可以完成完整副本（不承诺内存即时清零）。
// 已处于 Released/Expired 时返回 nil 且不改写终态。
func (s *Service) ReleaseSession(ctx context.Context, taskID domain.TaskID, id SessionID) error {
	if taskID == "" {
		return fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	if id == "" {
		return fmt.Errorf("%w: session_id 必填", domain.ErrInvalidArgument)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	at := now()
	sess, err := s.lookupSession(taskID, id, at)
	if err != nil {
		return err
	}
	sess.release(at)
	return nil
}

// lookupSession 查找会话并校验任务归属（跨任务访问拒绝）。
//
// 锁序：先 s.mu（含惰性清理），释放后再做会话级别的锁内操作。
func (s *Service) lookupSession(taskID domain.TaskID, id SessionID, at time.Time) (*session, error) {
	s.mu.Lock()
	s.sweepSessionsLocked(at)
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess == nil {
		return nil, ErrSessionNotFound
	}
	if sess.taskID != taskID {
		return nil, ErrSessionForbidden
	}
	return sess, nil
}

// publishSessionSnapshot 由 completeExecution 在持 phaseMu 时调用：按与 Task 终态
// 相同的胜出结果发布不可变快照（状态由调用方统一判定为 Filled/Failed/Cancelled）。
//
//	scanComplete 仅表示扫描阶段是否完整（与后续持久化成功与否无关）；
//	col == nil 或 col.Err() != nil 时 fail closed：不发布可用结果，仅写无快照终态。
func (s *Service) publishSessionSnapshot(sess *session, col *engine.Collector, state SessionState, scanComplete bool) {
	if sess == nil {
		return
	}
	if col == nil || col.Err() != nil {
		// fail closed：不发布不可用结果，仅写入无快照终态。
		_ = sess.publish(nil, state)
		return
	}
	snap := s.buildSessionSnapshot(col, scanComplete)
	_ = sess.publish(snap, state)
}

// buildSessionSnapshot 按 Findings() 稳定排序构造快照（B12）：
//   - 计量为保守堆估算（字段长 + 对象/切片/map 开销），小对象不能击穿上限；
//   - 单会话上限与全局快照总量上限同时生效；
//   - 超大单条跳过并继续容纳后续小条目（不再前缀截断丢弃全部后续）。
func (s *Service) buildSessionSnapshot(col *engine.Collector, scanComplete bool) *snapshot {
	snap := &snapshot{
		findings:     []SessionFinding{},
		scanComplete: scanComplete,
	}
	if col == nil {
		return snap
	}
	snap.sources = len(col.SourceList)
	snap.chunks = col.Chunks
	snap.rawHits = col.RawHits
	snap.effectiveHits = col.EffectiveHits
	efs := col.Findings()
	limit := s.sessionSnapshotLimit()
	if rem := maxTotalSnapshotBytes - s.totalSnapshotBytes(); rem < limit {
		limit = rem
	}
	if limit < 0 {
		limit = 0
	}
	used := 0
	for _, ef := range efs {
		if ef == nil {
			continue
		}
		sz := engineFindingSize(ef)
		if used+sz > limit {
			snap.truncated = true
			snap.droppedFindings++
			snap.droppedEffectiveHits += ef.Count
			snap.droppedRawHits += ef.RawCount
			continue
		}
		used += sz
		snap.findings = append(snap.findings, deepCopyEngineFinding(ef))
	}
	snap.usedBytes = used
	return snap
}

// totalSnapshotBytes 汇总现存会话快照的保守估算总量（锁序 s.mu → session.mu）。
func (s *Service) totalSnapshotBytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepSessionsLocked(now())
	total := 0
	for _, sess := range s.sessions {
		sess.mu.Lock()
		if sess.snap != nil {
			total += sess.snap.usedBytes
		}
		sess.mu.Unlock()
	}
	return total
}

// engineFindingSize 保守堆估算（B12）：字段字节 + 每 Finding/Location/Meta
// 条目的对象、切片头、map 桶与 JSON 转义余量，小对象密集时不低估。
func engineFindingSize(ef *engine.Finding) int {
	n := 512 + len(ef.Value)*2 + len(ef.Normalized) + len(ef.Fingerprint) +
		len(ef.RuleID) + len(ef.Type) + len(ef.Tier) + len(ef.Description)
	for _, loc := range ef.Locations {
		n += 256 + len(loc.Source) + len(loc.Path) + len(loc.JSONPath) + len(loc.Context)*2 +
			len(loc.Part) + len(loc.ReqMethod) + len(loc.ReqURL)*2 + len(loc.MimeType)
	}
	for k, v := range ef.Meta {
		n += 64 + len(k) + len(v)*2
	}
	return n
}

// deepCopyEngineFinding 把 Collector 内部 *engine.Finding 值复制为 SessionFinding：
//   - 不保留 *Finding 指针（Collector 生命周期结束后不可依赖，且可能被后续 AddHit 改写）；
//   - Locations 新建切片并逐元素值拷贝（Location 无嵌套引用）；
//   - Meta 新建 map（Finding.Meta 与规则 Match.Meta 共享实例，必须复制）；
//   - 字符串字段按值复制，不做任何脱敏或裁剪。
func deepCopyEngineFinding(ef *engine.Finding) SessionFinding {
	f := SessionFinding{
		Fingerprint:        ef.Fingerprint,
		RuleID:             ef.RuleID,
		Type:               ef.Type,
		Tier:               ef.Tier,
		Description:        ef.Description,
		Value:              ef.Value,
		Confidence:         ef.Confidence,
		Tentative:          ef.Tentative,
		Placeholder:        ef.Placeholder,
		Count:              ef.Count,
		LocationsTruncated: ef.LocationsTruncated,
		Normalized:         ef.Normalized,
	}
	if len(ef.Locations) > 0 {
		f.Locations = make([]SessionLocation, len(ef.Locations))
		for i, loc := range ef.Locations {
			f.Locations[i] = SessionLocation{
				Source:     loc.Source,
				Path:       loc.Path,
				JSONPath:   loc.JSONPath,
				Line:       loc.Line,
				Column:     loc.Column,
				Context:    loc.Context,
				Part:       loc.Part,
				EntryIndex: cloneIntPtr(loc.EntryIndex),
				ReqMethod:  loc.ReqMethod,
				ReqURL:     loc.ReqURL,
				RespStatus: loc.RespStatus,
				MimeType:   loc.MimeType,
				ByteOffset: cloneInt64Ptr(loc.ByteOffset),
			}
		}
	}
	if ef.Meta != nil {
		f.Meta = make(map[string]string, len(ef.Meta))
		for k, v := range ef.Meta {
			f.Meta[k] = v
		}
	}
	return f
}

// copySnapshotFindings 深拷贝快照条目（始终包含完整原始 Value/Context/ReqURL）。
func copySnapshotFindings(snap *snapshot) []SessionFinding {
	out := make([]SessionFinding, 0, len(snap.findings))
	for _, f := range snap.findings {
		out = append(out, copySessionFinding(f))
	}
	return out
}

// copySessionFinding 返回独立副本：新切片、新 Locations、新 Meta；不引用内部对象。
func copySessionFinding(f SessionFinding) SessionFinding {
	c := f
	if f.Locations != nil {
		c.Locations = make([]SessionLocation, len(f.Locations))
		for i, l := range f.Locations {
			l.EntryIndex = cloneIntPtr(l.EntryIndex)
			l.ByteOffset = cloneInt64Ptr(l.ByteOffset)
			c.Locations[i] = l
		}
	}
	if f.Meta != nil {
		m := make(map[string]string, len(f.Meta))
		for k, v := range f.Meta {
			m[k] = v
		}
		c.Meta = m
	}
	return c
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
