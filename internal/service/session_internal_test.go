package service

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
	"cormorant/internal/store/memory"
)

func TestSessionConstants(t *testing.T) {
	if DefaultSessionTTL != 30*time.Minute {
		t.Fatalf("DefaultSessionTTL=%v", DefaultSessionTTL)
	}
	if DefaultSessionSnapshotLimit != 32<<20 {
		t.Fatalf("DefaultSessionSnapshotLimit=%d", DefaultSessionSnapshotLimit)
	}
}

// TestSessionPublishSingleTransition 单一状态转换：Open 一次性写入 state/snap；
// 已发布或已 Released/Expired 时拒绝覆盖（ErrSessionClosed），终态吸收优先。
func TestSessionPublishSingleTransition(t *testing.T) {
	at := time.Unix(1000, 0)
	snap1 := &snapshot{findings: []SessionFinding{{Fingerprint: "a"}}}
	snap2 := &snapshot{findings: []SessionFinding{{Fingerprint: "b"}}}

	sess := &session{id: "s1", taskID: "t1", state: SessionStateOpen, expireAt: at.Add(time.Minute)}
	if err := sess.publish(snap1, SessionStateFilled); err != nil {
		t.Fatalf("首次发布应成功: %v", err)
	}
	if sess.state != SessionStateFilled || sess.snap != snap1 {
		t.Fatalf("首次发布状态错误: state=%s snap=%p", sess.state, sess.snap)
	}
	if err := sess.publish(snap2, SessionStateFailed); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("重复发布应 ErrSessionClosed，实际 %v", err)
	}
	if sess.state != SessionStateFilled || sess.snap != snap1 {
		t.Fatalf("重复发布不得覆盖: state=%s snap=%p", sess.state, sess.snap)
	}

	// 非法目标状态归一为 Failed（不能发布 Open/Released/Expired）。
	sess2 := &session{id: "s2", taskID: "t1", state: SessionStateOpen, expireAt: at.Add(time.Minute)}
	if err := sess2.publish(snap1, SessionStateOpen); err != nil {
		t.Fatalf("非法状态发布应归一为 Failed: %v", err)
	}
	if sess2.state != SessionStateFailed {
		t.Fatalf("非法状态应归一为 Failed，实际 %s", sess2.state)
	}

	// 已释放：发布拒绝且不改写 Released/snap。
	sess3 := &session{id: "s3", taskID: "t1", state: SessionStateOpen, expireAt: at.Add(time.Minute)}
	sess3.release(at)
	if sess3.state != SessionStateReleased || sess3.snap != nil {
		t.Fatalf("release 应置 Released 并清引用: %+v", sess3)
	}
	if err := sess3.publish(snap1, SessionStateFilled); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Released 后发布应 ErrSessionClosed，实际 %v", err)
	}
	if sess3.state != SessionStateReleased || sess3.snap != nil {
		t.Fatalf("Released 为吸收终态，发布不得改写: state=%s snap=%p", sess3.state, sess3.snap)
	}

	// 已过期（终态 TTL 到期）：发布拒绝且不改写 Expired。
	// Open 不参与 TTL 过期（扫描在途可超过 TTL）：显式断言不被 expireLocked 改写。
	openPast := &session{id: "s-open", taskID: "t1", state: SessionStateOpen, expireAt: at.Add(-time.Second)}
	openPast.expireLocked(at)
	if openPast.state != SessionStateOpen {
		t.Fatalf("Open 会话不得被 TTL 过期清理，实际 %s", openPast.state)
	}
	sess4 := &session{id: "s4", taskID: "t1", state: SessionStateFilled, snap: snap1, expireAt: at.Add(-time.Second)}
	sess4.expireLocked(at)
	if sess4.state != SessionStateExpired || sess4.snap != nil {
		t.Fatalf("到期应置 Expired 并清引用: %+v", sess4)
	}
	if err := sess4.publish(snap1, SessionStateFilled); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Expired 后发布应 ErrSessionClosed，实际 %v", err)
	}
	if sess4.state != SessionStateExpired || sess4.snap != nil {
		t.Fatalf("Expired 为吸收终态，发布不得改写: state=%s snap=%p", sess4.state, sess4.snap)
	}
}

// TestSessionReadStates 读取状态机与终态吸收。
func TestSessionReadStates(t *testing.T) {
	at := time.Unix(2000, 0)

	// Open：NotReady。
	open := &session{state: SessionStateOpen, expireAt: at.Add(time.Minute)}
	if st, snap, err := open.read(at); st != SessionStateOpen || snap != nil || !errors.Is(err, ErrSessionNotReady) {
		t.Fatalf("Open read: st=%s snap=%v err=%v", st, snap, err)
	}

	// 无快照终态：ErrSessionNoSnapshot（不得冒充空结果）。
	noSnap := &session{state: SessionStateFailed, expireAt: at.Add(time.Minute)}
	if st, snap, err := noSnap.read(at); st != SessionStateFailed || snap != nil || !errors.Is(err, ErrSessionNoSnapshot) {
		t.Fatalf("无快照终态 read: st=%s snap=%v err=%v", st, snap, err)
	}

	// 有快照终态：返回快照指针。
	withSnap := &snapshot{findings: []SessionFinding{}}
	pub := &session{state: SessionStateFilled, snap: withSnap, expireAt: at.Add(time.Minute)}
	if st, snap, err := pub.read(at); st != SessionStateFilled || snap != withSnap || err != nil {
		t.Fatalf("Filled read: st=%s snap=%p err=%v", st, snap, err)
	}

	// Released：拒绝并清空引用；重复 release 幂等。
	rel := &session{state: SessionStateOpen, snap: withSnap, expireAt: at.Add(time.Minute)}
	rel.release(at)
	rel.release(at)
	if st, snap, err := rel.read(at); st != SessionStateReleased || snap != nil || !errors.Is(err, ErrSessionReleased) {
		t.Fatalf("Released read: st=%s snap=%p err=%v", st, snap, err)
	}

	// Expired：到期后清引用并拒绝；release 不得把 Expired 改写为 Released。
	exp := &session{state: SessionStateFilled, snap: withSnap, expireAt: at.Add(-time.Second)}
	if st, snap, err := exp.read(at); st != SessionStateExpired || snap != nil || !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Expired read: st=%s snap=%p err=%v", st, snap, err)
	}
	exp.release(at)
	if exp.state != SessionStateExpired {
		t.Fatalf("Release 不得改写 Expired: %s", exp.state)
	}

	// publish(nil, ...)：仅 Open 生效；已发布状态不受影响。
	fin := &session{state: SessionStateOpen, snap: withSnap, expireAt: at.Add(time.Minute)}
	_ = fin.publish(nil, SessionStateOpen) // 非法目标归一 Failed
	if fin.state != SessionStateFailed || fin.snap != nil {
		t.Fatalf("publish(nil, ...) 归一失败: state=%s snap=%p", fin.state, fin.snap)
	}
	fin2 := &session{state: SessionStateFilled, snap: withSnap, expireAt: at.Add(time.Minute)}
	_ = fin2.publish(nil, SessionStateFailed)
	if fin2.state != SessionStateFilled || fin2.snap != withSnap {
		t.Fatalf("publish(nil, ...) 不得改写已发布状态: %+v", fin2)
	}
	// abortStart 仅 Open 生效。
	ab := &session{state: SessionStateOpen, expireAt: at.Add(time.Minute)}
	ab.abortStart()
	if ab.state != SessionStateFailed || ab.snap != nil {
		t.Fatalf("abortStart 状态错误: %+v", ab)
	}
}

// TestSweepSessionsLockedRetention 惰性清理：未到期保留；到期转 Expired 并保留至
// expireAt+TTL；超过保留宽限期后删除条目（限制会话表增长）。
func TestSweepSessionsLockedRetention(t *testing.T) {
	at := time.Unix(3000, 0)
	s := &Service{
		cfg: Config{SessionTTL: 10 * time.Minute},
		sessions: map[SessionID]*session{
			"active":    {id: "active", taskID: "t", state: SessionStateFilled, expireAt: at.Add(time.Minute)},
			"just-exp":  {id: "just-exp", taskID: "t", state: SessionStateFilled, snap: &snapshot{}, expireAt: at.Add(-time.Minute)},
			"old-exp":   {id: "old-exp", taskID: "t", state: SessionStateFilled, snap: &snapshot{}, expireAt: at.Add(-11 * time.Minute)},
			"old-rel":   {id: "old-rel", taskID: "t", state: SessionStateReleased, expireAt: at.Add(-11 * time.Minute)},
			"fresh-rel": {id: "fresh-rel", taskID: "t", state: SessionStateReleased, expireAt: at.Add(-time.Minute)},
		},
	}
	s.sweepSessionsLocked(at)

	if _, ok := s.sessions["active"]; !ok {
		t.Fatal("未到期会话不得被清理")
	}
	if _, ok := s.sessions["just-exp"]; !ok {
		t.Fatal("到期但仍在保留宽限期的会话不得删除")
	}
	if s.sessions["just-exp"].state != SessionStateExpired || s.sessions["just-exp"].snap != nil {
		t.Fatalf("到期会话应转 Expired 并清快照引用: %+v", s.sessions["just-exp"])
	}
	if _, ok := s.sessions["fresh-rel"]; !ok {
		t.Fatal("Released 未过保留宽限期不得删除")
	}
	if _, ok := s.sessions["old-exp"]; ok {
		t.Fatal("超过 expireAt+TTL 的已过期会话应删除")
	}
	if _, ok := s.sessions["old-rel"]; ok {
		t.Fatal("超过 expireAt+TTL 的已释放会话应删除")
	}
}

// tokenRule 确定性测试规则：TOKEN_[A-Z]+，带 Meta 与非默认 Description 便于计量与深拷贝验证。
func tokenRule() *rule.Rule {
	return &rule.Rule{
		ID: "tok", Name: "令牌", Tier: rule.TierA, Description: "desc",
		Priority: 100, Sensitive: true,
		Pattern: regexp.MustCompile(`TOKEN_[A-Z]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{
				Start: idx[0], End: idx[1],
				Normalized: text[idx[0]:idx[1]], Confidence: 90,
				Meta: map[string]string{"kind": "tok"},
			}
		},
	}
}

func stubFingerprint(ruleID, norm string) (domain.FingerprintValue, error) {
	return domain.FingerprintValue("fp-" + ruleID + "-" + norm), nil
}

func buildTestCollector(t *testing.T, content string) *engine.Collector {
	t.Helper()
	opt := engine.Options{Fingerprint: stubFingerprint}
	eng := engine.New([]*rule.Rule{tokenRule()}, opt)
	col := engine.NewCollector(opt)
	eng.ScanChunk(col, "src", "", content)
	if err := col.Err(); err != nil {
		t.Fatalf("Collector err: %v", err)
	}
	return col
}

func sumCounts(fs []SessionFinding) int {
	n := 0
	for _, f := range fs {
		n += f.Count
	}
	return n
}

// TestBuildSessionSnapshotCapacityBoundaries 32MiB 计量口径的边界、终止点前缀语义、
// Dropped 统计与 RawHits 对账。
func TestBuildSessionSnapshotCapacityBoundaries(t *testing.T) {
	col := buildTestCollector(t, "TOKEN_AAAA TOKEN_BBBBBBBBBBBBB TOKEN_C")
	efs := col.Findings()
	if len(efs) != 3 {
		t.Fatalf("期望 3 条 Finding，实际 %d", len(efs))
	}
	sizes := make([]int, len(efs))
	total := 0
	for i, ef := range efs {
		sizes[i] = engineFindingSize(ef)
		total += sizes[i]
	}
	if sizes[1] <= sizes[2] {
		t.Fatalf("测试前提：中间条目应大于末条以便验证停止遍历: %v", sizes)
	}

	svc := &Service{}
	build := func(limit int) *snapshot {
		svc.cfg.SessionSnapshotLimitBytes = limit
		return svc.buildSessionSnapshot(col, true)
	}
	checkReconcile := func(snap *snapshot, limit int) {
		t.Helper()
		if got, want := sumCounts(snap.findings)+snap.droppedEffectiveHits, col.EffectiveHits; got != want {
			t.Fatalf("limit=%d: ΣCount+DroppedEffectiveHitCount=%d != EffectiveHits=%d (snap=%+v)", limit, got, want, snap)
		}
		if snap.droppedRawHits < snap.droppedEffectiveHits {
			t.Fatalf("limit=%d: DroppedRawHitCount=%d 应 >= DroppedEffectiveHitCount=%d",
				limit, snap.droppedRawHits, snap.droppedEffectiveHits)
		}
		if snap.droppedFindings != len(efs)-len(snap.findings) {
			t.Fatalf("limit=%d: droppedFindings=%d 与剩余条目数 %d 不一致", limit, snap.droppedFindings, len(efs)-len(snap.findings))
		}
		if !snap.scanComplete {
			t.Fatalf("limit=%d: scanComplete 应保持 true", limit)
		}
	}

	// 恰好等于上限：允许纳入（相等不是超限）；但第三条放不下仍会截断。
	snapEq := build(sizes[0] + sizes[1])
	if len(snapEq.findings) != 2 || !snapEq.truncated {
		t.Fatalf("limit=前两条之和应纳入前两条、第三条截断: len=%d truncated=%v", len(snapEq.findings), snapEq.truncated)
	}
	checkReconcile(snapEq, sizes[0]+sizes[1])
	if snapEq.droppedFindings != 1 || snapEq.droppedRawHits != 1 {
		t.Fatalf("仅第三条丢弃: droppedFindings=%d droppedRawHits=%d", snapEq.droppedFindings, snapEq.droppedRawHits)
	}
	// 单条恰好等于上限：首条纳入且不截断（等号允许纳入）。
	snapOne := build(sizes[0])
	if len(snapOne.findings) != 1 || snapOne.findings[0].Fingerprint != efs[0].Fingerprint {
		t.Fatalf("limit=首条大小应恰好纳入首条: %+v", snapOne)
	}
	if !snapOne.truncated || snapOne.droppedFindings != 2 || snapOne.droppedRawHits != 2 {
		t.Fatalf("首条之后条目应计入 Dropped: %+v", snapOne)
	}
	checkReconcile(snapOne, sizes[0])

	// 全部放得下：不截断、无 Dropped。
	snapAll := build(total)
	if len(snapAll.findings) != 3 || snapAll.truncated || snapAll.droppedFindings != 0 || snapAll.droppedRawHits != 0 {
		t.Fatalf("limit=总大小应全部纳入且不截断: %+v", snapAll)
	}
	checkReconcile(snapAll, total)

	// B12：首条超限跳过并继续容纳后续小条目，不再前缀截断。
	snapNone := build(sizes[0] - 1)
	if !snapNone.truncated || snapNone.droppedFindings < 1 {
		t.Fatalf("首条超限应截断并计数: %+v", snapNone)
	}
	if len(snapNone.findings)+snapNone.droppedFindings != 3 {
		t.Fatalf("保留+丢弃应对账 3: %+v", snapNone)
	}
	checkReconcile(snapNone, sizes[0]-1)

	// B12 跳过语义：中间条目放不下时跳过，末条更小可放入。
	limitStop := sizes[0] + sizes[1] - 1
	if sizes[0]+sizes[2] > limitStop {
		t.Fatalf("测试前提：跳过中间条目时应可容纳末条 limit=%d size0=%d size2=%d", limitStop, sizes[0], sizes[2])
	}
	snapStop := build(limitStop)
	if len(snapStop.findings) != 2 || !snapStop.truncated {
		t.Fatalf("应保留第 1 与末条、跳过中间: %+v", snapStop)
	}
	if snapStop.findings[0].Fingerprint != efs[0].Fingerprint {
		t.Fatalf("保留条目应为排序首位: %+v", snapStop.findings[0])
	}
	if snapStop.droppedFindings != 1 || snapStop.droppedRawHits != 1 {
		t.Fatalf("仅中间条目计入 Dropped: %+v", snapStop)
	}
	checkReconcile(snapStop, limitStop)

	// 重复命中 Count>1：DroppedRawHitCount 按 RawCount（原始命中数）累加。
	col2 := buildTestCollector(t, "TOKEN_AAAA TOKEN_AAAA TOKEN_B")
	efs2 := col2.Findings()
	if len(efs2) != 2 || efs2[0].Count != 2 || efs2[1].Count != 1 {
		t.Fatalf("期望 Count 2/1，实际 %+v", efs2)
	}
	svc.cfg.SessionSnapshotLimitBytes = engineFindingSize(efs2[0])
	snap2 := svc.buildSessionSnapshot(col2, false)
	if len(snap2.findings) != 1 || sumCounts(snap2.findings) != 2 || snap2.droppedFindings != 1 || snap2.droppedRawHits != 1 {
		t.Fatalf("Count 累加场景错误: %+v", snap2)
	}
	if sumCounts(snap2.findings)+snap2.droppedEffectiveHits != col2.EffectiveHits {
		t.Fatalf("EffectiveHits 对账失败: %+v effectiveHits=%d", snap2, col2.EffectiveHits)
	}
	if snap2.scanComplete {
		t.Fatal("scanComplete 应按入参原样传递")
	}
}

// TestBuildSessionSnapshotDeepCopy 深拷贝隔离：Collector Finding 的 Meta/Locations/
// 字符串字段与快照互不共享可变引用；SessionFinding 计量与 engine.Finding 一致。
func TestBuildSessionSnapshotDeepCopy(t *testing.T) {
	col := buildTestCollector(t, "TOKEN_AAAA and TOKEN_AAAA")
	efs := col.Findings()
	if len(efs) != 1 || len(efs[0].Locations) != 2 || efs[0].Count != 2 {
		t.Fatalf("期望单条 Count=2 Locations=2，实际 %+v", efs)
	}
	ef := efs[0]
	if engineFindingSize(ef) <= len(ef.Value) {
		t.Fatalf("保守计量应大于裸字段长: engine=%d", engineFindingSize(ef))
	}
	svc := &Service{cfg: Config{SessionSnapshotLimitBytes: DefaultSessionSnapshotLimit}}
	snap := svc.buildSessionSnapshot(col, true)
	if len(snap.findings) != 1 {
		t.Fatalf("应保留 1 条: %+v", snap)
	}
	f := snap.findings[0]
	if f.Value != ef.Value || f.Normalized != ef.Normalized ||
		f.Fingerprint != ef.Fingerprint || f.Count != ef.Count ||
		f.Tentative != ef.Tentative || f.Placeholder != ef.Placeholder {
		t.Fatalf("字段拷贝不一致: session=%+v engine=%+v", f, ef)
	}
	if len(f.Locations) != len(ef.Locations) || len(f.Meta) != len(ef.Meta) {
		t.Fatalf("Locations/Meta 拷贝不完整: %+v", f)
	}
	origVal := f.Value

	// 修改原始 Finding 的共享 Meta / Locations / Value：快照不得变化。
	ef.Meta["kind"] = "hacked"
	ef.Locations[0].Source = "hacked"
	ef.Value = "hacked"
	if snap.findings[0].Meta["kind"] != "tok" {
		t.Fatalf("Meta 共享导致快照被污染: %+v", snap.findings[0].Meta)
	}
	if snap.findings[0].Locations[0].Source != "src" || snap.findings[0].Value != origVal {
		t.Fatalf("Locations/Value 共享导致快照被污染: %+v", snap.findings[0])
	}

	// copySessionFinding：Raw-First 始终返回完整原始 Value/Normalized 的独立深拷贝。
	c1 := copySessionFinding(snap.findings[0])
	if c1.Value != origVal || c1.Value == "" {
		t.Fatalf("副本应保留完整原始 Value: %+v", c1)
	}
	c1.Meta["kind"] = "c1-hacked"
	c1.Locations[0].Source = "c1-hacked"
	c1.Value = "c1-hacked"
	if snap.findings[0].Meta["kind"] != "tok" || snap.findings[0].Locations[0].Source != "src" ||
		snap.findings[0].Value != origVal {
		t.Fatal("副本与内部快照共享可变引用")
	}
	c2 := copySessionFinding(snap.findings[0])
	if c2.Value != origVal {
		t.Fatalf("多次副本读取应一致: %+v", c2)
	}
}

// TestStartScanWithSessionStartFailureCleansSession 启动事务失败时移除预注册会话与
// 运行句柄，不启动 Worker，也不留下孤立 Open 会话。
func TestStartScanWithSessionStartFailureCleansSession(t *testing.T) {
	key := make([]byte, fingerprint.KeySize)
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(memory.New(), fp, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto, err := s.CreateTask(ctx, CreateTaskRequest{Name: "start-fail", InputType: domain.InputTypeText})
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// 在启动事务前取消 ctx：withTx 失败，走启动失败清理路径。
	s.preStartTxHook = cancel
	sid, err := s.StartScanWithSession(cctx, dto.ID)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("启动事务失败应返回 context.Canceled: sid=%q err=%v", sid, err)
	}
	if sid != "" {
		t.Fatalf("启动失败不得返回 SessionID: %q", sid)
	}
	if len(s.sessions) != 0 {
		t.Fatalf("启动失败后会话表应清空，实际 %d", len(s.sessions))
	}
	if s.RunCount() != 0 {
		t.Fatalf("启动失败后运行句柄应回收，实际 %d", s.RunCount())
	}
}

// TestSnapshotDroppedRawVsEffectiveHits 同一指纹存在被过滤候选时：
// DroppedRawHitCount 统计被丢弃 Finding 的原始命中数（RawCount），
// DroppedEffectiveHitCount 统计其有效命中数（Count），两者不得混用。
func TestSnapshotDroppedRawVsEffectiveHits(t *testing.T) {
	r := &rule.Rule{
		ID: "tok_rawcount", Name: "令牌", Tier: rule.TierA, Priority: 100, Sensitive: true,
		Pattern: regexp.MustCompile(`TOKEN_[A-Z]+`),
		Validate: func(text string, idx []int) *rule.Match {
			conf := 30
			lo := idx[0] - 6
			if lo < 0 {
				lo = 0
			}
			if strings.Contains(text[lo:idx[0]], "high") {
				conf = 90
			}
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: "same", Confidence: conf}
		},
	}
	opt := engine.Options{MinConfidence: 50, Fingerprint: stubFingerprint}
	eng := engine.New([]*rule.Rule{r}, opt)
	col := engine.NewCollector(opt)
	eng.ScanChunk(col, "src", "", "high TOKEN_AAAA low TOKEN_BBBB")
	if err := col.Err(); err != nil {
		t.Fatal(err)
	}
	if col.RawHits != 2 || col.EffectiveHits != 1 {
		t.Fatalf("前置统计异常: raw=%d eff=%d", col.RawHits, col.EffectiveHits)
	}
	efs := col.Findings()
	if len(efs) != 1 || efs[0].Count != 1 || efs[0].RawCount != 2 {
		t.Fatalf("Finding RawCount 异常: %+v", efs)
	}
	svc := &Service{cfg: Config{SessionSnapshotLimitBytes: 1}}
	snap := svc.buildSessionSnapshot(col, true)
	if len(snap.findings) != 0 || !snap.truncated || snap.droppedFindings != 1 {
		t.Fatalf("应整条截断: %+v", snap)
	}
	if snap.droppedEffectiveHits != 1 || snap.droppedRawHits != 2 {
		t.Fatalf("Dropped 统计错误: effective=%d raw=%d（期望 1/2）",
			snap.droppedEffectiveHits, snap.droppedRawHits)
	}
}
