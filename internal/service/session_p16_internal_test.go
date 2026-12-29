package service

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
	"cormorant/internal/store/memory"
)

func newInternalService(t *testing.T, cfg Config) *Service {
	t.Helper()
	key := make([]byte, fingerprint.KeySize)
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(memory.New(), fp, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func internalBlockingRule(entered chan struct{}, release <-chan struct{}) *rule.Rule {
	var once sync.Once
	return &rule.Rule{
		ID: "test_slow_internal", Name: "阻塞规则", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`SLEEP`),
		Validate: func(text string, idx []int) *rule.Match {
			once.Do(func() { close(entered) })
			<-release
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
		},
	}
}

// TestSessionOpenNotExpiredWhileScanningExceedsTTL 确定性时钟：扫描耗时超过 TTL 且
// 尚未结束时触发会话操作（含 sweep），Open 会话不得提前 Expired/被清理；扫描完成后
// 仍可读取 Filled 结果，并从进入终态时刻起计算 TTL，之后才 Expired。
func TestSessionOpenNotExpiredWhileScanningExceedsTTL(t *testing.T) {
	t0 := time.Unix(100000, 0)
	var clockMu sync.Mutex
	cur := t0
	oldNow := now
	now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		cur = ts
		clockMu.Unlock()
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		unblock()
		now = oldNow
	}()

	const ttl = 10 * time.Minute
	s := newInternalService(t, Config{
		Rules:      []*rule.Rule{internalBlockingRule(entered, release)},
		SessionTTL: ttl,
	})
	ctx := context.Background()
	dto, err := s.CreateTask(ctx, CreateTaskRequest{Name: "ttl-open", InputType: domain.InputTypeText})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddInputs(ctx, dto.ID, []InputSpec{{Text: "SLEEP"}}); err != nil {
		t.Fatal(err)
	}
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}

	// 扫描进行中把时钟推进到超过 TTL：触发惰性清理/读取。
	beyond := t0.Add(ttl + time.Hour)
	setClock(beyond)
	if _, err := s.SessionFindings(ctx, dto.ID, sid, SessionFindingsOption{}); !errors.Is(err, ErrSessionNotReady) {
		t.Fatalf("超 TTL 的在途 Open 会话不得提前过期，应 ErrSessionNotReady，实际 %v", err)
	}
	// 另触发一次其他启动入口的 sweep。
	other, err := s.CreateTask(ctx, CreateTaskRequest{Name: "other", InputType: domain.InputTypeText})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddInputs(ctx, other.ID, []InputSpec{{Text: "noop"}}); err != nil {
		t.Fatal(err)
	}
	otherSid, err := s.StartScanWithSession(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherSid
	waitDoneCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
	if err := s.Wait(waitDoneCtx, other.ID); err != nil {
		cancelWait()
		t.Fatalf("other Wait: %v", err)
	}
	cancelWait()

	s.mu.Lock()
	sess := s.sessions[sid]
	s.mu.Unlock()
	if sess == nil {
		t.Fatal("在途 Open 会话不得被 TTL 清理删除")
	}
	if st := sess.stateSnapshot(); st != SessionStateOpen {
		t.Fatalf("Open 会话不得被 TTL 置为终态，实际 %s", st)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, SessionFindingsOption{}); !errors.Is(err, ErrSessionNotReady) {
		t.Fatalf("sweep 后 Open 会话仍应 ErrSessionNotReady，实际 %v", err)
	}

	// 放行扫描（此时假时钟仍为 beyond）；完成后进入 Filled，TTL 从终态时刻起算。
	unblock()
	doneCtx, cancelDone := context.WithTimeout(ctx, 5*time.Second)
	defer cancelDone()
	if err := s.Wait(doneCtx, dto.ID); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, SessionFindingsOption{})
	if err != nil {
		t.Fatalf("完成后会话应可读: %v", err)
	}
	if res.State != SessionStateFilled || !res.ScanComplete {
		t.Fatalf("完成后应为 Filled/ScanComplete=true，实际 state=%s scanComplete=%v", res.State, res.ScanComplete)
	}
	if len(res.Findings) == 0 {
		t.Fatal("完成后快照不应为空")
	}

	// 超过终态 TTL 后才过期。
	setClock(beyond.Add(ttl + time.Second))
	if _, err := s.SessionFindings(ctx, dto.ID, sid, SessionFindingsOption{}); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("终态后超过 TTL 应 ErrSessionExpired，实际 %v", err)
	}
}

// TestSessionOpenSurvivesSweepAndDeletion Open 会话即使超过任意时长也不参与
// TTL 过期/删除（只能由 publish/finalize/release 进入终态或显式释放）。
func TestSessionOpenSurvivesSweepAndDeletion(t *testing.T) {
	at := time.Unix(8000, 0)
	open := &session{id: "open", taskID: "t1", state: SessionStateOpen, ttl: time.Minute}
	s := &Service{cfg: Config{SessionTTL: time.Minute}, sessions: map[SessionID]*session{"open": open}}
	s.mu.Lock()
	s.sweepSessionsLocked(at.Add(24 * time.Hour))
	s.mu.Unlock()
	if _, ok := s.sessions["open"]; !ok {
		t.Fatal("Open 会话不得被 sweep 删除")
	}
	if st := open.stateSnapshot(); st != SessionStateOpen {
		t.Fatalf("Open 会话不得被 sweep 改状态，实际 %s", st)
	}
}

// TestSessionTTLStartsAtTerminalForAllPaths 所有进入终态的路径（publish / publish(nil, ...)
// 无快照 Failed/Cancelled / abortStart / Open 释放）统一从终态时刻开始计算 TTL，
// 到期转 Expired 并在 expireAt+TTL 后删除；Open 始终不参与清理。
func TestSessionTTLStartsAtTerminalForAllPaths(t *testing.T) {
	t0 := time.Unix(9000, 0)
	oldNow := now
	now = func() time.Time { return t0 }
	defer func() { now = oldNow }()

	const ttl = time.Minute
	expireAt := t0.Add(ttl)
	newSess := func(id SessionID) *session {
		return &session{id: id, taskID: "t1", state: SessionStateOpen, ttl: ttl}
	}
	p := newSess("publish")
	if err := p.publish(&snapshot{findings: []SessionFinding{}}, SessionStateFilled); err != nil {
		t.Fatal(err)
	}
	failed := newSess("failed-nosnap")
	_ = failed.publish(nil, SessionStateFailed)
	cancelled := newSess("cancelled-nosnap")
	_ = cancelled.publish(nil, SessionStateCancelled)
	aborted := newSess("aborted")
	aborted.abortStart()
	released := newSess("released")
	released.release(t0)
	open := newSess("open")

	all := []*session{p, failed, cancelled, aborted, released, open}
	s := &Service{cfg: Config{SessionTTL: ttl}, sessions: map[SessionID]*session{}}
	for _, sess := range all {
		if sess.state != SessionStateOpen && !sess.expireAt.Equal(expireAt) {
			t.Fatalf("会话 %s 终态 TTL 起点错误: expireAt=%v want=%v", sess.id, sess.expireAt, expireAt)
		}
		s.sessions[sess.id] = sess
	}

	// 到期前一刻：全部保持原状态，不删除。
	s.mu.Lock()
	s.sweepSessionsLocked(t0.Add(ttl - time.Second))
	s.mu.Unlock()
	for _, sess := range []*session{p, failed, cancelled, aborted} {
		if st := sess.stateSnapshot(); st == SessionStateExpired {
			t.Fatalf("会话 %s 未到期不得 Expired", sess.id)
		}
	}

	// 到达 expireAt：非 Released 的终态转 Expired 并清引用；Released/Open 不变。
	s.mu.Lock()
	s.sweepSessionsLocked(expireAt)
	s.mu.Unlock()
	for _, sess := range []*session{p, failed, cancelled, aborted} {
		if st := sess.stateSnapshot(); st != SessionStateExpired {
			t.Fatalf("会话 %s 到期应 Expired，实际 %s", sess.id, st)
		}
		sess.mu.Lock()
		if sess.snap != nil {
			t.Fatalf("会话 %s Expired 应清 snap", sess.id)
		}
		sess.mu.Unlock()
	}
	if st := released.stateSnapshot(); st != SessionStateReleased {
		t.Fatalf("Released 不得改写为 %s", st)
	}
	if st := open.stateSnapshot(); st != SessionStateOpen {
		t.Fatalf("Open 不得被 TTL 改写，实际 %s", st)
	}

	// expireAt+TTL：已过期/已释放会话被删除，仅 Open 保留。
	s.mu.Lock()
	s.sweepSessionsLocked(expireAt.Add(ttl))
	s.mu.Unlock()
	if len(s.sessions) != 1 {
		t.Fatalf("过期/释放会话应全部删除，仅剩 Open：%v", len(s.sessions))
	}
	if _, ok := s.sessions["open"]; !ok {
		t.Fatal("Open 会话不得被删除")
	}
}

// TestSessionGetRefReleaseConcurrentBarrier Get 取得快照引用后与 Release 并发：
// 在途副本必须完整（快照不可变），Release 后新读取返回 ErrSessionReleased。
func TestSessionGetRefReleaseConcurrentBarrier(t *testing.T) {
	at := time.Unix(5000, 0)
	snap := &snapshot{
		findings:     []SessionFinding{{Fingerprint: "fp1", Value: "SECRET"}},
		scanComplete: true,
	}
	sess := &session{id: "s1", taskID: "t1", state: SessionStateOpen, ttl: time.Minute}
	if err := sess.publish(snap, SessionStateFilled); err != nil {
		t.Fatal(err)
	}
	state, ref, err := sess.read(at)
	if err != nil || state != SessionStateFilled || ref != snap {
		t.Fatalf("read: state=%s ref=%v err=%v", state, ref, err)
	}

	start := make(chan struct{})
	copyDone := make(chan []SessionFinding, 1)
	relDone := make(chan struct{})
	go func() {
		<-start
		copyDone <- copySnapshotFindings(ref)
	}()
	go func() {
		<-start
		sess.release(at)
		close(relDone)
	}()
	close(start)

	got := <-copyDone
	<-relDone
	if len(got) != 1 || got[0].Value != "SECRET" {
		t.Fatalf("在途副本不完整: %+v", got)
	}
	if _, snap2, err := sess.read(at); !errors.Is(err, ErrSessionReleased) || snap2 != nil {
		t.Fatalf("Release 后读取应 ErrSessionReleased，实际 snap=%v err=%v", snap2, err)
	}
}

// TestSessionPublishReleaseConcurrentBarrier Set 与 Release 并发：使用 barrier 同时起跑，
// 任意线性化顺序下终态均为 Released 且 snap 已清引用，发布要么成功要么被丢弃。
func TestSessionPublishReleaseConcurrentBarrier(t *testing.T) {
	for round := 0; round < 30; round++ {
		at := time.Unix(5100+int64(round), 0)
		sess := &session{id: "s", taskID: "t", state: SessionStateOpen, ttl: time.Minute}
		snap := &snapshot{findings: []SessionFinding{{Fingerprint: "fp"}}, scanComplete: true}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var pubErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			pubErr = sess.publish(snap, SessionStateFilled)
		}()
		go func() {
			defer wg.Done()
			<-start
			sess.release(at)
		}()
		close(start)
		wg.Wait()

		if pubErr != nil && !errors.Is(pubErr, ErrSessionClosed) {
			t.Fatalf("round %d: 发布错误 %v", round, pubErr)
		}
		if st := sess.stateSnapshot(); st != SessionStateReleased {
			t.Fatalf("round %d: 终态应为 Released，实际 %s", round, st)
		}
		sess.mu.Lock()
		if sess.snap != nil {
			t.Fatalf("round %d: Released 必须清空 snap 引用", round)
		}
		sess.mu.Unlock()
	}
}

// TestSessionRepeatedFinalizeIdempotent 重复/并发终结（publish/publish(nil, ...)/release/expire）：
// 终态吸收、终态只写一次、无 panic/数据竞争、snap 引用最终清空。
func TestSessionRepeatedFinalizeIdempotent(t *testing.T) {
	at := time.Unix(6000, 0)
	sess := &session{id: "s", taskID: "t", state: SessionStateOpen, ttl: time.Minute}
	first := &snapshot{findings: []SessionFinding{{Fingerprint: "first"}}, scanComplete: true}
	if err := sess.publish(first, SessionStateFilled); err != nil {
		t.Fatal(err)
	}
	// 首次发布后，重复 publish/publish(nil, ...) 不得改写状态或快照。
	if err := sess.publish(&snapshot{findings: []SessionFinding{{Fingerprint: "second"}}}, SessionStateFailed); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("重复发布应 ErrSessionClosed，实际 %v", err)
	}
	_ = sess.publish(nil, SessionStateCancelled)
	if st := sess.stateSnapshot(); st != SessionStateFilled {
		t.Fatalf("重复终结不得改写首个终态，实际 %s", st)
	}

	// 并发 release/expire/publish/finalize：barrier 同时起跑，无竞争且终态吸收。
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			switch i % 4 {
			case 0:
				_ = sess.publish(&snapshot{findings: []SessionFinding{{Fingerprint: "late"}}}, SessionStateFailed)
			case 1:
				_ = sess.publish(nil, SessionStateFailed)
			case 2:
				sess.release(at)
			case 3:
				sess.mu.Lock()
				sess.expireLocked(at.Add(time.Hour))
				sess.mu.Unlock()
			}
		}(i)
	}
	close(start)
	wg.Wait()
	st := sess.stateSnapshot()
	if st != SessionStateReleased && st != SessionStateExpired {
		t.Fatalf("并发终结后终态应为 Released/Expired，实际 %s", st)
	}
	sess.mu.Lock()
	snapNil := sess.snap == nil
	sess.mu.Unlock()
	if !snapNil {
		t.Fatal("终态吸收后 snap 引用应已清空")
	}
	// 再重复终结保持稳定。
	sess.release(at)
	_ = sess.publish(nil, SessionStateFailed)
	if got := sess.stateSnapshot(); got != st {
		t.Fatalf("重复终结改写了终态：%s -> %s", st, got)
	}
}

// TestSessionTTLSweepReadConcurrentBarrier TTL 清理与读取并发：读取要么在过期前拿到
// 完整快照引用，要么 ErrSessionExpired；清理完成后会话为 Expired 且清空快照引用。
func TestSessionTTLSweepReadConcurrentBarrier(t *testing.T) {
	at := time.Unix(7000, 0)
	snap := &snapshot{findings: []SessionFinding{{Fingerprint: "fp"}}, scanComplete: true}
	sess := &session{id: "s", taskID: "t", state: SessionStateOpen, ttl: time.Minute}
	if err := sess.publish(snap, SessionStateFilled); err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	sess.expireAt = at.Add(-time.Second)
	sess.mu.Unlock()
	s := &Service{
		cfg:      Config{SessionTTL: time.Minute},
		sessions: map[SessionID]*session{"s": sess},
	}

	type readRes struct {
		state SessionState
		ref   *snapshot
		err   error
	}
	start := make(chan struct{})
	readCh := make(chan readRes, 1)
	sweepDone := make(chan struct{})
	go func() {
		<-start
		s.mu.Lock()
		s.sweepSessionsLocked(at)
		s.mu.Unlock()
		close(sweepDone)
	}()
	go func() {
		<-start
		st, ref, err := sess.read(at)
		readCh <- readRes{st, ref, err}
	}()
	close(start)
	rr := <-readCh
	<-sweepDone

	if rr.err == nil {
		if rr.state != SessionStateFilled || rr.ref != snap {
			t.Fatalf("过期前读取应拿到完整引用: state=%s ref=%p", rr.state, rr.ref)
		}
	} else if !errors.Is(rr.err, ErrSessionExpired) {
		t.Fatalf("读取错误应仅可能为 ErrSessionExpired，实际 %v", rr.err)
	}
	s.mu.Lock()
	cur := s.sessions["s"]
	s.mu.Unlock()
	if cur == nil {
		t.Fatal("到期但仍在保留宽限期的会话不得被删除")
	}
	if st := cur.stateSnapshot(); st != SessionStateExpired {
		t.Fatalf("清理后状态应为 Expired，实际 %s", st)
	}
	cur.mu.Lock()
	if cur.snap != nil {
		t.Fatal("Expired 必须清空 snap 引用")
	}
	cur.mu.Unlock()
}
