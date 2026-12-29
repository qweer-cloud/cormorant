package service

import (
	"sync"
	"time"

	"cormorant/internal/domain"
)

// EventType 任务事件种类。
type EventType string

const (
	// EventStatus 任务状态变化。
	EventStatus EventType = "task.status"
	// EventProgress 进度快照更新。
	EventProgress EventType = "task.progress"
	// EventBatch 一批结果已落库。
	EventBatch EventType = "task.batch"
)

// 事件投递策略：
//   - 缓冲 32；进度/批次事件非阻塞投递，缓冲满即丢弃（慢消费者不阻塞扫描 Worker）；
//   - 终态 EventStatus 在缓冲满时有界阻塞至多 terminalEmitTimeout；
//   - emit 先在 subMu 下快照订阅者再锁外逐个投递（B10），慢订阅者不挡
//     Subscribe/remove/closeSubs；每个订阅自带 mu 串行化 send 与 close，
//     保证不 send-on-closed、恰好关闭一次；
//   - 终态事件每任务只发一次并保留重放（B11）：终态后 Subscribe 立即收到
//     终态事件并关闭；运行中 Subscribe 重放最近事件，避免错过 Running。
const (
	subBuffer           = 32
	terminalEmitTimeout = 500 * time.Millisecond
	maxLastEvents       = 1024
)

// Event 任务生命周期事件（GUI/调用方订阅）。
type Event struct {
	Type   EventType         `json:"type"`
	TaskID domain.TaskID     `json:"task_id"`
	Status domain.TaskStatus `json:"status"`
	// 进度字段（EventProgress/EventBatch 时有值）。
	TotalInputs int `json:"total_inputs,omitempty"`
	Processed   int `json:"processed,omitempty"`
	Findings    int `json:"findings,omitempty"`
	RawHits     int `json:"raw_hits,omitempty"`
	// FailReason 状态变为 Failed/Cancelled 时有值。
	FailReason string    `json:"fail_reason,omitempty"`
	At         time.Time `json:"at"`
}

type subscription struct {
	ch     chan Event
	mu     sync.Mutex
	closed bool
}

// deliver 向单个订阅投递；terminal 时有界阻塞。返回是否已关闭。
func (sub *subscription) deliver(ev Event, terminal bool, deadline time.Time) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	if terminal {
		timer := time.NewTimer(time.Until(deadline))
		select {
		case sub.ch <- ev:
		case <-timer.C:
		}
		timer.Stop()
		return
	}
	select {
	case sub.ch <- ev:
	default:
	}
}

func (sub *subscription) close() {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if !sub.closed {
		sub.closed = true
		close(sub.ch)
	}
}

// Subscribe 订阅指定任务事件。返回只读通道与取消函数。
//
// 契约：取消函数幂等且并发安全；任务已终态时立即重放终态事件并关闭通道
// （B11，不再永不关闭）；运行中重放最近事件。事件不携带敏感值。
func (s *Service) Subscribe(taskID domain.TaskID) (<-chan Event, func()) {
	ch := make(chan Event, subBuffer)
	sub := &subscription{ch: ch}
	s.subMu.Lock()
	if last, ok := s.lastEvents[taskID]; ok && last.Type == EventStatus && last.Status.IsTerminal() {
		s.subMu.Unlock()
		ch <- last
		close(ch)
		return ch, func() {}
	}
	id := s.nextID
	s.nextID++
	if s.subs[taskID] == nil {
		s.subs[taskID] = make(map[int]*subscription)
	}
	s.subs[taskID][id] = sub
	last, hasLast := s.lastEvents[taskID]
	s.subMu.Unlock()
	if hasLast {
		// 重放最近事件（非终态），补齐 Start 后订阅错过的 Running/进度。
		sub.deliver(last, false, time.Time{})
	}
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.removeSub(taskID, id)
		})
	}
	return ch, cancel
}

func (s *Service) removeSub(taskID domain.TaskID, id int) {
	s.subMu.Lock()
	var sub *subscription
	if m := s.subs[taskID]; m != nil {
		sub = m[id]
		delete(m, id)
		if len(m) == 0 {
			delete(s.subs, taskID)
		}
	}
	s.subMu.Unlock()
	if sub != nil {
		sub.close()
	}
}

// closeSubs 任务结束时关闭该任务的全部订阅通道（与 cancel 幂等）。
func (s *Service) closeSubs(taskID domain.TaskID) {
	s.subMu.Lock()
	m := s.subs[taskID]
	delete(s.subs, taskID)
	s.subMu.Unlock()
	for _, sub := range m {
		sub.close()
	}
}

func (s *Service) emit(taskID domain.TaskID, ev Event) {
	ev.TaskID = taskID
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	terminal := ev.Type == EventStatus && ev.Status.IsTerminal()
	s.subMu.Lock()
	if prev, ok := s.lastEvents[taskID]; ok &&
		prev.Type == EventStatus && prev.Status.IsTerminal() {
		// 终态只发一次（B11）：Cancel 与 completeExecution 的重复终态在此抑制；
		// 终态之后的非终态事件同样抑制。
		s.subMu.Unlock()
		return
	}
	if _, ok := s.lastEvents[taskID]; !ok {
		s.lastEventKeys = append(s.lastEventKeys, taskID)
		if len(s.lastEventKeys) > maxLastEvents {
			evict := s.lastEventKeys[0]
			s.lastEventKeys = s.lastEventKeys[1:]
			delete(s.lastEvents, evict)
		}
	}
	s.lastEvents[taskID] = ev
	subs := make([]*subscription, 0, len(s.subs[taskID]))
	for _, sub := range s.subs[taskID] {
		subs = append(subs, sub)
	}
	s.subMu.Unlock()
	deadline := time.Now().Add(terminalEmitTimeout)
	for _, sub := range subs {
		sub.deliver(ev, terminal, deadline)
	}
}
