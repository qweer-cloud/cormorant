package service

import (
	"context"

	"cormorant/internal/domain"
)

// 测试后门（仅 test 构建可见）：观察 Service 运行时资源清理状态（D6）。

// RunCount 返回当前活跃运行句柄数（runs 表大小）。
func (s *Service) RunCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.runs)
}

// SessionCountForTest 返回当前会话表条目数（验证普通 StartScan 不创建会话、
// 启动失败/取消无残留会话）。
func (s *Service) SessionCountForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// TextPayloadCount 返回驻留内存的文本载荷总数（texts 明文缓冲）。
func (s *Service) TextPayloadCount() int {
	s.textMu.Lock()
	defer s.textMu.Unlock()
	n := 0
	for _, v := range s.texts {
		n += len(v)
	}
	return n
}

// SubCount 返回当前订阅表中的通道总数。
func (s *Service) SubCount() int {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	n := 0
	for _, m := range s.subs {
		n += len(m)
	}
	return n
}

// SetPreLoadHook 设置 resolveInputs 读 texts 前的测试钩子（N2 同步屏障）。
// 必须在 StartScan 之前调用（happens-before 经 goroutine 创建建立）。
func (s *Service) SetPreLoadHook(fn func()) {
	s.preLoadHook = fn
}

// SetPreStartTxHook 设置 StartScan 注册 runs 句柄后、启动事务前的测试钩子（X1 同步屏障）。
// 必须在 StartScan 之前调用。
func (s *Service) SetPreStartTxHook(fn func()) {
	s.preStartTxHook = fn
}

// SetPreWaitHook 设置 Wait 取得运行句柄后、进入 select 前的测试钩子（Y1 同步屏障）。
// 必须在 Wait 之前调用。
func (s *Service) SetPreWaitHook(fn func()) {
	s.preWaitHook = fn
}

// SetPreSessionCopyHook 设置 SessionFindings 取得快照引用后、深拷贝前的测试钩子
// （确定性覆盖 Get 取 ref 后与 Release 并发）。必须在读取前调用。
func (s *Service) SetPreSessionCopyHook(fn func()) {
	s.preSessionCopyHook = fn
}

// SetPostScanCompleteHook 设置 scan 阶段完整结束并进入不可取消阶段后、后续持久化前
// 的测试钩子（确定性覆盖扫描完成与 Cancel 竞争）。必须在 StartScan 之前调用。
func (s *Service) SetPostScanCompleteHook(fn func()) {
	s.postScanCompleteHook = fn
}

// SetPreStartRegisterHook 设置 StartScan 进入注册等待/登记循环前的测试钩子
// （验证 Cancel 无句柄分支与注册的串行顺序）。必须在 StartScan 之前调用。
func (s *Service) SetPreStartRegisterHook(fn func()) {
	s.preStartRegisterHook = fn
}

// SetPostCancelNilLookupHook 设置 Cancel 在无活跃句柄分支登记取消标记后、取消事务前
// 的测试钩子（测试取消决策期间 StartScan 不得注册）。必须在 Cancel 之前调用。
func (s *Service) SetPostCancelNilLookupHook(fn func()) {
	s.postCancelNilLookupHook = fn
}

// SetPreCancelPhaseLockHook 设置 Cancel 有活跃句柄、锁 phaseMu 前的测试钩子。
func (s *Service) SetPreCancelPhaseLockHook(fn func()) {
	s.preCancelPhaseLockHook = fn
}

// SetPreScanCompleteHook 设置 scan 完成 chunk/col.Err 检查后、markScanComplete 前
// 的测试钩子（确定性覆盖 Cancel 先于扫描完成）。必须在 StartScan 之前调用。
func (s *Service) SetPreScanCompleteHook(fn func()) {
	s.preScanCompleteHook = fn
}

// SetPostTerminalClaimHook 设置终态收尾持 phaseMu 取得终态权后、写 Task 前的测试钩子。
// 必须在 StartScan 之前调用。
func (s *Service) SetPostTerminalClaimHook(fn func()) {
	s.postTerminalClaimHook = fn
}

// SetPostTerminalTaskWriteHook 设置终态 Task 写入后、Session 终态发布前（仍持 phaseMu）
// 的测试钩子。必须在 StartScan 之前调用。
func (s *Service) SetPostTerminalTaskWriteHook(fn func()) {
	s.postTerminalTaskWriteHook = fn
}

// FinishRunForTest 对指定任务的当前句柄重复调用 finishRun（Y1：验证 done 单次关闭 /
// 错误先写入后关闭 / 重复调用幂等）。返回是否找到句柄。
func (s *Service) FinishRunForTest(taskID domain.TaskID, err error) bool {
	s.mu.Lock()
	h := s.runs[taskID]
	s.mu.Unlock()
	if h == nil {
		return false
	}
	h.finishRun(err)
	h.finishRun(err)
	return true
}

// CleanupRunForTest 对指定任务的当前句柄重复调用 cleanupRun（Y1：验证回收幂等与
// 不误删其他任务句柄）。返回是否找到句柄。
func (s *Service) CleanupRunForTest(taskID domain.TaskID) bool {
	s.mu.Lock()
	h := s.runs[taskID]
	s.mu.Unlock()
	if h == nil {
		return false
	}
	s.cleanupRun(taskID, h)
	s.cleanupRun(taskID, h)
	return true
}

// RunHandleDoneForTest 返回指定任务当前句柄的 done 是否已关闭（不存在返回 exists=false）。
func (s *Service) RunHandleDoneForTest(taskID domain.TaskID) (exists, closed bool) {
	s.mu.Lock()
	h := s.runs[taskID]
	s.mu.Unlock()
	if h == nil {
		return false, false
	}
	select {
	case <-h.done:
		return true, true
	default:
		return true, false
	}
}

// ListEvidenceForTest 返回任务全部 Evidence 归属记录（X2 断言用）。
func (s *Service) ListEvidenceForTest(taskID domain.TaskID) ([]domain.EvidenceRecord, error) {
	var out []domain.EvidenceRecord
	err := s.withTx(context.Background(), func(uow domain.UnitOfWork) error {
		evs, err := uow.Evidence().ListByTask(context.Background(), taskID)
		if err != nil {
			return err
		}
		for _, e := range evs {
			out = append(out, e.Record())
		}
		return nil
	})
	return out, err
}

// SetPostStartTxHook 设置 StartScan 启动事务提交后、Running 事件前的测试钩子。
func (s *Service) SetPostStartTxHook(fn func()) { s.postStartTxHook = fn }
