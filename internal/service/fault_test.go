package service_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"cormorant/internal/domain"
)

// errInjected 故障注入返回的错误（D7/D8 测试）。
var errInjected = errors.New("fault: 注入故障")

// faultStore 包装 domain.Store，按条件注入故障。只影响被包装的调用路径，
// 用于验证 Service 在持久化失败下的行为（终态落库失败 D7 / 批量部分失败 D8）。
type faultStore struct {
	domain.Store
	failTerminalSave atomic.Bool  // true：Tasks().Save 终态任务时失败（D7）
	failStartSave    atomic.Bool  // true：Tasks().Save Pending→Running（启动事务）时失败（Y1）
	failFindingAt    atomic.Int64 // >0：第 N 次 Findings().Create 失败（D8）；0=关闭
	findingCalls     atomic.Int64
}

func newFaultStore(inner domain.Store) *faultStore {
	return &faultStore{Store: inner}
}

func (f *faultStore) Begin(ctx context.Context) (domain.UnitOfWork, error) {
	uow, err := f.Store.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &faultUow{UnitOfWork: uow, fs: f}, nil
}

type faultUow struct {
	domain.UnitOfWork
	fs *faultStore
}

func (u *faultUow) Tasks() domain.TaskRepository {
	return &faultTasks{TaskRepository: u.UnitOfWork.Tasks(), fs: u.fs}
}

func (u *faultUow) Findings() domain.FindingRepository {
	return &faultFindings{FindingRepository: u.UnitOfWork.Findings(), fs: u.fs}
}

type faultTasks struct {
	domain.TaskRepository
	fs *faultStore
}

func (t *faultTasks) Save(ctx context.Context, task *domain.ScanTask) error {
	if t.fs.failTerminalSave.Load() && task.Status().IsTerminal() {
		return errInjected
	}
	if t.fs.failStartSave.Load() && task.Status() == domain.TaskStatusRunning {
		return errInjected
	}
	return t.TaskRepository.Save(ctx, task)
}

type faultFindings struct {
	domain.FindingRepository
	fs *faultStore
}

func (r *faultFindings) Create(ctx context.Context, f *domain.Finding) error {
	n := r.fs.findingCalls.Add(1)
	if at := r.fs.failFindingAt.Load(); at > 0 && n >= at {
		return errInjected
	}
	return r.FindingRepository.Create(ctx, f)
}

// createOrphanRunning 直接经 Store 制造一个 Running 任务（无活跃 Worker），
// 模拟进程异常退出遗留的残留任务（D2）。
func createOrphanRunning(t *testing.T, store domain.Store) domain.TaskID {
	t.Helper()
	ctx := context.Background()
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		InputType:      domain.InputTypeText,
		EngineVersion:  "v",
		RuleSetVersion: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	uow, err := store.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Tasks().Create(ctx, task); err != nil {
		_ = uow.Rollback()
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		_ = uow.Rollback()
		t.Fatal(err)
	}
	if err := uow.Tasks().Save(ctx, task); err != nil {
		_ = uow.Rollback()
		t.Fatal(err)
	}
	if err := uow.Commit(); err != nil {
		t.Fatal(err)
	}
	return task.ID()
}
