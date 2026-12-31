package sqlite_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// 多 Store 实例（模拟多 MCP 进程）同时写同一库：排队不丢数据。
func TestMultiInstanceConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "mcp.db")
	const writers, per = 4, 20
	stores := make([]*sqlite.Store, writers)
	for i := range stores {
		st, err := sqlite.Open(db)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		stores[i] = st
		defer st.Close()
	}
	var wg sync.WaitGroup
	errs := make(chan error, writers*per)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				task, err := domain.NewScanTask(domain.ScanTaskOption{
					Name: fmt.Sprintf("w%d-%d", w, i), InputType: domain.InputTypeFile,
					InputPath: "C:/tmp/x", EngineVersion: "0.3.1", RuleSetVersion: "v1", SchemaVersion: 1,
					Target: "example.edu.cn", SessionID: fmt.Sprintf("s-%d", w),
				})
				if err != nil {
					errs <- err
					return
				}
				u, err := stores[w].Begin(ctx)
				if err != nil {
					errs <- err
					return
				}
				if err := u.Tasks().Create(ctx, task); err != nil {
					_ = u.Rollback()
					errs <- err
					return
				}
				if err := u.Commit(); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write: %v", err)
	}
	u, err := stores[0].BeginReadOnly(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Rollback()
	tasks, err := u.Tasks().List(ctx, domain.TaskFilter{Target: "example.edu.cn", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != writers*per {
		t.Fatalf("tasks=%d want %d (lost writes)", len(tasks), writers*per)
	}
}
