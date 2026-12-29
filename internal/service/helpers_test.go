package service_test

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
	"cormorant/internal/store/sqlite"
)

// testSecret 32 字节测试密钥。
func testSecret() domain.SecretProvider {
	key := make([]byte, fingerprint.KeySize)
	_, _ = rand.Read(key)
	return fingerprint.StaticSecret(key)
}

func mustFP(t *testing.T) *fingerprint.Service {
	t.Helper()
	s, err := fingerprint.New(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newMemService(t *testing.T, cfg service.Config) *service.Service {
	t.Helper()
	s, err := service.New(memory.New(), mustFP(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newSQLiteService(t *testing.T, cfg service.Config) (*service.Service, *sqlite.Store) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "cormorant.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = st.Close()
		_ = os.Remove(path)
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	})
	s, err := service.New(st, mustFP(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, st
}

// bothServices 同一用例跑 Memory + SQLite。
func bothServices(t *testing.T, fn func(t *testing.T, s *service.Service)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { fn(t, newMemService(t, service.Config{})) })
	t.Run("sqlite", func(t *testing.T) {
		s, _ := newSQLiteService(t, service.Config{})
		fn(t, s)
	})
}

// writeTempFile 写临时扫描目标文件。
func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitDone(t *testing.T, s *service.Service, taskID domain.TaskID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.Wait(ctx, taskID); err != nil {
		t.Fatalf("Wait: %v", err)
	}
}

func mustCreate(t *testing.T, s *service.Service, req service.CreateTaskRequest) *service.TaskDTO {
	t.Helper()
	dto, err := s.CreateTask(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	return dto
}
