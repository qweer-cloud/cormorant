package service

import (
	"errors"
	"testing"

	"cormorant/internal/domain"
)

func TestMigrateCandidatesRetiredHit(t *testing.T) {
	var migrated domain.FingerprintValue
	err := migrateCandidates(
		[]domain.FingerprintValue{"new", "old1", "old2"}, "new",
		func(v domain.FingerprintValue) bool { return v == "old2" },
		func(old domain.FingerprintValue) error { migrated = old; return nil })
	if err != nil || migrated != "old2" {
		t.Fatalf("应迁移 old2: err=%v migrated=%s", err, migrated)
	}
	// 无退役命中不迁移
	called := false
	_ = migrateCandidates([]domain.FingerprintValue{"new"}, "new",
		func(domain.FingerprintValue) bool { return true },
		func(domain.FingerprintValue) error { called = true; return nil })
	if called {
		t.Fatal("当前钥不应迁移")
	}
	// 迁移错误保留链
	sentinel := errors.New("boom")
	err = migrateCandidates([]domain.FingerprintValue{"old"}, "new",
		func(domain.FingerprintValue) bool { return true },
		func(domain.FingerprintValue) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误链丢失: %v", err)
	}
}
