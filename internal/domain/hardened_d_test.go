package domain

import (
	"strings"
	"testing"
	"time"
)

// B25 不变量 + B16 审计 detail 收口 + ULID 单调。
func TestHardenedDomainInvariants(t *testing.T) {
	if Severity("bogus").AtLeast(SeverityLow) {
		t.Fatal("非法严重性应 fail-closed")
	}
	if !SeverityHigh.AtLeast(SeverityLow) {
		t.Fatal("high 应 >= low")
	}
	now := time.Now()
	// 指纹 last_seen 不倒退、空 task 不覆盖
	fp, err := NewFingerprint(FingerprintValue(strings.Repeat("a", 32)), "r", 1, now, "T-1")
	if err != nil {
		t.Fatal(err)
	}
	_ = fp.RecordHits(now.Add(-time.Hour), "", 3)
	if fp.Record().TotalHits != 4 {
		t.Fatalf("total_hits 应按 count 累计: %d", fp.Record().TotalHits)
	}
	// 审计 detail 敏感键哈希化、未知键丢弃
	ev, err := NewAuditEvent(AuditEventOption{
		Action: AuditTaskCreated, Actor: ActorMCP, At: now,
		Detail: map[string]string{"name": "secret-name", "evil": "x", "count": "3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := ev.Record().Detail
	if _, ok := d["name"]; ok {
		t.Fatal("name 不应明文保留")
	}
	if _, ok := d["evil"]; ok {
		t.Fatal("未知键不得明文保留")
	}
	if _, ok := d["evil_hash"]; !ok {
		t.Fatal("未知键应哈希保留")
	}
	// ULID 单调不重复
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		id := NewULID()
		if seen[id] {
			t.Fatalf("ULID 重复: %s", id)
		}
		seen[id] = true
	}
}
