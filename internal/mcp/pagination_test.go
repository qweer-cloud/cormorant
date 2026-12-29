package mcp

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

func TestCursorTimeFormatAndPtr(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	tm := time.Date(2026, 12, 26, 13, 20, 2, 123456789, loc)
	got := formatTime(tm)
	want := "2026-12-26T05:20:02.123456789Z"
	if got != want || len(got) != 30 {
		t.Fatalf("formatTime = %q，期望 %q（30 字符定宽）", got, want)
	}
	if formatTimePtr(nil) != nil {
		t.Fatalf("formatTimePtr(nil) 应返回 nil")
	}
	p := formatTimePtr(&tm)
	if p == nil || *p != want {
		t.Fatalf("formatTimePtr 非 nil 值错误: %v", p)
	}
}

func TestComputeFilterHashDeterministic(t *testing.T) {
	h1 := computeFilterHash(map[string]any{"b": 2, "a": []string{"x"}})
	h2 := computeFilterHash(map[string]any{"a": []string{"x"}, "b": 2})
	h3 := computeFilterHash(map[string]any{"a": []string{"y"}, "b": 2})
	if len(h1) != 64 || h1 != h2 || h1 == h3 {
		t.Fatalf("filter hash 长度/稳定性错误: %q %q %q", h1, h2, h3)
	}
	for _, c := range h1 {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("hash 非小写 hex: %q", h1)
		}
	}
}

func TestCursorEncodeDecodeRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 20, 2, 10000000, time.UTC)
	raw := encodeCursor("list_tasks", "0123456789abcdef", now, "01MARC0001")
	if strings.Contains(raw, "=") {
		t.Fatalf("RawURLEncoding 编码不应包含 '=': %q", raw)
	}
	dec, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatalf("游标非合法 base64url: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(dec, &m); err != nil {
		t.Fatalf("游标内部非 JSON: %v", err)
	}
	if m["v"] != float64(2) || m["t"] != "list_tasks" || m["h"] != "0123456789abcdef" || m["ns"] != formatTime(now) || m["id"] != "01MARC0001" {
		t.Fatalf("游标 JSON 字段名/值不符合契约: %v", m)
	}

	gotT, gotID, te := decodeCursor(raw, "list_tasks", "0123456789abcdef")
	if te != nil || !gotT.Equal(now) || gotID != "01MARC0001" {
		t.Fatalf("round-trip 失败: %v %q %v", gotT, gotID, te)
	}

	// 带 = padding 的标准 URL base64 兼容解码
	padded := base64.URLEncoding.EncodeToString(dec)
	_, _, te = decodeCursor(padded, "list_tasks", "0123456789abcdef")
	if te != nil {
		t.Fatalf("带 padding 游标应兼容解码: %v", te)
	}

	// D-11：无签名旧游标一律拒绝。
	altPayload := cursorPayload{V: 1, T: "list_tasks", H: "h", NS: "2026-12-26T05:20:02.1Z", ID: "id1"}
	altB, _ := json.Marshal(altPayload)
	altRaw := base64.RawURLEncoding.EncodeToString(altB)
	if _, _, te := decodeCursor(altRaw, "list_tasks", "h"); te == nil {
		t.Fatal("旧 v1 无签名游标应拒绝")
	}
}

func TestDecodeCursorErrors(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 20, 2, 0, time.UTC)
	raw := encodeCursor("list_tasks", "hashA", now, "id1")

	// wrong_tool 优先于 filter_changed
	_, _, te := decodeCursor(raw, "list_findings", "hashB")
	if te == nil || te.Code != "INVALID_CURSOR" || te.Message != "分页游标无效或与当前过滤条件不匹配，请不带 cursor 重新查询第一页。" {
		t.Fatalf("期望 INVALID_CURSOR 固定文案，实际 %+v", te)
	}
	if te.Details["reason"] != "wrong_tool" {
		t.Fatalf("期望 reason=wrong_tool，实际 %v", te.Details)
	}

	_, _, te = decodeCursor(raw, "list_tasks", "hashB")
	if te == nil || te.Code != "INVALID_CURSOR" || te.Details["reason"] != "filter_changed" {
		t.Fatalf("期望 reason=filter_changed，实际 %+v", te)
	}

	badV, _ := json.Marshal(cursorPayload{V: 3, T: "list_tasks", H: "hashA", NS: formatTime(now), ID: "id1"})
	badNS, _ := json.Marshal(cursorPayload{V: 1, T: "list_tasks", H: "hashA", NS: "not-a-time", ID: "id1"})
	badID, _ := json.Marshal(cursorPayload{V: 1, T: "list_tasks", H: "hashA", NS: formatTime(now), ID: ""})
	malformedCases := []string{
		"",
		strings.Repeat("a", 1025),
		"!!!not-base64!!!",
		base64.RawURLEncoding.EncodeToString([]byte("{broken json")),
		base64.RawURLEncoding.EncodeToString([]byte("null")),
		base64.RawURLEncoding.EncodeToString(badV),
		base64.RawURLEncoding.EncodeToString(badNS),
		base64.RawURLEncoding.EncodeToString(badID),
	}
	for i, mc := range malformedCases {
		_, _, te := decodeCursor(mc, "list_tasks", "hashA")
		if te == nil || te.Code != "INVALID_CURSOR" || te.Details["reason"] != "malformed" {
			t.Fatalf("malformed 用例 %d 期望 reason=malformed，实际 %+v", i, te)
		}
	}
}

func TestKeysetStartIndexTasksAndMultiPage(t *testing.T) {
	base := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	// 构造含相同时间戳的 10 条任务（ID 降序排列）
	buf := make([]service.TaskSummary, 10)
	for i := 0; i < 10; i++ {
		buf[i] = service.TaskSummary{
			ID:        domain.TaskID(strings.Repeat("0", 3) + string(rune('0'+i)) + "TASK"),
			CreatedAt: base.Add(-time.Duration(i/3) * time.Minute),
		}
	}
	sort.Slice(buf, func(i, j int) bool {
		if !buf[i].CreatedAt.Equal(buf[j].CreatedAt) {
			return buf[i].CreatedAt.After(buf[j].CreatedAt)
		}
		return string(buf[i].ID) > string(buf[j].ID)
	})

	hash := computeFilterHash(map[string]any{"limit_removed": true})
	// 逐页拉取（页大小 3），模拟游标记录被删除后的精确定位
	var collected []string
	var cur *string
	for page := 0; page < 10; page++ {
		start := 0
		if cur != nil {
			tm, id, te := decodeCursor(*cur, "list_tasks", hash)
			if te != nil {
				t.Fatalf("第 %d 页游标解码失败: %v", page, te)
			}
			start = keysetStartIndexTasks(buf, tm, id)
		}
		end := start + 3
		if end > len(buf) {
			end = len(buf)
		}
		for _, item := range buf[start:end] {
			collected = append(collected, string(item.ID))
		}
		if end == len(buf) {
			break
		}
		last := buf[end-1]
		c := encodeCursor("list_tasks", hash, last.CreatedAt, string(last.ID))
		cur = &c
	}
	if len(collected) != len(buf) {
		t.Fatalf("分页拼接条数 = %d，期望 %d（collected=%v）", len(collected), len(buf), collected)
	}
	seen := make(map[string]bool)
	for i, id := range collected {
		if seen[id] || id != string(buf[i].ID) {
			t.Fatalf("分页结果重复或顺序错乱: idx=%d id=%s", i, id)
		}
		seen[id] = true
	}

	// 游标指向一条已不存在的记录（时间落在 t0-1m 组与 t0-2m 组之间），严格后继应为下标 6
	deletedTime := base.Add(-90 * time.Second)
	if idx := keysetStartIndexTasks(buf, deletedTime, "DELETED-CURSOR-ID"); idx != 6 {
		t.Fatalf("已删除游标定位偏差: got %d want 6", idx)
	}
	// 同时间组内给定一个字典序大于组内全部 ID 的游标键，严格后继为本组首元素（下标 3）
	if idx := keysetStartIndexTasks(buf, buf[3].CreatedAt, "ZZZZZZZZ"); idx != 3 {
		t.Fatalf("同时间组内严格后继定位错误: got %d want 3", idx)
	}
	// 空切片与末尾游标
	if got := keysetStartIndexTasks(nil, base, "x"); got != 0 {
		t.Fatalf("空切片应返回 0，实际 %d", got)
	}
	lastT, lastID := buf[len(buf)-1].CreatedAt, string(buf[len(buf)-1].ID)
	if got := keysetStartIndexTasks(buf, lastT, lastID); got != len(buf) {
		t.Fatalf("末尾游标应返回 len(buf)=%d，实际 %d", len(buf), got)
	}
}

func TestKeysetStartIndexFindingsAndMultiPage(t *testing.T) {
	base := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	buf := make([]service.FindingDTO, 13)
	for i := 0; i < 13; i++ {
		buf[i] = service.FindingDTO{
			ID:      domain.FindingID("F" + strings.Repeat("0", 3) + string(rune('a'+i))),
			FoundAt: base.Add(time.Duration(i/4) * time.Second),
		}
	}
	sort.Slice(buf, func(i, j int) bool {
		if !buf[i].FoundAt.Equal(buf[j].FoundAt) {
			return buf[i].FoundAt.Before(buf[j].FoundAt)
		}
		return string(buf[i].ID) < string(buf[j].ID)
	})

	hash := computeFilterHash("finding-filter")
	var collected []string
	var cur *string
	pages := 0
	for {
		pages++
		start := 0
		if cur != nil {
			tm, id, te := decodeCursor(*cur, "list_findings", hash)
			if te != nil {
				t.Fatalf("游标解码失败: %v", te)
			}
			start = keysetStartIndexFindings(buf, tm, id)
		}
		end := start + 4
		if end > len(buf) {
			end = len(buf)
		}
		for _, item := range buf[start:end] {
			collected = append(collected, string(item.ID))
		}
		if end == len(buf) {
			break
		}
		last := buf[end-1]
		c := encodeCursor("list_findings", hash, last.FoundAt, string(last.ID))
		cur = &c
	}
	if pages != 4 {
		t.Fatalf("13 条按 4 条分页应有 4 页，实际 %d 页", pages)
	}
	wantIDs := make([]string, len(buf))
	for i, f := range buf {
		wantIDs[i] = string(f.ID)
	}
	if !reflect.DeepEqual(collected, wantIDs) {
		t.Fatalf("findings 多页拼接不一致: got %v want %v", collected, wantIDs)
	}
	// 已删除游标项定位：时间落在 t0+1s 组与 t0+2s 组之间，严格后继应为下标 8
	midT := base.Add(1500 * time.Millisecond)
	if gotIdx := keysetStartIndexFindings(buf, midT, "DELETED-ID"); gotIdx != 8 {
		t.Fatalf("findings 已删除游标定位偏差: got %d want 8", gotIdx)
	}
	// 同时间组内不存在比 "ZZZZ" 更大的 ID，故严格后继跳到下一时间组首（下标 8）
	if gotIdx := keysetStartIndexFindings(buf, buf[4].FoundAt, "ZZZZ"); gotIdx != 8 {
		t.Fatalf("findings 同时间组内严格后继定位错误: got %d want 8", gotIdx)
	}
}
