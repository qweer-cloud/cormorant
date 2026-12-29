package service

import (
	"errors"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/input"
)

// Z1-B 内部防御：同一 ScanInput.ID 对应多个执行单元必须失败关闭（不覆盖）。
func TestZ1ValidateUnitIDsRejectsDuplicate(t *testing.T) {
	idA := domain.InputID("INPUT-A")
	idB := domain.InputID("INPUT-B")

	dup := []inputUnit{
		{inputID: idA, path: "/file/same.txt", sha256: "hash-file", chunks: []input.Chunk{{Source: string(idA), Text: "file"}}},
		{inputID: idA, path: "text-label", sha256: "hash-text", chunks: []input.Chunk{{Source: string(idA), Text: "text"}}},
	}
	if err := validateUnitIDs(dup); !errors.Is(err, ErrInputIdentityConflict) {
		t.Fatalf("validateUnitIDs 重复 ID 错误=%v，期望 ErrInputIdentityConflict", err)
	}
	if _, _, err := indexUnits(dup); !errors.Is(err, ErrInputIdentityConflict) {
		t.Fatalf("indexUnits 重复 ID 错误=%v，期望 ErrInputIdentityConflict", err)
	}

	emptyID := []inputUnit{{inputID: "", path: "x"}}
	if err := validateUnitIDs(emptyID); err == nil {
		t.Fatal("空 InputID 应被拒绝")
	}
	if _, _, err := indexUnits(emptyID); err == nil {
		t.Fatal("indexUnits 空 InputID 应被拒绝")
	}

	// 不同 ID + 相同 Path + 相同内容哈希：合法，索引保留两条。
	diffIDs := []inputUnit{
		{inputID: idA, path: "/same.txt", sha256: "same-hash", chunks: []input.Chunk{{Source: string(idA), Text: "same"}}},
		{inputID: idB, path: "/same.txt", sha256: "same-hash", chunks: []input.Chunk{{Source: string(idB), Text: "same"}}},
	}
	if err := validateUnitIDs(diffIDs); err != nil {
		t.Fatalf("不同 ID 同 Path 应合法: %v", err)
	}
	byKey, chunks, err := indexUnits(diffIDs)
	if err != nil {
		t.Fatal(err)
	}
	if len(byKey) != 2 || len(chunks) != 2 {
		t.Fatalf("byKey=%d chunks=%d，期望 2/2", len(byKey), len(chunks))
	}
	if byKey[string(idA)].sha256 != "same-hash" || byKey[string(idB)].sha256 != "same-hash" {
		t.Errorf("索引哈希错误: %+v", byKey)
	}

	// 单个有效单元产生多个 Chunk：合法（同一 InputID）。
	multiChunk := makeInputUnit(idA, "/traffic.har", "har-hash", []input.Chunk{
		{Source: "/traffic.har", Path: "entries[0].request.url", Text: "a"},
		{Source: "/traffic.har", Path: "entries[1].request.url", Text: "b"},
	})
	if err := validateUnitIDs([]inputUnit{multiChunk}); err != nil {
		t.Fatalf("单单元多 Chunk 应合法: %v", err)
	}
	byKey, chunks, err = indexUnits([]inputUnit{multiChunk})
	if err != nil {
		t.Fatal(err)
	}
	if len(byKey) != 1 || len(chunks) != 2 {
		t.Fatalf("byKey=%d chunks=%d，期望 1/2", len(byKey), len(chunks))
	}
	for i, ch := range chunks {
		if ch.Source != string(idA) {
			t.Errorf("chunk[%d].Source=%q，期望 %q", i, ch.Source, idA)
		}
	}
}
