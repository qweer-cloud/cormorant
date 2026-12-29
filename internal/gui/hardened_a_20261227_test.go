//go:build windows

package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/engine"
)

// B22: 降序排序相等元素保持稳定序，不得双向 less。
func TestHardenedSortDescendingStable(t *testing.T) {
	m := &resultModel{items: []*engine.Finding{
		{Value: "b", Confidence: 90},
		{Value: "a", Confidence: 90},
		{Value: "c", Confidence: 80},
	}}
	if err := m.Sort(3, sortDescending); err != nil {
		t.Fatal(err)
	}
	if m.items[0].Value != "b" || m.items[1].Value != "a" || m.items[2].Value != "c" {
		t.Fatalf("降序相等元素顺序不稳定: %s %s %s", m.items[0].Value, m.items[1].Value, m.items[2].Value)
	}
	if err := m.Sort(3, sortAscending); err != nil {
		t.Fatal(err)
	}
	if m.items[0].Value != "c" {
		t.Fatalf("升序异常: %s", m.items[0].Value)
	}
}

// B23: ExportDir 文件名带时间戳且不覆盖已有文件。
func TestHardenedExportDirUnique(t *testing.T) {
	dir := t.TempDir()
	p1, err := ExportDir(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(p1), "cormorant-report-") || !strings.HasSuffix(p1, ".csv") {
		t.Fatalf("导出文件名异常: %s", p1)
	}
	if err := os.WriteFile(p1, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2, err := ExportDir(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p2 == p1 {
		t.Fatalf("重复导出仍覆盖固定名: %s", p2)
	}
}
