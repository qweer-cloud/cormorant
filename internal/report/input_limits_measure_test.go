package report_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cormorant/internal/input"
)

// TestInputManySmallFilesMeasurement E 跨模块只读测量：大量约 2KB 小文件目录加载。
// 常规测试默认跑 200 个文件的快速冒烟（避免 Windows 下创建/清理数千目录项拖慢套件）；
// 设置 CORMORANT_E_PERF_FULL=1 时跑完整 2,000 个文件规模并打印精确驻留内存/耗时。
// 不修改 input 包全局预算变量，使用独立 NewBudget 并 Close。
func TestInputManySmallFilesMeasurement(t *testing.T) {
	nFiles := 200
	if os.Getenv("CORMORANT_E_PERF_FULL") == "1" {
		nFiles = 2000
	}
	dir := t.TempDir()
	line := "name=service-account; token_ref=demo-not-secret; value="
	// 先写 20 个约 2KB 模板文件，再用 NTFS 硬链接生成目录项（不支持硬链接时回退写文件）。
	const nTemplates = 20
	tmplDir := t.TempDir()
	tmplPaths := make([]string, nTemplates)
	for i := 0; i < nTemplates; i++ {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("// template %d\n", i))
		for sb.Len() < 1900 {
			sb.WriteString(line)
			sb.WriteString(fmt.Sprint(i))
			sb.WriteByte('\n')
		}
		p := filepath.Join(tmplDir, fmt.Sprintf("tmpl_%02d.dat", i))
		if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("写模板文件失败: %v", err)
		}
		tmplPaths[i] = p
	}

	setupStart := time.Now()
	for i := 0; i < nFiles; i++ {
		dst := filepath.Join(dir, fmt.Sprintf("f_%04d.txt", i))
		src := tmplPaths[i%nTemplates]
		if err := os.Link(src, dst); err != nil {
			data, rerr := os.ReadFile(src)
			if rerr != nil {
				t.Fatalf("读取模板失败: %v", rerr)
			}
			if werr := os.WriteFile(dst, data, 0o600); werr != nil {
				t.Fatalf("写测试文件失败: %v", werr)
			}
		}
	}
	setupDur := time.Since(setupStart)

	runtime.GC()
	var msBefore, msAfterLoad, msAfterGC runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	b := input.NewBudget()
	start := time.Now()
	srcs, err := input.LoadPathSourcesBudget(context.Background(), dir, b)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&msAfterLoad)
	runtime.GC()
	runtime.ReadMemStats(&msAfterGC)
	b.Close()
	if err != nil {
		t.Fatalf("LoadPathSourcesBudget: %v", err)
	}

	totalChunks, nonEmptyFiles := 0, 0
	var rawBytes, textBytes, approxStructBytes int64
	for _, s := range srcs {
		rawBytes += s.Size
		if len(s.Chunks) > 0 {
			nonEmptyFiles++
		}
		for _, c := range s.Chunks {
			textBytes += int64(len(c.Text))
			approxStructBytes += int64(len(c.Source) + len(c.Path) + len(c.OriginPath))
		}
		totalChunks += len(s.Chunks)
		approxStructBytes += int64(128 + len(s.Path) + len(s.SHA256) + 24*len(s.Chunks))
	}
	t.Logf("%d 个约 2KB 小文件测量: 建目录项耗时=%v, 加载耗时=%v, 返回 FileSource=%d (含 Chunk 的 %d), 总 Chunk=%d, 原始字节=%d B (%.2f MiB), 解码文本字节=%d B (%.2f MiB), 估算驻留切片/结构字节≈%d B (%.2f MiB), 加载后未 GC HeapAlloc 增量=%d B, GC 后驻留 HeapAlloc 增量=%d B, TotalAlloc 分配总量=%d B (%.2f MiB)",
		nFiles, setupDur, elapsed, len(srcs), nonEmptyFiles, totalChunks, rawBytes, float64(rawBytes)/(1<<20), textBytes, float64(textBytes)/(1<<20),
		approxStructBytes, float64(approxStructBytes)/(1<<20), int64(msAfterLoad.HeapAlloc)-int64(msBefore.HeapAlloc),
		int64(msAfterGC.HeapAlloc)-int64(msBefore.HeapAlloc), msAfterLoad.TotalAlloc-msBefore.TotalAlloc, float64(msAfterLoad.TotalAlloc-msBefore.TotalAlloc)/(1<<20))

	if nonEmptyFiles != nFiles || totalChunks != nFiles {
		t.Errorf("小文件加载完整性不符: nonEmptyFiles=%d totalChunks=%d 期望各 %d", nonEmptyFiles, totalChunks, nFiles)
	}
	if elapsed > 30*time.Second {
		t.Errorf("小文件目录加载耗时异常: %v", elapsed)
	}
}

// TestInputHARLargeEntryCountMeasurement 10,000 个简单 HAR entry 的解析耗时、Chunk 与告警行为。
func TestInputHARLargeEntryCountMeasurement(t *testing.T) {
	const nEntries = 10000
	var sb strings.Builder
	sb.WriteString(`{"log":{"version":"1.2","creator":{"name":"t"},"entries":[`)
	for i := 0; i < nEntries; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"request":{"method":"GET","url":"https://example.test/api/item/%d?token=abc"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"body-%d"}}}`, i, i)
	}
	sb.WriteString(`]}}`)
	harData := []byte(sb.String())

	b := input.NewBudget()
	start := time.Now()
	chunks, warns, err := input.ParseSourceBudgetWarn(context.Background(), "ten-k.har", harData, b)
	elapsed := time.Since(start)
	b.Close()

	t.Logf("10,000 entry HAR（生产预算路径）: HAR 原始=%d B (%.2f MiB), 耗时=%v, Chunks=%d, Warnings=%d, err=%v",
		len(harData), float64(len(harData))/(1<<20), elapsed, len(chunks), len(warns), err)
	if err != nil {
		t.Fatalf("ParseSourceBudgetWarn 10,000 entries 失败: %v", err)
	}
	if len(chunks) == 0 {
		t.Fatal("未解析出任何 Chunk")
	}
	if elapsed > 30*time.Second {
		t.Errorf("HAR 解析耗时异常: %v", elapsed)
	}

	// 同时验证无任务预算的兼容接口 ParseHARReaderWarn（task=nil 走单次解析预算告警路径）。
	start = time.Now()
	chunks2, warns2, err := input.ParseHARReaderWarn("ten-k.har", strings.NewReader(string(harData)))
	elapsed2 := time.Since(start)
	t.Logf("10,000 entry HAR（无任务预算兼容接口）: 耗时=%v, Chunks=%d, Warnings=%d, err=%v", elapsed2, len(chunks2), len(warns2), err)
	if err != nil || len(chunks2) != len(chunks) {
		t.Errorf("兼容接口与预算接口 Chunk 数不一致: %d vs %d, err=%v", len(chunks2), len(chunks), err)
	}
	if len(warns2) > 129 {
		t.Errorf("警告数超过 128+1 上限: %d", len(warns2))
	}
}
