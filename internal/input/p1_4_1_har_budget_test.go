package input

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func rawEntriesHAR(entries string) []byte {
	return []byte(`{"log":{"entries":[` + entries + `]}}`)
}

// TestHARWarnNullElementsBounded 大量 null 元素：警告固定上限 + 汇总一条，
// 生产路径不分配警告字符串，内存/分配有界，解析仍按容错语义完成。
func TestHARWarnNullElementsBounded(t *testing.T) {
	// 本测试只验警告有界性；entry 数量上限（maxHAREntries）另有专测，此处放宽隔离。
	origEntries := maxHAREntries
	maxHAREntries = 300000
	defer func() { maxHAREntries = origEntries }()
	const n = 200000
	var b strings.Builder
	b.Grow(n * 5)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("null")
	}
	// 追加一条有效 entry，避免“没有可扫描内容”错误干扰验证。
	b.WriteString(`,` + `{"request":{"url":"https://e.test/ok"},"response":{"content":{"text":"ok"}}}`)
	data := rawEntriesHAR(b.String())

	chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "nulls.har", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("含有效 entry 的 HAR 应解析成功: %v", err)
	}
	if len(chunks) == 0 {
		t.Fatal("有效 entry 内容丢失")
	}
	if len(warns) != maxHARWarns+1 {
		t.Fatalf("警告数量应有界（%d 上限 + 1 汇总），实际 %d", maxHARWarns, len(warns))
	}
	if !strings.Contains(warns[0], "为 null") {
		t.Fatalf("首个警告语义异常: %q", warns[0])
	}
	wantDropped := n - maxHARWarns
	last := warns[len(warns)-1]
	if !strings.Contains(last, fmt.Sprintf("另有 %d 条警告已省略", wantDropped)) || !strings.Contains(last, fmt.Sprintf("警告上限 %d 条", maxHARWarns)) {
		t.Fatalf("汇总警告内容异常: %q（期望省略 %d 条）", last, wantDropped)
	}
	totalWarnBytes := 0
	for _, w := range warns {
		totalWarnBytes += len(w)
	}
	if totalWarnBytes > 32<<10 {
		t.Fatalf("警告文本总量应远小于无界实现，实际 %d 字节", totalWarnBytes)
	}

	// 生产路径（sink=nil）解析同一输入：不收集警告，分配量与元素数线性且远低于旧无界实现。
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	prodChunks, perr := parseHARReaderInternal(context.Background(), "nulls.har", bytes.NewReader(data), nil, nil)
	runtime.ReadMemStats(&m1)
	if perr != nil {
		t.Fatalf("生产路径解析失败: %v", perr)
	}
	if !reflect.DeepEqual(prodChunks, chunks) {
		t.Fatal("生产路径与警告路径的有效 chunk 结果不一致")
	}
	allocated := m1.TotalAlloc - m0.TotalAlloc
	t.Logf("200k null 元素生产路径总分配 %d 字节（输入 %d 字节）", allocated, len(data))
	if allocated > 8<<20 {
		t.Fatalf("大量 null 元素分配应受输入规模约束（实测 %d 字节，输入 %d 字节）", allocated, len(data))
	}
}

// TestHARWarnConsecutiveCommasBounded 连续逗号空元素：警告有界并汇总。
func TestHARWarnConsecutiveCommasBounded(t *testing.T) {
	const n = 50000
	data := rawEntriesHAR(strings.Repeat(",", n))
	_, warns, _ := ParseHARReaderWarnContext(context.Background(), "commas.har", bytes.NewReader(data))
	if len(warns) != maxHARWarns+1 {
		t.Fatalf("连续逗号空元素警告应有界: len=%d", len(warns))
	}
	if !strings.Contains(warns[0], "为空元素") {
		t.Fatalf("警告语义应为空元素: %q", warns[0])
	}
	if !strings.Contains(warns[len(warns)-1], fmt.Sprintf("另有 %d 条警告已省略", n-maxHARWarns)) {
		t.Fatalf("汇总警告省略数不正确: %q", warns[len(warns)-1])
	}
}

// TestHARWarnWrongTypesBounded 大量错误类型元素：警告有界并汇总，不改变容错解析。
func TestHARWarnWrongTypesBounded(t *testing.T) {
	const n = 50000
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("1")
	}
	data := rawEntriesHAR(b.String())
	_, warns, _ := ParseHARReaderWarnContext(context.Background(), "wrong.har", bytes.NewReader(data))
	if len(warns) != maxHARWarns+1 {
		t.Fatalf("错误类型元素警告应有界: len=%d", len(warns))
	}
	if !strings.Contains(warns[0], "解析失败") {
		t.Fatalf("警告语义应为解析失败: %q", warns[0])
	}
	if !strings.Contains(warns[len(warns)-1], fmt.Sprintf("另有 %d 条警告已省略", n-maxHARWarns)) {
		t.Fatalf("汇总警告省略数不正确: %q", warns[len(warns)-1])
	}
}

// TestHARWarnSinkLimitBehavior warnSink 达到上限后只计数不再分配独立字符串；
// 生产路径（collect=false 或 nil）零分配且不发散。
func TestHARWarnSinkLimitBehavior(t *testing.T) {
	sink := &warnSink{collect: true}
	for i := 0; i < 1000; i++ {
		sink.addf("entry %d bad", i)
	}
	if len(sink.warns) != maxHARWarns {
		t.Fatalf("达到上限前应保存 %d 条，实际 %d", maxHARWarns, len(sink.warns))
	}
	if sink.dropped != 1000-maxHARWarns {
		t.Fatalf("省略计数=%d 期望 %d", sink.dropped, 1000-maxHARWarns)
	}
	got := sink.finish()
	if len(got) != maxHARWarns+1 {
		t.Fatalf("finish 应附一条汇总，实际长度 %d", len(got))
	}
	if !strings.Contains(got[len(got)-1], fmt.Sprintf("另有 %d 条警告已省略", 1000-maxHARWarns)) {
		t.Fatalf("汇总内容异常: %q", got[len(got)-1])
	}
	// 重复 finish 不应重复追加汇总。
	again := sink.finish()
	if len(again) != len(got) {
		t.Fatalf("重复 finish 改变了警告数量: %d -> %d", len(got), len(again))
	}
	// collect=false 与 nil 生产路径不分配。
	prodSink := &warnSink{}
	var nilSink *warnSink
	allocs := testing.AllocsPerRun(200, func() {
		sink := &warnSink{}
		sink.addf("x %d", 1)
		prodSink.addf("x %d", 2)
		nilSink.addf("x %d", 3)
	})
	if allocs != 0 {
		t.Fatalf("生产路径警告 sink 不应分配: allocs/op=%v", allocs)
	}
	if len(prodSink.warns) != 0 || len(prodSink.finish()) != 0 {
		t.Fatal("collect=false 不应保存警告")
	}
}

// TestHARWarnNormalEntriesConsistent 大量畸形元素与有效 entries 混排：
// 有效条目的 chunk 路径（entries[原始下标]）、顺序与内容完全不变；
// 收集警告路径与生产无警告路径结果一致。
func TestHARWarnNormalEntriesConsistent(t *testing.T) {
	const validCount = 300
	const badCount = 600
	var b strings.Builder
	validIdx := 0
	for i := 0; i < validCount+badCount; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		if i%3 == 1 && validIdx < validCount {
			// 每 3 个元素中 1 个有效 entry，穿插 null 与错误类型。
			fmt.Fprintf(&b, `{"request":{"url":"https://e.test/%d"},"response":{"content":{"text":"body-%d 13800138000"}}}`, validIdx, validIdx)
			validIdx++
		} else if i%3 == 2 {
			b.WriteString("null")
		} else if i%3 == 0 && i%6 == 0 {
			b.WriteString("12345")
		} else if validIdx < validCount {
			fmt.Fprintf(&b, `{"request":{"url":"https://e.test/%d"},"response":{"content":{"text":"body-%d 13800138000"}}}`, validIdx, validIdx)
			validIdx++
		} else {
			b.WriteString("null")
		}
	}
	data := rawEntriesHAR(b.String())

	chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "mix.har", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("混排 HAR 解析失败: %v", err)
	}
	if validIdx != validCount {
		t.Fatalf("测试构造有效条目数异常: %d", validIdx)
	}
	if len(warns) == 0 || len(warns) > maxHARWarns+1 {
		t.Fatalf("警告数量应非空且有界: %d", len(warns))
	}
	// 收集每个有效条目在原始下标下的 response.body 内容。
	bodyByEntry := map[string]string{}
	urlCount := 0
	for _, c := range chunks {
		if c.Path == "" {
			t.Fatalf("缺少逻辑路径: %+v", c)
		}
		if strings.HasSuffix(c.Path, ".response.body") {
			bodyByEntry[c.Path] = c.Text
		}
		if strings.HasSuffix(c.Path, ".request.url") {
			urlCount++
		}
	}
	if urlCount != validCount {
		t.Fatalf("有效请求 URL chunk 数量=%d 期望 %d", urlCount, validCount)
	}
	if len(bodyByEntry) != validCount {
		t.Fatalf("有效响应 body chunk 数量=%d 期望 %d", len(bodyByEntry), validCount)
	}
	// 验证 entries 原始下标路径：第 validIdx 个有效条目的下标随穿插位置递增，
	// 且 body 内容与之一致（路径下标反映原始元素位置，不因坏元素重排）。
	for path, text := range bodyByEntry {
		var idx, id int
		if _, e := fmt.Sscanf(path, "entries[%d].response.body", &idx); e != nil {
			t.Fatalf("body 路径格式异常: %q", path)
		}
		if _, e := fmt.Sscanf(text, "body-%d 13800138000", &id); e != nil {
			t.Fatalf("body 内容格式异常: %q", text)
		}
		if idx < id || idx > id+2*badCount {
			t.Fatalf("entries 下标异常: idx=%d id=%d path=%q", idx, id, path)
		}
	}
	// 生产路径（无警告收集）结果一致。
	prodChunks, perr := parseHARReaderInternal(context.Background(), "mix.har", bytes.NewReader(data), nil, nil)
	if perr != nil {
		t.Fatalf("生产路径解析失败: %v", perr)
	}
	if !reflect.DeepEqual(prodChunks, chunks) {
		t.Fatal("收集警告与生产路径的 chunks 不一致")
	}
}

// TestTaskBudgetCompressedHARCumulative 多压缩 HAR：单条消息体各自未超解码上限，
// 但任务级累计解码预算超限必须明确返回 ErrBudgetExceeded，不静默继续。
func TestTaskBudgetCompressedHARCumulative(t *testing.T) {
	body := bytes.Repeat([]byte("A"), 60<<10)
	gz := gzipBytesT(t, body)
	enc := base64.StdEncoding.EncodeToString(gz)
	var b strings.Builder
	for i := 0; i < 5; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"request":{"url":"https://e.test/%d"},"response":{"headers":[{"name":"Content-Encoding","value":"gzip"}],"content":{"encoding":"base64","text":%q}}}`, i, enc)
	}
	data := rawEntriesHAR(b.String())
	// 确认单条消息体解码结果（60KB）远小于单条上限（64MB），仅累计会超任务预算。
	baseUsed := ProcessBudgetUsed()
	budget := NewBudgetWithLimits(64<<20, 150<<10)
	chunks, err := ParseSourceBudget(context.Background(), "multi.har", data, budget)
	if err == nil {
		t.Fatalf("累计解码预算超限应返回错误（chunks=%d）", len(chunks))
	}
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("错误应可识别为 ErrBudgetExceeded，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "资源预算耗尽") {
		t.Fatalf("错误信息应明确说明预算耗尽: %v", err)
	}
	budget.Close()
	if got := ProcessBudgetUsed(); got != baseUsed {
		t.Fatalf("关闭预算后进程配额未释放: used=%d base=%d", got, baseUsed)
	}
}

// TestMultiFileSharedTaskBudget 单文件未超预算但多文件累计超限：共享同一任务预算，
// 不因换文件重置。
func TestMultiFileSharedTaskBudget(t *testing.T) {
	dir := t.TempDir()
	for i, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte{byte('a' + i)}, 40<<10), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := ProcessBudgetUsed()
	budget := NewBudgetWithLimits(1<<20, 100<<10)
	_, err := LoadPathSourcesBudget(context.Background(), dir, budget)
	if err == nil || !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("多文件累计解码超任务预算应返回 ErrBudgetExceeded，实际 %v", err)
	}
	budget.Close()
	if got := ProcessBudgetUsed(); got != base {
		t.Fatalf("失败后预算未释放: used=%d base=%d", got, base)
	}
	// 对照：单文件预算充足时读取成功。
	budget2 := NewBudgetWithLimits(1<<20, 50<<10)
	srcs, err := LoadPathSourcesBudget(context.Background(), filepath.Join(dir, "a.txt"), budget2)
	if err != nil || len(srcs) != 1 || len(srcs[0].Chunks) != 1 {
		t.Fatalf("单文件预算内应成功: srcs=%d err=%v", len(srcs), err)
	}
	budget2.Close()
}

// TestProcessBudgetAcrossTasks 多任务共享进程级预算：总和超限明确失败；失败不计入配额；
// 释放后其他任务可使用。
func TestProcessBudgetAcrossTasks(t *testing.T) {
	if got := ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := SetProcessBudgetBytes(200 << 10)
	t.Cleanup(func() { SetProcessBudgetBytes(old) })

	b1 := NewBudgetWithLimits(1<<20, 1<<20)
	b2 := NewBudgetWithLimits(1<<20, 1<<20)
	defer b1.Close()
	defer b2.Close()

	if err := b1.ReserveRaw(120 << 10); err != nil {
		t.Fatalf("任务1预算内应成功: %v", err)
	}
	err := b2.ReserveDecoded(100 << 10)
	if err == nil || !errors.Is(err, ErrBudgetExceeded) || !strings.Contains(err.Error(), "进程级总预算") {
		t.Fatalf("任务2应因进程级总预算失败，实际 %v", err)
	}
	if used := ProcessBudgetUsed(); used != 120<<10 {
		t.Fatalf("失败预留不得计入进程配额: used=%d 期望 %d", used, 120<<10)
	}
	b1.Close()
	if used := ProcessBudgetUsed(); used != 0 {
		t.Fatalf("任务1结束后配额应释放: used=%d", used)
	}
	if err := b2.ReserveDecoded(100 << 10); err != nil {
		t.Fatalf("配额释放后任务2应可使用: %v", err)
	}
	b2.Close()
	if used := ProcessBudgetUsed(); used != 0 {
		t.Fatalf("全部释放后 used=%d", used)
	}
}

// TestCancelReleasesBudgetForOtherTask 取消/失败路径释放预算，其他任务可在紧配额下使用。
func TestCancelReleasesBudgetForOtherTask(t *testing.T) {
	if got := ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := SetProcessBudgetBytes(80 << 10)
	t.Cleanup(func() { SetProcessBudgetBytes(old) })

	ctxA, cancelA := context.WithCancel(context.Background())
	cancelA()
	bA := NewBudgetWithLimits(1<<20, 1<<20)
	// 先占用再走取消路径：Reader 读取被 ctx 取消立即返回，Close 释放全部预留。
	if err := bA.ReserveRaw(40 << 10); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(f, bytes.Repeat([]byte("x"), 40<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPathSourcesBudget(ctxA, f, bA); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消上下文应返回 context.Canceled，实际 %v", err)
	}
	bA.Close()

	bB := NewBudgetWithLimits(1<<20, 1<<20)
	if err := bB.ReserveRaw(60 << 10); err != nil {
		t.Fatalf("取消任务释放后其他任务应可使用进程配额: %v", err)
	}
	bB.Close()
	if got := ProcessBudgetUsed(); got != 0 {
		t.Fatalf("全部释放后 used=%d", got)
	}
}

// TestProcessBudgetConcurrentReservations 并发任务同时预留不得突破进程级总预算：
// 两个 goroutine 同步屏障后并发预留，超限方必须失败且失败不计入配额。
func TestProcessBudgetConcurrentReservations(t *testing.T) {
	if got := ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := SetProcessBudgetBytes(150 << 10)
	t.Cleanup(func() { SetProcessBudgetBytes(old) })
	b1 := NewBudgetWithLimits(1<<20, 1<<20)
	b2 := NewBudgetWithLimits(1<<20, 1<<20)
	defer b1.Close()
	defer b2.Close()
	if err := b1.ReserveRaw(60 << 10); err != nil {
		t.Fatal(err)
	}
	if err := b2.ReserveRaw(60 << 10); err != nil {
		t.Fatal(err)
	}
	if used := ProcessBudgetUsed(); used != 120<<10 {
		t.Fatalf("并发原始预留后 used=%d 期望 %d", used, 120<<10)
	}
	start := make(chan struct{})
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	for _, b := range []*Budget{b1, b2} {
		wg.Add(1)
		go func(b *Budget) {
			defer wg.Done()
			<-start
			errCh <- b.ReserveDecoded(60 << 10)
		}(b)
	}
	close(start)
	wg.Wait()
	close(errCh)
	failures := 0
	for err := range errCh {
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("并发超限应返回 ErrBudgetExceeded，实际 %v", err)
		}
		failures++
	}
	// 120KB + 60KB = 180KB > 150KB：两次解码预留都必须失败（或至少没有成功越过上限）。
	if failures == 0 {
		t.Fatal("并发预留均成功，突破进程级总预算")
	}
	if used := ProcessBudgetUsed(); used != 120<<10 {
		t.Fatalf("失败的解码预留不得计入配额: used=%d 期望 %d", used, 120<<10)
	}
	b1.Close()
	b2.Close()
	if used := ProcessBudgetUsed(); used != 0 {
		t.Fatalf("关闭后配额应清零: used=%d", used)
	}
}

// TestBudgetClosedRejectsReserve 预算关闭幂等；关闭后拒绝新预留。
func TestBudgetClosedRejectsReserve(t *testing.T) {
	b := NewBudgetWithLimits(1024, 1024)
	b.Close()
	b.Close()
	if err := b.ReserveDecoded(1); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("关闭后的预算应拒绝预留，实际 %v", err)
	}
	if b.RawRemaining() != 0 || b.DecodedRemaining() != 0 {
		t.Fatal("关闭后剩余额度应为 0")
	}
}
