package input

import (
	"errors"
	"fmt"
	"math"
	"sync"
)

// ErrBudgetExceeded 任务级或进程级资源预算耗尽（明确可识别，调用方必须失败关闭，
// 不得静默忽略继续扫描）。
var ErrBudgetExceeded = errors.New("input: 资源预算耗尽")

// 预算上限（变量形式便于测试与嵌入方通过 NewBudgetWithLimits/SetProcessBudgetBytes
// 使用较小值验证；生产默认值满足 SEC-3/SEC-4）。
var (
	// maxTaskDecodedBytes 单个任务累计写入 chunks 的解码文本总字节上限（跨文件共享）。
	maxTaskDecodedBytes int64 = 256 << 20
	// maxProcessBudgetBytes 进程内所有活跃扫描任务共享的累计预算（原始字节 + 解码字节）。
	maxProcessBudgetBytes int64 = 1 << 30
)

var (
	processBudgetMu   sync.Mutex
	processBudgetUsed int64
)

// SetProcessBudgetBytes 设置进程级总预算（原始+解码字节），返回旧值。
// 仅由进程初始化或测试调用；运行中的任务按新上限校验。
func SetProcessBudgetBytes(n int64) (old int64) {
	if n < 0 {
		n = 0
	}
	processBudgetMu.Lock()
	old = maxProcessBudgetBytes
	maxProcessBudgetBytes = n
	processBudgetMu.Unlock()
	return old
}

// ProcessBudgetUsed 当前进程内活跃任务占用的预算字节数（观测/测试用）。
func ProcessBudgetUsed() int64 {
	processBudgetMu.Lock()
	defer processBudgetMu.Unlock()
	return processBudgetUsed
}

// Budget 是一次扫描任务共享的资源预算：
//   - 原始输入字节（文件/目录/HAR 原始数据）；
//   - 解码后累计送入 chunks 的文本字节；
//   - 同时在进程级共享配额中占用（原始+解码），Close 时全部释放。
//
// 零值不可用；使用 NewBudget/NewBudgetWithLimits 构造。并发安全。
type Budget struct {
	mu       sync.Mutex
	closed   bool
	rawLimit int64
	rawUsed  int64
	decLimit int64
	decUsed  int64
}

// NewBudget 使用默认上限构造任务预算：原始=maxDirRawBytes，解码=maxTaskDecodedBytes。
func NewBudget() *Budget {
	return &Budget{rawLimit: maxDirRawBytes, decLimit: maxTaskDecodedBytes}
}

// NewBudgetWithLimits 以指定上限构造任务预算（测试/嵌入方使用）。
func NewBudgetWithLimits(rawLimit, decodedLimit int64) *Budget {
	if rawLimit < 0 {
		rawLimit = 0
	}
	if decodedLimit < 0 {
		decodedLimit = 0
	}
	return &Budget{rawLimit: rawLimit, decLimit: decodedLimit}
}

// Close 释放本任务占用的进程级配额；重复调用安全。
func (b *Budget) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	release := b.rawUsed + b.decUsed
	if release < 0 { // 两类上限都接近 MaxInt64 时防溢出回绕
		release = math.MaxInt64
	}
	if release > 0 {
		processBudgetMu.Lock()
		processBudgetUsed -= release
		if processBudgetUsed < 0 {
			processBudgetUsed = 0
		}
		processBudgetMu.Unlock()
	}
	b.rawUsed = 0
	b.decUsed = 0
}

func (b *Budget) isClosed() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// reserve 在任务上限与进程上限内预留 n 字节。
func (b *Budget) reserve(n int64, decode bool, what string) error {
	if b == nil {
		return nil
	}
	if n < 0 {
		return fmt.Errorf("%w: 非法预算请求", ErrBudgetExceeded)
	}
	if n == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return fmt.Errorf("%w: 任务预算已关闭", ErrBudgetExceeded)
	}
	var limit, used *int64
	if decode {
		limit, used = &b.decLimit, &b.decUsed
	} else {
		limit, used = &b.rawLimit, &b.rawUsed
	}
	// 用减法比较防 int64 溢出：n 接近 MaxInt64 时 *used+n 会回绕为负绕过上限。
	if n > *limit-*used {
		return fmt.Errorf("%w: %s超过任务预算", ErrBudgetExceeded, what)
	}
	processBudgetMu.Lock()
	if n > maxProcessBudgetBytes-processBudgetUsed {
		processBudgetMu.Unlock()
		return fmt.Errorf("%w: %s超过进程级总预算", ErrBudgetExceeded, what)
	}
	processBudgetUsed += n
	processBudgetMu.Unlock()
	*used += n
	return nil
}

// ReserveRaw 预留原始输入字节。
func (b *Budget) ReserveRaw(n int64) error { return b.reserve(n, false, "原始输入") }

// ReserveDecoded 预留解码后累计文本字节。
func (b *Budget) ReserveDecoded(n int64) error { return b.reserve(n, true, "解码内容") }

// AdjustRaw 调整原始字节计数：delta>0 追加预留，delta<0 释放（不得超过已用）。
func (b *Budget) AdjustRaw(delta int64) error {
	if b == nil || delta == 0 {
		return nil
	}
	if delta > 0 {
		return b.reserve(delta, false, "原始输入")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	release := -delta
	if delta == math.MinInt64 {
		release = b.rawUsed
	}
	if release > b.rawUsed {
		release = b.rawUsed
	}
	b.rawUsed -= release
	processBudgetMu.Lock()
	processBudgetUsed -= release
	if processBudgetUsed < 0 {
		processBudgetUsed = 0
	}
	processBudgetMu.Unlock()
	return nil
}

// RawRemaining 剩余原始输入预算（用于目录遍历前置判断）。
func (b *Budget) RawRemaining() int64 {
	if b == nil {
		return 1<<63 - 1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0
	}
	r := b.rawLimit - b.rawUsed
	if r < 0 {
		return 0
	}
	return r
}

// DecodedRemaining 剩余解码后累计预算。
func (b *Budget) DecodedRemaining() int64 {
	if b == nil {
		return 1<<63 - 1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0
	}
	r := b.decLimit - b.decUsed
	if r < 0 {
		return 0
	}
	return r
}

// DecodedUsed 当前已预留的解码字节（供单文件加载失败时回滚本文件预留）。
func (b *Budget) DecodedUsed() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.decUsed
}

// ReleaseDecoded 释放已预留的解码字节（不得超过已用）。
// 仅供顺序加载路径在文件解析失败且无保留 chunk 时回滚，避免失败文件
// 永久占用任务/进程配额直至 Close（A-M21）。
func (b *Budget) ReleaseDecoded(n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if n > b.decUsed {
		n = b.decUsed
	}
	b.decUsed -= n
	processBudgetMu.Lock()
	processBudgetUsed -= n
	if processBudgetUsed < 0 {
		processBudgetUsed = 0
	}
	processBudgetMu.Unlock()
}
