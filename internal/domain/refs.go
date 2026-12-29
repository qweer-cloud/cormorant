package domain

import "time"

// 引用类型隔离辅助（B1）：构造器、FromRecord、Record 三处对 []byte / 指针 /
// map 一律复制底层数组或指向值，杜绝外部共享引用改写实体内部状态。
// map 拷贝见 copyMeta（finding.go）。

// cloneBytes 复制字节切片；nil 保持 nil（区分"未设置"与"空切片"）。
func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// clonePtrInt 复制 *int 指向的值；nil 保持 nil。
func clonePtrInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// clonePtrInt64 复制 *int64 指向的值；nil 保持 nil。
func clonePtrInt64(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// clonePtrTime 复制 *time.Time 指向的值；nil 保持 nil。
func clonePtrTime(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
