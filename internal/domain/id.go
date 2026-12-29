package domain

import (
	"crypto/rand"
	"sync"
	"time"
)

// nowMilli 返回当前 Unix 毫秒时间戳。
func nowMilli() int64 { return time.Now().UnixMilli() }

// 实体标识类型。全部基于 ULID（26 字符 Crockford Base32），可排序、低碰撞。
// 空值表示"无"（如 task rm 后指纹历史指针置空）。
type (
	// TaskID 任务标识。
	TaskID string
	// InputID 输入清单项标识。
	InputID string
	// FindingID 发现标识。
	FindingID string
	// EvidenceID 证据标识。
	EvidenceID string
	// AssetID 资产标识。
	AssetID string
	// RelationshipID 关系标识。
	RelationshipID string
	// AuditEventID 审计事件标识。
	AuditEventID string
	// FingerprintValue HMAC 指纹值（hex 32 字符，规则内去重键）。
	FingerprintValue string
)

// crockford 是 ULID 使用的 Crockford Base32 字母表（去除 I L O U）。
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var ulidMu sync.Mutex
var ulidLastMs int64
var ulidLastRnd [10]byte

// NewULID 生成一个 26 字符 ULID：48 位毫秒时间戳（10 字符）+ 80 位随机（16 字符）。
// 同毫秒内单调递增随机段，保证唯一且有序；crypto/rand 失败直接 panic
// （fail-closed，绝不以零随机段静默产生可碰撞 ID）。
func NewULID() string {
	ulidMu.Lock()
	ms := nowMilli()
	var rnd [10]byte
	if ms <= ulidLastMs {
		ms = ulidLastMs
		rnd = ulidLastRnd
		// 80 位大端递增。
		for i := len(rnd) - 1; i >= 0; i-- {
			rnd[i]++
			if rnd[i] != 0 {
				break
			}
			if i == 0 {
				panic("domain: ULID 同毫秒随机段溢出")
			}
		}
	} else {
		if _, err := rand.Read(rnd[:]); err != nil {
			ulidMu.Unlock()
			panic("domain: crypto/rand 读取失败: " + err.Error())
		}
	}
	ulidLastMs = ms
	ulidLastRnd = rnd
	ulidMu.Unlock()

	var out [26]byte
	v := uint64(ms)
	for i := 9; i >= 0; i-- {
		out[i] = crockford[v&0x1f]
		v >>= 5
	}
	var acc uint64
	bits := 0
	j := 10
	for _, b := range rnd {
		acc = acc<<8 | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = crockford[(acc>>bits)&0x1f]
			j++
		}
	}
	return string(out[:])
}
