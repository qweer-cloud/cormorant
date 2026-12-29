package fingerprint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/text/unicode/norm"

	"cormorant/internal/domain"
)

// 算法与规范化版本标识，为密钥轮换/指纹迁移预留空间。
const (
	// Algorithm 指纹算法标识。
	Algorithm = "HMAC-SHA256"
	// NormVersion 规范化算法版本号（参与 HMAC 输入，防止算法演进导致误关联）。
	// v1 规范化口径（2026-12-27 加固后）：NFC + 去除零宽/BOM + 去首尾空白；
	// 不做大小写折叠（口令大小写有意义）、不折叠内部空白。
	// 加固前 v1 仅 TrimSpace；含零宽字符或 NFD 组合字符的旧指纹与新口径结果
	// 不同，轮换/迁移校验可用 ComputeExact 按旧口径复算（见 store 迁移说明）。
	NormVersion = 1
	// KeySize local_secret 必须的字节数（架构 §2.6：32 字节随机密钥）。
	KeySize = 32
	// digestBytes 保留的 MAC 字节数（hex 后 32 字符，对齐 domain.FingerprintValue）。
	digestBytes = 16
	// MaxRetiredKeys 服务可同时持有的退役密钥上限（轮换并存期）。
	MaxRetiredKeys = 8
)

// KeyMaterial 一把密钥及其标识。Key 切片在构造 Service 后被复制并清零
// （NewFromKeys 清除传入切片，调用方不得再使用）。
type KeyMaterial struct {
	KeyID string // 16 位 hex 标识（非秘密）；可空（旧 Provider 无标识时）
	Key   []byte // 32 字节密钥
}

// Candidate 某一把密钥（当前或退役）算出的指纹候选，供轮换并存期去重查找。
type Candidate struct {
	KeyID   string
	Value   domain.FingerprintValue
	Current bool // true 表示当前密钥算出（新写入应使用此值）
}

// Service 是规则内指纹计算服务。构造后持有密钥副本，不可导出。
// 轮换并存期可同时持有当前密钥与退役密钥：Compute 永远用当前密钥，
// Candidates 给出全部密钥的候选值供旧指纹查找/迁移。
type Service struct {
	mu      sync.RWMutex
	key     []byte // 32 字节当前 local_secret；仅内存持有，永不导出
	keyID   string
	retired []KeyMaterial // 退役密钥（仅用于候选查找，不用于新写入）
	closed  bool
}

// New 从 SecretProvider 读取密钥并构造服务（单密钥，无退役并存）。
// 密钥缺失、长度非 KeySize 或读取失败均返回错误，错误信息不含密钥内容。
// Provider 返回的临时密钥切片在复制后被清零。
func New(p domain.SecretProvider) (*Service, error) {
	if p == nil {
		return nil, fmt.Errorf("fingerprint: SecretProvider 必填")
	}
	key, err := p.Secret()
	if err != nil {
		return nil, fmt.Errorf("fingerprint: 读取 local_secret 失败: %w", err)
	}
	keyID := ""
	if kp, ok := p.(interface{ KeyID() string }); ok {
		keyID = kp.KeyID()
	}
	return NewFromKeys(KeyMaterial{KeyID: keyID, Key: key}, nil)
}

// NewFromKeys 以当前密钥 + 退役密钥构造服务（密钥轮换并存入口）。
// 传入的全部 Key 切片在复制后被清零。退役密钥 keyID 不得与当前相同或彼此重复。
func NewFromKeys(current KeyMaterial, retired []KeyMaterial) (*Service, error) {
	defer func() {
		clear(current.Key)
		for i := range retired {
			clear(retired[i].Key)
		}
	}()
	if len(current.Key) != KeySize {
		return nil, fmt.Errorf("fingerprint: local_secret 长度必须为 %d 字节，实际 %d", KeySize, len(current.Key))
	}
	if len(retired) > MaxRetiredKeys {
		return nil, fmt.Errorf("fingerprint: 退役密钥数量 %d 超过上限 %d", len(retired), MaxRetiredKeys)
	}
	seen := map[string]bool{}
	if current.KeyID != "" {
		seen[current.KeyID] = true
	}
	s := &Service{keyID: current.KeyID}
	s.key = make([]byte, KeySize)
	copy(s.key, current.Key)
	for _, r := range retired {
		if len(r.Key) != KeySize {
			s.Close()
			return nil, fmt.Errorf("fingerprint: 退役密钥长度必须为 %d 字节，实际 %d", KeySize, len(r.Key))
		}
		if r.KeyID == "" {
			s.Close()
			return nil, fmt.Errorf("fingerprint: 退役密钥必须带 key_id")
		}
		if seen[r.KeyID] {
			s.Close()
			return nil, fmt.Errorf("fingerprint: 退役密钥 key_id %s 与当前/其他退役密钥重复", r.KeyID)
		}
		seen[r.KeyID] = true
		k := make([]byte, KeySize)
		copy(k, r.Key)
		s.retired = append(s.retired, KeyMaterial{KeyID: r.KeyID, Key: k})
	}
	return s, nil
}

// String 防止 fmt 打印密钥内容（C-14）。
func (s *Service) String() string { return "fingerprint.Service{key=<redacted>}" }

// GoString 防止 fmt %#v 打印密钥内容（C-14）。
func (s *Service) GoString() string { return s.String() }

// KeyID 返回当前密钥标识（可空，表示来源无标识）。非秘密。
func (s *Service) KeyID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyID
}

// RetiredKeyIDs 返回退役密钥标识列表（非秘密）。
func (s *Service) RetiredKeyIDs() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.retired))
	for _, r := range s.retired {
		out = append(out, r.KeyID)
	}
	return out
}

// Close 清零全部密钥材料；之后 Compute/Candidates 返回错误。可重复调用。
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.key)
	for i := range s.retired {
		clear(s.retired[i].Key)
	}
	s.closed = true
}

// Version 返回算法+规范化版本标识（如 "HMAC-SHA256/v1"）。
func (s *Service) Version() string {
	return Algorithm + "/v" + strconv.Itoa(NormVersion)
}

// Normalize 对原始值做规范化（NormVersion=1 加固口径）：
// Unicode NFC 组合、去除零宽字符（U+200B–U+200D）与 BOM（U+FEFF）、
// 去除首尾空白。不做大小写折叠与内部空白折叠（口令语义敏感）。
// 规范化值只存在于计算内存，禁止落库（v1.1 废除 normalized 列）。
func Normalize(raw string) string {
	if raw == "" {
		return ""
	}
	s := norm.NFC.String(raw)
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\ufeff':
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// Compute 对值计算规则内指纹（当前密钥）。输入先经 Normalize，
// 因此 Compute 与 ComputeRaw 对同一原始值结果一致（C-15）。
// ruleID 经 TrimSpace 后参与 MAC；ruleID/value 均不得包含 U+0000。
func (s *Service) Compute(ruleID, value string) (domain.FingerprintValue, error) {
	return s.computeWith(ruleID, Normalize(value), true)
}

// ComputeRaw 先规范化再计算指纹（与 Compute 等价，保留既有调用口径）。
func (s *Service) ComputeRaw(ruleID, rawValue string) (domain.FingerprintValue, error) {
	return s.Compute(ruleID, rawValue)
}

// ComputeExact 按给定字节精确计算（不做任何规范化），仅供旧口径指纹
// 复算/迁移校验。新写入路径不得使用本入口绕过规范化。
func (s *Service) ComputeExact(ruleID, normalizedValue string) (domain.FingerprintValue, error) {
	return s.computeWith(ruleID, normalizedValue, false)
}

// Candidates 返回当前+退役全部密钥对同一值的指纹候选（当前在首位）。
// 轮换并存期去重查找应逐个查询候选；命中退役候选时应经 store 的
// MigrateFingerprint 把旧指纹行迁移到当前候选值，再按当前值写入。
func (s *Service) Candidates(ruleID, value string) ([]Candidate, error) {
	nv := Normalize(value)
	if err := validateMACInputs(ruleID, nv); err != nil {
		return nil, err
	}
	if s == nil {
		return nil, fmt.Errorf("fingerprint: 服务未初始化")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || len(s.key) != KeySize {
		return nil, fmt.Errorf("fingerprint: 服务未初始化或已关闭")
	}
	rule := strings.TrimSpace(ruleID)
	out := make([]Candidate, 0, 1+len(s.retired))
	out = append(out, Candidate{KeyID: s.keyID, Value: macValue(s.key, rule, nv), Current: true})
	for _, r := range s.retired {
		out = append(out, Candidate{KeyID: r.KeyID, Value: macValue(r.Key, rule, nv)})
	}
	return out, nil
}

func (s *Service) computeWith(ruleID, normalizedValue string, trimRule bool) (domain.FingerprintValue, error) {
	if s == nil {
		return "", fmt.Errorf("fingerprint: 服务未初始化")
	}
	if err := validateMACInputs(ruleID, normalizedValue); err != nil {
		return "", err
	}
	rule := ruleID
	if trimRule {
		rule = strings.TrimSpace(ruleID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || len(s.key) != KeySize {
		return "", fmt.Errorf("fingerprint: 服务未初始化或已关闭")
	}
	return macValue(s.key, rule, normalizedValue), nil
}

func macValue(key []byte, ruleID, normalizedValue string) domain.FingerprintValue {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(ruleID))
	mac.Write([]byte{0x00})
	mac.Write([]byte(strconv.Itoa(NormVersion)))
	mac.Write([]byte{0x00})
	mac.Write([]byte(normalizedValue))
	sum := mac.Sum(nil)
	// 取前 16 字节 hex；不输出密钥、不输出原始值。
	// 128 位截断为 domain 既定指纹长度；碰撞由 store Upsert 的
	// rule_id 不一致拒绝覆盖兜底，不静默合并。
	return domain.FingerprintValue(hex.EncodeToString(sum[:digestBytes]))
}

// validateMACInputs 校验 MAC 输入（F4/C4）。
func validateMACInputs(ruleID, normalizedValue string) error {
	if Normalize(ruleID) == "" {
		return fmt.Errorf("%w: rule_id 必填", ErrInvalidInput)
	}
	if Normalize(normalizedValue) == "" {
		return fmt.Errorf("%w: normalized_value 必填", ErrInvalidInput)
	}
	if strings.ContainsRune(ruleID, 0) || strings.ContainsRune(normalizedValue, 0) {
		return fmt.Errorf("%w: rule_id/normalized_value 不得包含 U+0000", ErrInvalidInput)
	}
	return nil
}

func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ErrInvalidInput 指纹输入不合法（rule_id/值缺失等）。
var ErrInvalidInput = domain.ErrInvalidArgument
