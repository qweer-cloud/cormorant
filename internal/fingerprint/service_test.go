package fingerprint_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
)

func key32(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

func mustService(t *testing.T, key []byte) *fingerprint.Service {
	t.Helper()
	s, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// 相同密钥、相同规则、相同输入 → 相同指纹。
func TestHMACStable(t *testing.T) {
	s := mustService(t, key32(1))
	a, err := s.Compute("hardcoded_cred", "S3cr3t!Passw0rd")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Compute("hardcoded_cred", "S3cr3t!Passw0rd")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("同输入应产生同指纹: %q vs %q", a, b)
	}
	if len(a) != 32 {
		t.Errorf("指纹应为 32 hex 字符，实际 %d: %q", len(a), a)
	}
}

// 不同密钥 → 不同指纹。
func TestHMACKeySensitivity(t *testing.T) {
	s1 := mustService(t, key32(1))
	s2 := mustService(t, key32(2))
	a, _ := s1.Compute("r", "value")
	b, _ := s2.Compute("r", "value")
	if a == b {
		t.Error("不同密钥必须产生不同指纹")
	}
}

// 不同 rule_id → 不同指纹（规则内作用域，禁止跨规则合并）。
func TestHMACRuleScoping(t *testing.T) {
	s := mustService(t, key32(1))
	a, _ := s.Compute("cloud_ak", "AKIAEXAMPLE")
	b, _ := s.Compute("hardcoded_cred", "AKIAEXAMPLE")
	if a == b {
		t.Error("不同 rule_id 必须产生不同指纹")
	}
}

// 空输入处理。
func TestHMACEmptyInput(t *testing.T) {
	s := mustService(t, key32(1))
	if _, err := s.Compute("", "v"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("空 rule_id 应拒绝: %v", err)
	}
	if _, err := s.Compute("r", ""); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("空 normalized_value 应拒绝: %v", err)
	}
}

// 密钥缺失/长度异常/Provider 错误。
func TestHMACKeyProblems(t *testing.T) {
	if _, err := fingerprint.New(nil); err == nil {
		t.Error("nil Provider 应报错")
	}
	if _, err := fingerprint.New(fingerprint.StaticSecret(nil)); err == nil {
		t.Error("空密钥应报错")
	}
	if _, err := fingerprint.New(fingerprint.StaticSecret([]byte("short"))); err == nil {
		t.Error("短密钥应报错")
	}
	if _, err := fingerprint.New(errProvider{}); err == nil {
		t.Error("Provider 错误应透传")
	}
	// 未初始化服务
	var s *fingerprint.Service
	if _, err := s.Compute("r", "v"); err == nil {
		t.Error("未初始化服务应报错")
	}
}

type errProvider struct{}

func (errProvider) Secret() ([]byte, error) { return nil, errors.New("provider boom") }

// 错误信息不得包含密钥字节。
func TestHMACErrorHidesSecret(t *testing.T) {
	key := key32(0xAB)
	_, err := fingerprint.New(fingerprint.StaticSecret(key[:8])) // 长度错误
	if err == nil {
		t.Fatal("短密钥应报错")
	}
	if strings.Contains(err.Error(), "\xab") || strings.Contains(err.Error(), string(key[:8])) {
		t.Errorf("错误信息泄露了密钥内容: %v", err)
	}
}

// 原始敏感值不出现在指纹记录中（指纹是单向 MAC，不可逆）。
func TestFingerprintRecordHasNoPlaintext(t *testing.T) {
	s := mustService(t, key32(3))
	secret := "S3cr3t!Passw0rd-PLAINTEXT"
	fp, err := s.ComputeRaw("hardcoded_cred", secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fp), secret) {
		t.Fatal("指纹不得包含原始值")
	}
	// 构造 domain.Fingerprint 记录，快照中同样无明文
	rec, err := domain.NewFingerprint(fp, "hardcoded_cred", fingerprint.NormVersion, time.Now(), "TASK1")
	if err != nil {
		t.Fatal(err)
	}
	snap := rec.Record()
	blob := string(snap.Value) + snap.RuleID + string(snap.FirstTaskID) + string(snap.LastTaskID)
	if strings.Contains(blob, secret) {
		t.Fatal("Fingerprint 记录不得包含原始值")
	}
}

// 规范化：首尾空白不改变指纹。
func TestNormalizeTrim(t *testing.T) {
	s := mustService(t, key32(4))
	a, _ := s.ComputeRaw("r", "  value  ")
	b, _ := s.ComputeRaw("r", "value")
	if a != b {
		t.Error("首尾空白应被规范化吸收")
	}
	if fingerprint.Normalize("  x\t\n") != "x" {
		t.Errorf("Normalize = %q", fingerprint.Normalize("  x\t\n"))
	}
	if fingerprint.Normalize("inner  space") != "inner  space" {
		t.Error("内部空白不应被修改")
	}
}

// 版本/算法标识。
func TestVersionLabel(t *testing.T) {
	s := mustService(t, key32(5))
	if s.Version() != "HMAC-SHA256/v1" {
		t.Errorf("Version = %q", s.Version())
	}
	if fingerprint.Algorithm != "HMAC-SHA256" || fingerprint.NormVersion != 1 {
		t.Error("算法/版本常量不正确")
	}
}

// StaticSecret 输入隔离：修改调用方切片不影响服务。
func TestStaticSecretIsolation(t *testing.T) {
	key := key32(7)
	p := fingerprint.StaticSecret(key)
	key[0] ^= 0xff
	s, err := fingerprint.New(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Compute("r", "v")
	s2 := mustService(t, key32(7))
	b, _ := s2.Compute("r", "v")
	if a != b {
		t.Error("StaticSecret 未隔离外部修改")
	}
	got, _ := p.Secret()
	got[0] ^= 0xff // 修改返回副本
	c, _ := s.Compute("r", "v")
	if a != c {
		t.Error("Secret() 返回值应为副本")
	}
}
