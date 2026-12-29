package fingerprint_test

import (
	"errors"
	"testing"

	"cormorant/internal/domain"
)

// F4：审查报告给出的碰撞反例。
// MAC 输入为 rule_id || 0x00 || norm_version || 0x00 || normalized_value，
// 两组不同输入拼接出相同字节序列（61 00 31 00 62 00 31 00 63）：
//
//	A: rule_id="a\x001\x00b", value="c"
//	B: rule_id="a",            value="b\x001\x00c"
//
// 修复后含 U+0000 的输入一律拒绝，碰撞无从发生。
func TestHMACRejectsNULCollision(t *testing.T) {
	s := mustService(t, key32(9))
	if _, err := s.Compute("a\x001\x00b", "c"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("含 NUL 的 rule_id 应拒绝: %v", err)
	}
	if _, err := s.Compute("a", "b\x001\x00c"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("含 NUL 的 value 应拒绝: %v", err)
	}
	if _, err := s.ComputeRaw("a\x00b", "v"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("ComputeRaw 含 NUL 的 rule_id 应拒绝: %v", err)
	}
	if _, err := s.ComputeRaw("r", "x\x00y"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("ComputeRaw 含 NUL 的 value 应拒绝: %v", err)
	}
	// 正常输入仍可计算（NormVersion 与 rule_id 的作用域隔离保留）。
	a, err := s.Compute("a", "bc")
	if err != nil {
		t.Fatalf("正常输入应放行: %v", err)
	}
	b, err := s.Compute("a\x001\x00bc", "x") // 规则域不同——但也被 NUL 规则拒绝
	if err == nil {
		t.Errorf("含 NUL 输入必须拒绝，却得到 %q", b)
	}
	if a == "" {
		t.Error("正常输入指纹不应为空")
	}
	c, err := s.Compute("other", "bc")
	if err != nil {
		t.Fatal(err)
	}
	if a == c {
		t.Error("rule_id 作用域隔离必须保留（同值不同规则不同指纹）")
	}
}

// C4：纯空白输入两条 API 语义一致（全部拒绝，不因入口不同而相反）。
func TestHMACWhitespaceConsistency(t *testing.T) {
	s := mustService(t, key32(10))
	if _, err := s.Compute("r", " "); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("Compute 纯空白 value 应拒绝: %v", err)
	}
	if _, err := s.ComputeRaw("r", "  \t\n"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("ComputeRaw 纯空白 value 应拒绝: %v", err)
	}
	if _, err := s.Compute(" ", "v"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("Compute 纯空白 rule_id 应拒绝: %v", err)
	}
	if _, err := s.ComputeRaw("\t", "v"); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Errorf("ComputeRaw 纯空白 rule_id 应拒绝: %v", err)
	}
	// 非纯空白的两侧一致：ComputeRaw 规范化后与 Compute 等价（既有语义保留）。
	a, err := s.ComputeRaw("r", "  x  ")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Compute("r", "x")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("ComputeRaw(空白包裹值) 应与 Compute(规范化值) 一致")
	}
}
