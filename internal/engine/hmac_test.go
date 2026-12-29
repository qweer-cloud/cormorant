package engine_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
)

// TestEngineRequiresFingerprintFailClosed 未配置 HMAC 指纹器时 fail closed：
// 不产生 Finding、不静默回退到未加密 SHA-256，Collector.Err 明确可识别。
func TestEngineRequiresFingerprintFailClosed(t *testing.T) {
	opt := engine.Options{} // Fingerprint == nil
	eng := engine.New(rule.All(), opt)
	col := engine.NewCollector(opt)
	eng.ScanChunk(col, "<no-fp>", "", "联系 13912345678")
	if !errors.Is(col.Err(), engine.ErrMissingFingerprint) {
		t.Fatalf("应返回 ErrMissingFingerprint，实际 %v", col.Err())
	}
	if fs := col.Findings(); len(fs) != 0 {
		t.Fatalf("fail closed 不得产生结果: %+v", fs)
	}
	if col.RawHits != 0 {
		t.Fatalf("fail closed 后 RawHits 应为 0，实际 %d", col.RawHits)
	}
}

// TestEngineFingerprintErrorFailClosed 指纹计算失败/返回空值同样 fail closed。
func TestEngineFingerprintErrorFailClosed(t *testing.T) {
	errOpt := engine.Options{Fingerprint: func(ruleID, normalizedValue string) (domain.FingerprintValue, error) {
		return "", errors.New("key unavailable")
	}}
	eng := engine.New(rule.All(), errOpt)
	col := engine.NewCollector(errOpt)
	eng.ScanChunk(col, "<fp-err>", "", "联系 13912345678")
	if col.Err() == nil || !strings.Contains(col.Err().Error(), "计算指纹失败") {
		t.Fatalf("指纹错误应 fail closed，实际 %v", col.Err())
	}
	if len(col.Findings()) != 0 {
		t.Fatal("指纹错误不得产生 Finding")
	}

	emptyOpt := engine.Options{Fingerprint: func(ruleID, normalizedValue string) (domain.FingerprintValue, error) {
		return "", nil
	}}
	eng2 := engine.New(rule.All(), emptyOpt)
	col2 := engine.NewCollector(emptyOpt)
	eng2.ScanChunk(col2, "<fp-empty>", "", "联系 13912345678")
	if col2.Err() == nil || !strings.Contains(col2.Err().Error(), "指纹结果为空") {
		t.Fatalf("空指纹应 fail closed，实际 %v", col2.Err())
	}
	if len(col2.Findings()) != 0 {
		t.Fatal("空指纹不得产生 Finding")
	}
	if col2.RawHits != 0 {
		t.Fatalf("空指纹不得计入 RawHits，实际 %d", col2.RawHits)
	}
}

// TestEngineUsesHMACFingerprint 生产扫描链路的指纹必须是 HMAC（注入 SecretProvider
// 派生的 fingerprint.Service），不是旧的无密钥 SHA-256 截断值。
func TestEngineUsesHMACFingerprint(t *testing.T) {
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	opt := engine.Options{Fingerprint: fp.Compute}
	eng := engine.New(rule.All(), opt)
	col := engine.NewCollector(opt)
	eng.ScanChunk(col, "<hmac>", "", "联系 13800138000")
	if col.Err() != nil {
		t.Fatal(col.Err())
	}
	fs := col.Findings()
	var mobile *engine.Finding
	for _, f := range fs {
		if f.RuleID == "cn_mobile" {
			mobile = f
		}
	}
	if mobile == nil {
		t.Fatalf("未找到 cn_mobile finding: %+v", fs)
	}
	want, err := fp.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	if mobile.Fingerprint != string(want) {
		t.Fatalf("指纹=%s 期望 HMAC=%s", mobile.Fingerprint, want)
	}
	if len(mobile.Fingerprint) != 32 {
		t.Fatalf("HMAC 指纹应为 32 hex，实际 %d", len(mobile.Fingerprint))
	}
	// 旧实现：sha256(ruleID+"\x00"+normalized) 前 8 字节 hex（16 字符），必须不同。
	sum := sha256.Sum256([]byte("cn_mobile\x00" + "13800138000"))
	legacy := hex.EncodeToString(sum[:8])
	if mobile.Fingerprint == legacy {
		t.Fatal("仍在使用旧的无密钥 SHA-256 指纹")
	}
	// 不同密钥 → 不同指纹。
	key2 := make([]byte, fingerprint.KeySize)
	for i := range key2 {
		key2[i] = byte(0x90 + i)
	}
	fp2, err := fingerprint.New(fingerprint.StaticSecret(key2))
	if err != nil {
		t.Fatal(err)
	}
	got2, err := fp2.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) == mobile.Fingerprint {
		t.Fatal("不同密钥产生了相同指纹")
	}
}
