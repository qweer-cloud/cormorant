package fingerprint

import "cormorant/internal/domain"

// staticSecret 是内存密钥提供器，仅供测试使用。
// 生产密钥必须来自 secretstore（DPAPI 保护的随机密钥）；StaticSecret
// 不验熵，传常量字节即可构造弱钥，因此 internal/security 静态测试
// 禁止生产代码（本包外）引用 StaticSecret（C-14）。
type staticSecret struct {
	key []byte
}

// StaticSecret 以给定字节作为 local_secret 构造 SecretProvider（内部复制）。
// 警告：仅测试用途。生产路径禁止调用（静态测试拦截）。
func StaticSecret(key []byte) domain.SecretProvider {
	k := make([]byte, len(key))
	copy(k, key)
	return staticSecret{key: k}
}

// Secret 返回密钥副本（调用方修改不影响内部状态）。
func (s staticSecret) Secret() ([]byte, error) {
	k := make([]byte, len(s.key))
	copy(k, s.key)
	return k, nil
}

// String 防止 fmt 打印密钥内容（C-14）。
func (s staticSecret) String() string { return "fingerprint.staticSecret{key=<redacted>}" }

// GoString 防止 fmt %#v 打印密钥内容（C-14）。
func (s staticSecret) GoString() string { return s.String() }
