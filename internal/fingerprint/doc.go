// Package fingerprint 提供 Cormorant 的规则内 HMAC 指纹服务。
//
// 公式（design-architecture.md v1.1 §2.6）：
//
//	fingerprint = HMAC-SHA256(local_secret,
//	    rule_id || "\x00" || norm_version || "\x00" || normalized_value)
//
// 取前 16 字节 hex（32 字符）。保留 rule_id 参与计算：同值不同规则生成不同
// 指纹，防止不同类型敏感数据误合并；跨规则 Credential Fingerprint 属 P2，
// 不得从本公式删除 rule_id。
//
// 依赖：仅消费 domain.SecretProvider（密钥来源），不实现任何密钥存储
// （Windows 凭据管理器 / Portable secret.bin 属后续 SecretProvider 实现范围）。
//
// 敏感边界：local_secret 只存在于 Service 内部，永不进入日志/错误/查询结果；
// 原始敏感值不进入本包任何持久化对象（本包不落库）。
package fingerprint
