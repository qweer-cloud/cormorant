package domain

import "errors"

// 领域层哨兵错误。调用方用 errors.Is 判定。
var (
	// ErrNotFound 实体不存在。
	ErrNotFound = errors.New("domain: 实体不存在")
	// ErrInvalidTransition 非法状态转换（含终态重启、同态空转）。
	ErrInvalidTransition = errors.New("domain: 非法状态转换")
	// ErrInvalidArgument 构造/参数不合法。
	ErrInvalidArgument = errors.New("domain: 参数不合法")
	// ErrImmutable 实体创建后不可变，拒绝修改。
	ErrImmutable = errors.New("domain: 实体不可变")
	// ErrOwnershipMismatch 归属不一致（如 Evidence 与 Finding 跨任务）。
	ErrOwnershipMismatch = errors.New("domain: 归属不一致")
)
