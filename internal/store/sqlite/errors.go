package sqlite

import (
	"errors"
	"strings"

	"cormorant/internal/domain"
	"modernc.org/sqlite"
)

// mapErr 把 SQLite/驱动错误映射为 domain 哨兵错误（P1.1 F-ERRMAP）。
//
// 映射规则（与 memory 语义一致，保证双后端契约统一）：
//   - FOREIGN KEY 失败（父行不存在/被引用）→ domain.ErrOwnershipMismatch
//   - UNIQUE/PRIMARY KEY 冲突 → domain.ErrInvalidArgument（已存在）
//   - CHECK / NOT NULL 失败 → domain.ErrInvalidArgument
//   - 已是 domain 哨兵或 ErrTxnClosed → 原样返回
//   - 其余包装为可 errors.As 透传的原始错误
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	// 已是领域错误或本包事务错误，原样返回。
	if errors.Is(err, domain.ErrNotFound) ||
		errors.Is(err, domain.ErrInvalidArgument) ||
		errors.Is(err, domain.ErrInvalidTransition) ||
		errors.Is(err, domain.ErrImmutable) ||
		errors.Is(err, domain.ErrOwnershipMismatch) ||
		errors.Is(err, ErrTxnClosed) {
		return err
	}

	var se *sqlite.Error
	if errors.As(err, &se) {
		code := int32(se.Code())
		switch {
		case isTriggerCode(code):
			return fmtWrap(domain.ErrImmutable, err)
		case isFKCode(code):
			// F2：保留 domain 哨兵与底层 sqlite.Error（errors.Is / errors.As 均可识别）。
			return fmtWrap(domain.ErrOwnershipMismatch, err)
		case isUniqueCode(code):
			return fmtWrap(domain.ErrInvalidArgument, err)
		case isConstraintCode(code):
			return fmtWrap(domain.ErrInvalidArgument, err)
		}
	}

	// 驱动未暴露结构化码时的字符串回退（modernc 部分路径）。
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "evidence is immutable"):
		return fmtWrap(domain.ErrImmutable, err)
	case strings.Contains(msg, "foreign key"):
		return fmtWrap(domain.ErrOwnershipMismatch, err)
	case strings.Contains(msg, "unique constraint"),
		strings.Contains(msg, "primary key"):
		return fmtWrap(domain.ErrInvalidArgument, err)
	case strings.Contains(msg, "check constraint"),
		strings.Contains(msg, "not null"),
		strings.Contains(msg, "constraint failed"):
		return fmtWrap(domain.ErrInvalidArgument, err)
	}
	return err
}

func fmtWrap(sentinel, err error) error {
	// 保留原始错误文本便于诊断，哨兵供 errors.Is。
	return &wrappedErr{sentinel: sentinel, err: err}
}

type wrappedErr struct {
	sentinel error
	err      error
}

func (w *wrappedErr) Error() string {
	return w.sentinel.Error() + ": " + w.err.Error()
}
func (w *wrappedErr) Unwrap() []error { return []error{w.sentinel, w.err} }

// SQLite 主结果码 / 扩展码（与 sqlite3.h 一致）。
const (
	codeConstraint      = 19
	codeConstraintCheck = 19 | (5 << 8) // 275
	codeConstraintFK    = 19 | (3 << 8) // 787
	codeConstraintNotN  = 19 | (6 << 8) // 1299
	codeConstraintUniq  = 19 | (8 << 8) // 2067
	codeConstraintPK    = 19 | (4 << 8) // 1555
	codeConstraintTrig  = 19 | (9 << 8) // 2323 SQLITE_CONSTRAINT_TRIGGER
)

func isTriggerCode(c int32) bool {
	return c == codeConstraintTrig
}

func isFKCode(c int32) bool {
	return c == codeConstraintFK
}

func isUniqueCode(c int32) bool {
	return c == codeConstraintUniq || c == codeConstraintPK
}

func isConstraintCode(c int32) bool {
	return c == codeConstraint || c == codeConstraintCheck || c == codeConstraintNotN
}
