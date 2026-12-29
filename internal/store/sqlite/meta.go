package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"cormorant/internal/domain"
)

// cormorant_meta 键：fingerprint key 绑定与安全擦除债务。
const (
	metaFingerprintKeyID   = "fingerprint_key_id"
	metaSecureErasePending = "secure_erase_pending"
)

// ---- 安全擦除 ----

// markSecureErasePending 在事务内登记擦除债务并标记 unit（Commit 后擦除）。
// 债务与删除同事务提交：崩溃在 Commit 后、VACUUM 前，下次 Open/Close 重试。
func (u *unit) markSecureErasePending() error {
	u.erasePending = true
	return u.exec(`INSERT INTO cormorant_meta(key, value) VALUES(?, '1')
		ON CONFLICT(key) DO UPDATE SET value='1'`, metaSecureErasePending)
}

func clearSecureEraseDebt(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, `DELETE FROM cormorant_meta WHERE key=?`, metaSecureErasePending); err != nil {
		return fmt.Errorf("%w: 清除擦除债务失败: %v", ErrSecureEraseFailed, mapErr(err))
	}
	// 清除债务的写入本身进 WAL；再 checkpoint 截断，保证 WAL 无旧页残留。
	return walCheckpointTruncate(ctx, conn)
}

// walCheckpointTruncate 执行 wal_checkpoint(TRUNCATE) 并检查 busy。
func walCheckpointTruncate(ctx context.Context, conn *sql.Conn) error {
	var busy, logPages, checkpointed int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).
		Scan(&busy, &logPages, &checkpointed); err != nil {
		return fmt.Errorf("%w: wal_checkpoint 失败: %v", ErrSecureEraseFailed, mapErr(err))
	}
	if busy != 0 {
		return fmt.Errorf("%w: wal_checkpoint 被活跃读连接阻塞（busy），请关闭其他连接后重试", ErrSecureEraseFailed)
	}
	return nil
}

// secureEraseConn 在事务外连接上执行安全擦除：
// checkpoint(TRUNCATE) 清 WAL 旧页 -> VACUUM 重建主库（secure_delete=ON
// 覆写空闲页）-> checkpoint(TRUNCATE) 清 VACUUM 产生的 WAL。
// 边界：SSD 磨损均衡、文件系统快照/备份中的旧副本不在擦除范围。
func secureEraseConn(ctx context.Context, conn *sql.Conn) error {
	if err := walCheckpointTruncate(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("%w: VACUUM 失败: %v", ErrSecureEraseFailed, mapErr(err))
	}
	return walCheckpointTruncate(ctx, conn)
}

// secureErasePending 读取擦除债务（meta 表不存在的旧只读库视为无债务）。
func (s *Store) secureErasePending(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrStoreClosed
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, mapErr(err)
	}
	defer conn.Close()
	var v string
	err = conn.QueryRowContext(ctx, `SELECT value FROM cormorant_meta WHERE key=?`,
		metaSecureErasePending).Scan(&v)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return false, nil
		}
		return false, mapErr(err)
	}
	return v == "1", nil
}

// SecureErase 立即执行安全擦除（checkpoint+VACUUM）并清除债务。
// 无活跃事务时调用；只读 Store 返回错误。失败返回 ErrSecureEraseFailed。
func (s *Store) SecureErase(ctx context.Context) error {
	if s == nil || s.db == nil || s.isClosed() {
		return ErrStoreClosed
	}
	if s.readOnly {
		return fmt.Errorf("%w: 只读 Store 不能执行安全擦除", ErrSecureEraseFailed)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case s.txSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.txSem }()
	return s.secureEraseNow(ctx)
}

// secureEraseNow 调用方已保证无活跃事务（txSem 已持有或 Close 路径）。
func (s *Store) secureEraseNow(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("%w: 获取连接失败: %v", ErrSecureEraseFailed, mapErr(err))
	}
	defer conn.Close()
	if err := secureEraseConn(ctx, conn); err != nil {
		return err
	}
	return clearSecureEraseDebt(ctx, conn)
}

// ---- fingerprint key 绑定 ----

// BindFingerprintKeys 把数据库与当前 fingerprint 密钥绑定并校验一致性，
// 每次可写打开后应调用（CLI/GUI 接线）：
//   - 未绑定：登记 currentID，并把 key_id 为空的旧指纹行回填为 currentID
//     （首次绑定信任当前密钥即历史密钥；若密钥目录曾丢失重建且从未绑定，
//     此情形不可检出，属已知边界）；
//   - 已绑定且等于 currentID：通过（回填空 key_id）；
//   - 已绑定为退役密钥（轮换后首次打开）：更新绑定为 currentID；
//   - 已绑定为未知 key_id（密钥丢失/换钥/账本不一致）：ErrKeyMismatch
//     fail closed，绝不静默继续写新指纹。
func (s *Store) BindFingerprintKeys(ctx context.Context, currentID string, retiredIDs []string) error {
	if s == nil || s.db == nil || s.isClosed() {
		return ErrStoreClosed
	}
	if s.readOnly {
		return fmt.Errorf("sqlite: 只读 Store 不能绑定 key，请用 VerifyFingerprintKeys")
	}
	if currentID == "" {
		return fmt.Errorf("%w: current key_id 必填", domain.ErrInvalidArgument)
	}
	u, err := s.Begin(ctx)
	if err != nil {
		return err
	}
	unit := u.(*unit)
	unlock, err := unit.beginOp(ctx)
	if err != nil {
		_ = u.Rollback()
		return err
	}
	bound, err := unit.metaGet(metaFingerprintKeyID)
	if err != nil {
		unlock()
		_ = u.Rollback()
		return err
	}
	switch {
	case bound == "" || bound == currentID:
		// 首次绑定或一致。
	case containsStr(retiredIDs, bound):
		// 轮换后首次打开：绑定推进到当前钥。
	default:
		unlock()
		_ = u.Rollback()
		return fmt.Errorf("%w: 数据库绑定 key_id=%s，当前 key_id=%s 且不在退役列表（密钥可能丢失或被替换）",
			ErrKeyMismatch, bound, currentID)
	}
	if err := unit.metaSet(metaFingerprintKeyID, currentID); err != nil {
		unlock()
		_ = u.Rollback()
		return err
	}
	// 回填旧行 key_id（绑定推进时旧行属于退役钥 bound，首次绑定属于当前钥）。
	backfill := currentID
	if bound != "" && bound != currentID {
		backfill = bound
	}
	if err := unit.exec(`UPDATE fingerprints SET key_id=? WHERE key_id IS NULL OR key_id=''`, backfill); err != nil {
		unlock()
		_ = u.Rollback()
		return err
	}
	unlock()
	return u.Commit()
}

// VerifyFingerprintKeys 只读校验数据库绑定与密钥一致性（不写库）：
// 未绑定视为通过（历史只读查询不依赖密钥）；绑定未知 key_id 返回
// ErrKeyMismatch。
func (s *Store) VerifyFingerprintKeys(ctx context.Context, currentID string, retiredIDs []string) error {
	if s == nil || s.db == nil || s.isClosed() {
		return ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return mapErr(err)
	}
	defer conn.Close()
	var bound string
	err = conn.QueryRowContext(ctx, `SELECT value FROM cormorant_meta WHERE key=?`,
		metaFingerprintKeyID).Scan(&bound)
	if err == sql.ErrNoRows || (err != nil && strings.Contains(err.Error(), "no such table")) {
		return nil
	}
	if err != nil {
		return mapErr(err)
	}
	if bound == "" || bound == currentID || containsStr(retiredIDs, bound) {
		return nil
	}
	return fmt.Errorf("%w: 数据库绑定 key_id=%s，当前 key_id=%s 且不在退役列表",
		ErrKeyMismatch, bound, currentID)
}

// BoundFingerprintKeyID 返回数据库绑定的 key_id（未绑定返回空串）。
func (s *Store) BoundFingerprintKeyID(ctx context.Context) (string, error) {
	if s == nil || s.db == nil || s.isClosed() {
		return "", ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return "", mapErr(err)
	}
	defer conn.Close()
	var bound string
	err = conn.QueryRowContext(ctx, `SELECT value FROM cormorant_meta WHERE key=?`,
		metaFingerprintKeyID).Scan(&bound)
	if err == sql.ErrNoRows || (err != nil && strings.Contains(err.Error(), "no such table")) {
		return "", nil
	}
	if err != nil {
		return "", mapErr(err)
	}
	return bound, nil
}

// FingerprintKeyStats 按 key_id 统计指纹行数（空 key_id 归入 ""）。
// 销毁退役密钥前须确认其计数为 0。
func (s *Store) FingerprintKeyStats(ctx context.Context) (map[string]int64, error) {
	if s == nil || s.db == nil || s.isClosed() {
		return nil, ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	defer conn.Close()
	rows, err := conn.QueryContext(ctx,
		`SELECT COALESCE(key_id,''), COUNT(*) FROM fingerprints GROUP BY COALESCE(key_id,'')`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, mapErr(err)
		}
		out[id] = n
	}
	return out, mapErr(rows.Err())
}

func (u *unit) metaGet(key string) (string, error) {
	var v string
	err := u.queryRow(`SELECT value FROM cormorant_meta WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", mapErr(err)
	}
	return v, nil
}

func (u *unit) metaSet(key, value string) error {
	return u.exec(`INSERT INTO cormorant_meta(key, value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
}

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// ---- 指纹迁移（轮换并存期） ----

// MigrateFingerprint 在当前事务内把旧指纹行迁移到新指纹值（轮换后
// 退役候选命中时调用）：findings/assets/relationships 引用一并改指，
// 新行 key_id 记为数据库当前绑定。目标行已存在时合并统计
// （total_hits 相加、first_seen 取早、last_seen 取晚）后删除旧行。
// rule_id 不一致（碰撞）拒绝。旧行不存在返回 ErrNotFound。
// 本方法是 domain.UnitOfWork 之外的扩展，调用方经类型断言使用：
//
//	if m, ok := uow.(interface{ MigrateFingerprint(context.Context, domain.FingerprintValue, domain.FingerprintValue) error }); ok { ... }
func (u *unit) MigrateFingerprint(ctx context.Context, oldValue, newValue domain.FingerprintValue) error {
	unlock, err := u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if oldValue == "" || newValue == "" {
		return fmt.Errorf("%w: fingerprint 值必填", domain.ErrInvalidArgument)
	}
	if oldValue == newValue {
		return nil
	}
	oldRec, err := fingerprintRepo{u}.get(oldValue)
	if err != nil {
		return err
	}
	bound, err := u.metaGet(metaFingerprintKeyID)
	if err != nil {
		return err
	}
	newRec, err := fingerprintRepo{u}.get(newValue)
	switch {
	case err == nil:
		// 目标已存在：合并。
		if newRec.RuleID != oldRec.RuleID {
			return fmt.Errorf("%w: %s 与 %s", ErrFingerprintCollision, oldValue, newValue)
		}
		merged := mergeFingerprintRecords(newRec, oldRec)
		if err := u.exec(`UPDATE fingerprints SET first_seen=?, last_seen=?, total_hits=?,
			first_task_id=?, last_task_id=?, key_id=? WHERE fingerprint=?`,
			formatTime(merged.FirstSeen), formatTime(merged.LastSeen), merged.TotalHits,
			nullStr(string(merged.FirstTaskID)), nullStr(string(merged.LastTaskID)),
			nullStr(bound), string(newValue)); err != nil {
			return err
		}
	case errors.Is(err, domain.ErrNotFound):
		// 目标不存在：复制旧行到新值（先建新行满足 findings FK）。
		if err := u.exec(`INSERT INTO fingerprints(fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id,key_id)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			string(newValue), oldRec.RuleID, oldRec.NormVersion,
			formatTime(oldRec.FirstSeen), formatTime(oldRec.LastSeen), oldRec.TotalHits,
			nullStr(string(oldRec.FirstTaskID)), nullStr(string(oldRec.LastTaskID)),
			nullStr(bound)); err != nil {
			return err
		}
	default:
		return err
	}
	// 改指全部引用后删除旧行。relationships 先删改指后会与既有行
	// 复合唯一冲突的重复行（同一关系已指向新指纹），再改指剩余行。
	for _, stmt := range []string{
		`DELETE FROM relationships WHERE from_kind='fingerprint' AND from_id=?
			AND EXISTS (SELECT 1 FROM relationships r2 WHERE r2.from_kind='fingerprint' AND r2.from_id=?
				AND r2.to_kind=relationships.to_kind AND r2.to_id=relationships.to_id
				AND r2.rel=relationships.rel AND r2.evidence_ref=relationships.evidence_ref)`,
		`DELETE FROM relationships WHERE to_kind='fingerprint' AND to_id=?
			AND EXISTS (SELECT 1 FROM relationships r2 WHERE r2.to_kind='fingerprint' AND r2.to_id=?
				AND r2.from_kind=relationships.from_kind AND r2.from_id=relationships.from_id
				AND r2.rel=relationships.rel AND r2.evidence_ref=relationships.evidence_ref)`,
	} {
		if err := u.exec(stmt, string(oldValue), string(newValue)); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		`UPDATE findings SET fingerprint_id=? WHERE fingerprint_id=?`,
		`UPDATE assets SET fingerprint_id=? WHERE fingerprint_id=?`,
		`UPDATE relationships SET from_id=? WHERE from_kind='fingerprint' AND from_id=?`,
		`UPDATE relationships SET to_id=? WHERE to_kind='fingerprint' AND to_id=?`,
	} {
		if err := u.exec(stmt, string(newValue), string(oldValue)); err != nil {
			return err
		}
	}
	return u.exec(`DELETE FROM fingerprints WHERE fingerprint=?`, string(oldValue))
}

// mergeFingerprintRecords 合并两条指纹统计（a 为保留行）。
func mergeFingerprintRecords(a, b domain.FingerprintRecord) domain.FingerprintRecord {
	out := a
	out.TotalHits = a.TotalHits + b.TotalHits
	if b.FirstSeen.Before(a.FirstSeen) {
		out.FirstSeen = b.FirstSeen
		out.FirstTaskID = b.FirstTaskID
	}
	if b.LastSeen.After(a.LastSeen) {
		out.LastSeen = b.LastSeen
		out.LastTaskID = b.LastTaskID
	}
	if b.NormVersion > a.NormVersion {
		out.NormVersion = b.NormVersion
	}
	return out
}
