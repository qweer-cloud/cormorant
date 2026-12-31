// Package sqlite 实现 domain 仓储接口的 SQLite 持久化 Store（P1.2）。
//
// # Driver 选择
//
// 采用 modernc.org/sqlite（纯 Go，无 CGO）：
//   - 与 design-architecture.md §内部依赖表指定一致；
//   - 当前 Windows 环境 CGO_ENABLED=0 且无 gcc，mattn/go-sqlite3 无法构建；
//   - 纯 Go 驱动便于交叉编译与 CI，无需 MSVC/MinGW 工具链。
//
// 注意：go test -race 本身需要 cgo+gcc，与 SQLite 驱动无关；有 GCC 后补跑。
//
// # 连接与并发模型（对齐架构 §3.3 + domain.UnitOfWork 契约）
//
//   - 单写者：同一时刻仅一个活跃写 UnitOfWork（txSem），写事务用 BEGIN IMMEDIATE
//     提前取写锁，避免 WAL 升级死锁；纯读走独立 mode=ro 连接池的 deferred
//     事务读 WAL 快照，不抢写锁、不占 txSem，外部写者持锁时读旧快照；
//   - 同一 UnitOfWork 上的仓储操作与 Commit/Rollback 经 unit.mu 互斥串行
//     （database/sql 的 Tx/Conn 本身也不允许并发使用；这是契约要求的落地，
//     不是内存实现的照搬）；
//   - PRAGMA：journal_mode=WAL（库级）、foreign_keys=ON（每连接）、
//     busy_timeout=5000。
//
// # Delete 语句级原子（P1.1 F-SAVEPOINT）
//
// TaskRepository.Delete 在外层事务内使用 SAVEPOINT：任一步失败 ROLLBACK TO +
// RELEASE，不留下部分删除；即使调用方误 Commit 也安全。事务级契约不变：
// 返回错误后调用方必须 Rollback 整个事务（fail-stop）。
//
// # 敏感数据
//
// Raw-First：finding 完整原始值保存在兼容物理列 value_masked，value_enc 默认 NULL；
// 无 normalized 列（架构 v1.1 废除）。数据库、WAL/SHM 与备份可能包含真实敏感值。
// 加固（2026-12-27）：主库/WAL/SHM/锁文件 POSIX 0600、Windows 仅当前用户+SYSTEM
// 受保护 DACL；secure_delete=ON；删除任务/审计 Prune 后在 Commit 时
// checkpoint(TRUNCATE)+VACUUM 安全擦除，失败明确报错且擦除债务持久化重试；
// 路径规范化（解 junction/subst/8.3 别名）后租约锁收敛，符号链接拒绝跟随；
// application_id 防收编任意 SQLite 文件。
package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"cormorant/internal/domain"
	sqliteDriver "modernc.org/sqlite" // 纯 Go SQLite 驱动
)

// ErrTxnClosed 事务结束后继续使用 UnitOfWork。
var ErrTxnClosed = errors.New("sqlite: 事务已结束")

// ErrConnDiscarded 连接已因收尾失败被物理丢弃，事务随连接关闭被 SQLite
// 自动回滚而终止。此后任何仓储操作与 Commit 均不可执行；Rollback 视为
// 已完成（幂等）返回 nil（P1.2 复验 F1）。
var ErrConnDiscarded = errors.New("sqlite: 连接已丢弃，事务已终止")

// ErrStoreClosed Store 已关闭后继续使用。
var ErrStoreClosed = errors.New("sqlite: Store 已关闭")

// ErrSecureEraseFailed 删除已提交但安全擦除（checkpoint/VACUUM）未完成；
// 已删明文可能仍残留在 freelist/WAL。擦除债务已持久化，可经
// Store.SecureErase 重试，下次 Open/Close 也会重试。
var ErrSecureEraseFailed = errors.New("sqlite: 安全擦除未完成")

// ErrTooManyRows 列表查询超过硬上限（防无界载入明文，C-19）。
var ErrTooManyRows = errors.New("sqlite: 查询结果超过上限，请缩小过滤条件或分页")

// ErrKeyMismatch 数据库绑定的 fingerprint key_id 与当前密钥不一致
// （密钥丢失/换钥/账本不一致时 fail closed，绝不静默继续）。
var ErrKeyMismatch = errors.New("sqlite: fingerprint key_id 与数据库绑定不一致")

// ErrFingerprintCollision 指纹值碰撞但 rule_id 不同，拒绝覆盖合并。
var ErrFingerprintCollision = errors.New("sqlite: 指纹碰撞（rule_id 不一致），拒绝覆盖")

// cleanupTimeout 事务收尾（COMMIT / ROLLBACK / SAVEPOINT 清理）独立超时。
// 收尾语句绝不能依赖业务 Context：业务 ctx 被取消后 ROLLBACK 仍必须执行，
// 否则带残留事务的连接回池会污染后续 Begin（P1.2 复审 S1）。
const cleanupTimeout = 5 * time.Second

// eraseTimeout 安全擦除（checkpoint+VACUUM）专用超时：大库 VACUUM
// 可能远超事务收尾超时，单独给足时间，超时明确报错保留债务。
const eraseTimeout = 10 * time.Minute

// cleanupCtx 返回独立于业务 Context 的收尾上下文（带超时）。
func cleanupCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), cleanupTimeout)
}

// Store 是 SQLite 仓储入口，实现 domain.Store。
type Store struct {
	db     *sql.DB
	readDB *sql.DB // 纯读连接池（mode=ro + query_only）；OpenReadOnly 时为 nil（复用 db）
	path   string
	txSem  chan struct{} // 容量 1：单写者

	readOnly   bool // OpenReadOnly 打开：Begin 用普通 BEGIN，连接为 mode=ro + query_only
	leaseMu    sync.Mutex
	leaseFile  *os.File // 非 nil 表示本 Store 持有跨进程写者租约（锁文件）
	extraLease *os.File // POSIX 主库文件 flock（硬链接别名互斥）；Windows 为 nil
	mu         sync.Mutex
	closed     bool
}

var (
	_ domain.Store         = (*Store)(nil)
	_ domain.ReadOnlyStore = (*Store)(nil)
	_ domain.UnitOfWork    = (*unit)(nil)
)

// Open 打开（或创建）SQLite 数据库并完成初始化。
//
//   - 路径先规范化（解父目录链接/junction/subst/8.3 别名），最终分量
//     为符号链接时拒绝；父目录缺失时以 0700 创建；
//   - 主库/WAL/SHM/租约锁预创建并收紧权限（POSIX 0600；Windows 仅
//     当前用户+SYSTEM 受保护 DACL），失败明确报错不静默降级；
//   - WAL / foreign_keys / busy_timeout / secure_delete=ON；
//   - application_id 与结构完整性校验后迁移/修复（拒绝收编任意库）；
//   - quick_check 全量 + foreign_key_check；
//   - 崩溃恢复仅在持有跨进程写者租约时执行；
//   - 存在未完成安全擦除债务且持有租约时尝试擦除（失败保留债务，
//     Close/SecureErase 时再报错重试）。
func Open(path string) (*Store, error) {
	if err := validatePath(path); err != nil {
		return nil, err
	}
	canonical, err := canonicalDBPath(path, true)
	if err != nil {
		return nil, err
	}
	if err := prepareDBFiles(canonical); err != nil {
		return nil, err
	}
	s := &Store{
		path:  canonical,
		txSem: make(chan struct{}, 1),
	}
	lf, extra, acquired, lerr := acquireWriterLease(canonical)
	if lerr != nil {
		return nil, lerr
	}
	if acquired {
		pinLeaseFile(lf)
		s.leaseFile = lf
		s.extraLease = extra
		if extra != nil {
			pinLeaseFile(extra)
		}
	}
	if err := s.initWithRetry(context.Background()); err != nil {
		s.releaseLease()
		return nil, err
	}
	if err := hardenDBFiles(canonical); err != nil {
		_ = s.db.Close()
		s.releaseLease()
		return nil, err
	}
	if err := s.openReadPool(); err != nil {
		_ = s.db.Close()
		s.releaseLease()
		return nil, err
	}
	// 安全擦除债务重试（持租约时）：失败不阻断打开，债务保留待重试。
	if s.OwnsWriterLease() {
		if pending, err := s.secureErasePending(context.Background()); err == nil && pending {
			_ = s.SecureErase(context.Background())
		}
	}
	return s, nil
}

// CheckDatabaseFilePrivacy 只读校验主库/WAL/SHM/锁文件权限是否收紧
// （POSIX 0600 / Windows 受保护 DACL 仅当前用户+SYSTEM），不修改任何文件。
// 供只读打开（history）等路径向用户告警宽权限明文库。
func CheckDatabaseFilePrivacy(path string) error {
	if err := validatePath(path); err != nil {
		return err
	}
	canonical, err := canonicalDBPath(path, false)
	if err != nil {
		return err
	}
	return checkDBFilesPrivacy(canonical)
}

// initRetryMax 初始化/迁移阶段对 SQLITE_BUSY 的最大尝试次数（总等待约 2.5s，
// 覆盖另一个进程迁移/初始化的合理时长，同时避免无限重试掩盖死锁/损坏）。
const initRetryMax = 8

// initWithRetry 在并发初始化/迁移导致的短暂竞争错误上做有界退避重试。
// 每次重试都重新 sql.Open 建立独立连接池：失败连接可能保留 SQLite 只读/锁状态，
// 复用同一连接池会令后续重试持续失败（第三轮复验的 SQLITE_READONLY 根因）。
// 非重试类错误（损坏、CANTOPEN、版本过高、语法/约束错误）立即返回。
func (s *Store) initWithRetry(ctx context.Context) error {
	delay := 50 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < initRetryMax; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(delay):
				if delay < 400*time.Millisecond {
					delay *= 2
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		db, err := sql.Open("sqlite", dsn(s.path))
		if err != nil {
			return fmt.Errorf("sqlite: 打开数据库失败: %w", mapErr(err))
		}
		// 单写模型 + 单物理连接复用：所有非事务 QuickCheck/Begin 共享 init 已完成
		// WAL 切换的同一条连接，避免多进程并发开关连接时对旧 -wal/-shm 句柄产生
		// 跨代际引用（SQLITE_READONLY_ROLLBACK 264 / BUSY），也避免多连接并发写冲突。
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
		s.db = db
		err = s.init(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		_ = db.Close()
		s.db = nil
		if !isRetryableInitError(err, s.path) {
			return err
		}
	}
	if lastErr != nil {
		return fmt.Errorf("sqlite: 数据库初始化重试 %d 次仍失败: %w", initRetryMax, lastErr)
	}
	return fmt.Errorf("sqlite: 数据库初始化失败")
}

const (
	sqliteCodeBusy     = 5
	sqliteCodeLocked   = 6
	sqliteCodeReadonly = 8
)

// sqliteErrorCode 返回主结果码（剥离扩展码高位）；非结构化错误返回 ok=false。
func sqliteErrorCode(err error) (int, bool) {
	var se *sqliteDriver.Error
	if errors.As(err, &se) {
		return se.Code() & 0xff, true
	}
	return 0, false
}

// isRetryableInitError 明确区分竞争类错误与损坏/权限/语法类错误：
//   - BUSY/LOCKED 可重试；
//   - READONLY 仅在文件本身可写时按并发切换 WAL 的短暂状态重试（真实只读立即失败）；
//   - 损坏/非数据库/CANTOPEN/版本过高/DDL 错误不重试。
func isRetryableInitError(err error, path string) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "file is not a database") ||
		strings.Contains(msg, "database disk image is malformed") ||
		strings.Contains(msg, "no such column") ||
		strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "超过本程序支持") ||
		strings.Contains(msg, "syntax error") ||
		strings.Contains(msg, "constraint failed") {
		return false
	}
	if code, ok := sqliteErrorCode(err); ok {
		switch code {
		case sqliteCodeBusy, sqliteCodeLocked:
			return true
		case sqliteCodeReadonly:
			return fileWritable(path)
		default:
			return false
		}
	}
	if strings.Contains(msg, "attempt to write a readonly database") {
		return fileWritable(path)
	}
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func fileWritable(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		// 文件尚未创建：允许重试（并发首次创建竞争）。
		return os.IsNotExist(err)
	}
	return info.Mode().Perm()&0o222 != 0
}

// init 在单连接上执行 PRAGMA、完整性检查、迁移与崩溃恢复。
func (s *Store) init(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite: 获取初始化连接失败: %w", mapErr(err))
	}
	defer conn.Close()

	// 兜底再设一次（DSN 已带，保证每连接生效）。
	for _, p := range []string{
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
		"PRAGMA secure_delete=ON",
	} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("sqlite: 设置 %s 失败: %w", p, mapErr(err))
		}
	}
	var secureDelete int
	if err := conn.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&secureDelete); err != nil {
		return fmt.Errorf("sqlite: 读取 secure_delete 失败: %w", mapErr(err))
	}
	if secureDelete != 1 {
		return fmt.Errorf("sqlite: secure_delete 未生效（=%d），拒绝打开明文库", secureDelete)
	}

	if err := quickCheckConn(ctx, conn); err != nil {
		return err
	}

	if err := migrate(ctx, conn, s.OwnsWriterLease()); err != nil {
		return err
	}
	if err := foreignKeyCheck(ctx, conn); err != nil {
		return err
	}
	if s.OwnsWriterLease() {
		if err := recoverInterrupted(ctx, conn); err != nil {
			return err
		}
	}
	// WAL 切换放在迁移/恢复之后：迁移本身在现有 journal 模式下由 BEGIN IMMEDIATE
	// 串行化，避免两个连接同时首次切换 WAL 互相触发 SQLITE_BUSY/SQLITE_READONLY。
	return ensureWAL(ctx, conn)
}

// ensureWAL 确保数据库处于 WAL 模式。已为 WAL 时只读检查、不执行写操作；
// 首次切换失败由 initWithRetry 以全新连接池有界重试。
func ensureWAL(ctx context.Context, conn *sql.Conn) error {
	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("sqlite: 读取 journal_mode 失败: %w", mapErr(err))
	}
	if strings.EqualFold(mode, "wal") {
		return nil
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return fmt.Errorf("sqlite: 设置 PRAGMA journal_mode=WAL 失败: %w", mapErr(err))
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("sqlite: 确认 journal_mode 失败: %w", mapErr(err))
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("sqlite: 设置 WAL 后 journal_mode 仍非 wal（%q）", mode)
	}
	return nil
}

// Path 返回数据库文件路径（规范化后的真实路径）。
// SecureErasePending 报告是否存在未完成的安全擦除债务（删除已提交
// 但 checkpoint/VACUUM 未成功）。Open 重试失败时债务保留，调用方可
// 据此告警并调 SecureErase 重试；Close 也会尝试并报错。
func (s *Store) SecureErasePending(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.secureErasePending(ctx)
}

func (s *Store) Path() string { return s.path }

// quickCheckConn 执行 PRAGMA quick_check 并读取全部行（C-21）。
func quickCheckConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA quick_check")
	if err != nil {
		return fmt.Errorf("sqlite: 完整性检查失败: %w", mapErr(err))
	}
	defer rows.Close()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("sqlite: 完整性检查失败: %w", mapErr(err))
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: 完整性检查失败: %w", mapErr(err))
	}
	if len(problems) > 0 {
		return fmt.Errorf("sqlite: 数据库损坏: quick_check=%s", strings.Join(problems, "; "))
	}
	return nil
}

func (s *Store) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Close 关闭数据库并释放租约。存在安全擦除债务时先尝试擦除，
// 失败返回 ErrSecureEraseFailed（数据库仍关闭，债务保留待下次重试）。
// 可重复调用。
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	if s.readDB != nil {
		_ = s.readDB.Close()
		s.readDB = nil
	}
	var eraseErr error
	if !s.readOnly && s.db != nil {
		if pending, err := s.secureErasePending(context.Background()); err == nil && pending {
			eraseErr = s.secureEraseNow(context.Background())
		}
	}
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	// 先关闭数据库再释放租约：避免新持有者在旧连接池尚未收尾时进入恢复。
	s.releaseLease()
	if eraseErr != nil {
		return eraseErr
	}
	return err
}

// QuickCheck 执行完整性检查：quick_check 全量行 + foreign_key_check。
// 返回 "ok" 或问题汇总；Store 为 nil/已关闭时返回错误（不 panic）。
func (s *Store) QuickCheck(ctx context.Context) (string, error) {
	if s == nil || s.db == nil || s.isClosed() {
		return "", ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	delay := 15 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(delay):
				if delay < 100*time.Millisecond {
					delay *= 2
				}
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		conn, err := s.db.Conn(ctx)
		if err != nil {
			lastErr = err
			if !isRetryableInitError(err, s.path) {
				return "", mapErr(err)
			}
			continue
		}
		err = quickCheckConn(ctx, conn)
		if err == nil {
			err = foreignKeyCheck(ctx, conn)
		}
		if err == nil {
			_ = conn.Close()
			return "ok", nil
		}
		// 完整性问题不是竞争错误：直接返回问题文本。
		if strings.Contains(err.Error(), "数据库损坏") || strings.Contains(err.Error(), "外键完整性违规") {
			_ = conn.Close()
			return strings.TrimPrefix(err.Error(), "sqlite: "), nil
		}
		evictPoolConn(conn)
		lastErr = err
		if !isRetryableInitError(err, s.path) {
			return "", mapErr(err)
		}
	}
	return "", mapErr(lastErr)
}

// evictPoolConn 将失败物理连接从 database/sql 池中彻底关闭剔除，避免残留
// WAL/SHM 句柄或锁状态的连接被下一次查询复用。锁文件/数据库文件不受影响。
func evictPoolConn(conn *sql.Conn) {
	if conn == nil {
		return
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

// recoverInterrupted 崩溃恢复：Pending/Running 残留置 Failed(fail_reason=interrupted)。
// 仅在持有跨进程写者租约时由 init 调用（无其他存活写者实例），且只在确实存在
// 残留时才取写锁，避免每次打开都无谓争抢。Pending 残留从未启动，不伪造
// started_at；每条恢复与审计事件同事务落库，释放 max_running 名额。
func recoverInterrupted(ctx context.Context, conn *sql.Conn) error {
	var one int
	err := conn.QueryRowContext(ctx,
		`SELECT 1 FROM scan_tasks WHERE status IN ('pending','running') LIMIT 1`).Scan(&one)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sqlite: 崩溃恢复检查失败: %w", mapErr(err))
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("sqlite: 崩溃恢复开启事务失败: %w", mapErr(err))
	}
	committed := false
	defer func() {
		if !committed {
			cctx, cancel := cleanupCtx()
			_, _ = conn.ExecContext(cctx, `ROLLBACK`)
			cancel()
		}
	}()
	// 写锁内复查：检查与更新之间非租约进程可能已启动/取消任务，以锁内状态为准。
	rows, err := conn.QueryContext(ctx,
		`SELECT id, status FROM scan_tasks WHERE status IN ('pending','running')`)
	if err != nil {
		return fmt.Errorf("sqlite: 崩溃恢复检查失败: %w", mapErr(err))
	}
	type residual struct{ id, status string }
	var residuals []residual
	for rows.Next() {
		var r residual
		if err := rows.Scan(&r.id, &r.status); err != nil {
			rows.Close()
			return fmt.Errorf("sqlite: 崩溃恢复检查失败: %w", mapErr(err))
		}
		residuals = append(residuals, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("sqlite: 崩溃恢复检查失败: %w", mapErr(err))
	}
	rows.Close()
	now := formatTimeNowUTC()
	for _, r := range residuals {
		if _, err := conn.ExecContext(ctx, `
			UPDATE scan_tasks
			SET status='failed', fail_reason='interrupted', finished_at=?
			WHERE id=? AND status=?`, now, r.id, r.status); err != nil {
			return fmt.Errorf("sqlite: 崩溃恢复失败: %w", mapErr(err))
		}
		ev, err := domain.NewAuditEvent(domain.AuditEventOption{
			Actor:      domain.ActorSystem,
			Action:     domain.AuditTaskStatusChanged,
			TargetKind: "task",
			TargetID:   r.id,
			Detail: map[string]string{
				"status":      string(domain.TaskStatusFailed),
				"from_status": r.status,
				"reason_code": domain.FailReasonInterrupted,
			},
		})
		if err != nil {
			return fmt.Errorf("sqlite: 崩溃恢复审计失败: %w", err)
		}
		rec := ev.Record()
		detailJSON, err := marshalMeta(rec.Detail)
		if err != nil {
			return fmt.Errorf("sqlite: 崩溃恢复审计失败: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO audit_events(id,at,actor,action,target_kind,target_id,detail_json)
			VALUES(?,?,?,?,?,?,?)`,
			string(rec.ID), formatTime(rec.At), string(rec.Actor), string(rec.Action),
			nullStr(rec.TargetKind), nullStr(rec.TargetID), detailJSON); err != nil {
			return fmt.Errorf("sqlite: 崩溃恢复审计失败: %w", mapErr(err))
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("sqlite: 崩溃恢复提交失败: %w", mapErr(err))
	}
	committed = true
	return nil
}

// Begin 开启事务单元（BEGIN IMMEDIATE）。同一时刻仅一个活跃事务。
func (s *Store) Begin(ctx context.Context) (domain.UnitOfWork, error) {
	if s == nil || s.db == nil || s.isClosed() {
		return nil, ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// 已取消 ctx 确定性失败，不与 txSem 可用性竞态随机成功（C-11）。
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.txSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-s.txSem
		return nil, err
	}

	stmt := "BEGIN IMMEDIATE"
	if s.readOnly {
		// 只读 Store：使用普通 BEGIN（延迟只读事务），避免在 mode=ro 连接上请求写锁。
		stmt = "BEGIN"
	}
	delay := 15 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(delay):
				if delay < 100*time.Millisecond {
					delay *= 2
				}
			case <-ctx.Done():
				<-s.txSem
				return nil, ctx.Err()
			}
		}
		conn, err := s.db.Conn(ctx)
		if err != nil {
			lastErr = err
			if !isRetryableInitError(err, s.path) {
				<-s.txSem
				return nil, fmt.Errorf("sqlite: 获取事务连接失败: %w", mapErr(err))
			}
			continue
		}
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			evictPoolConn(conn)
			lastErr = err
			if !s.readOnly && isRetryableInitError(err, s.path) {
				continue
			}
			<-s.txSem
			return nil, fmt.Errorf("sqlite: 开启事务失败: %w", mapErr(err))
		}
		return &unit{store: s, conn: conn, ctx: ctx}, nil
	}
	<-s.txSem
	return nil, fmt.Errorf("sqlite: 开启事务多次重试仍失败: %w", mapErr(lastErr))
}

// openReadPool 打开独立纯读连接池（mode=ro + query_only，DSN 已带 pragma）。
// 在 init（迁移/恢复/WAL 切换）与文件加固之后调用；探活一条连接确认
// 只读快照可读，失败明确报错不静默降级为写锁读。
func (s *Store) openReadPool() error {
	db, err := sql.Open("sqlite", readOnlyDSN(s.path))
	if err != nil {
		return fmt.Errorf("sqlite: 打开只读连接池失败: %w", mapErr(err))
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("sqlite: 只读连接池探活失败: %w", mapErr(err))
	}
	var queryOnly int
	err = conn.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly)
	_ = conn.Close()
	if err != nil || queryOnly != 1 {
		_ = db.Close()
		return fmt.Errorf("sqlite: 只读连接池探活失败: query_only=%d err=%v", queryOnly, mapErr(err))
	}
	s.readDB = db
	return nil
}

// BeginReadOnly 开启纯读快照事务（deferred BEGIN，mode=ro 连接）：
// 不取写锁、不占 txSem，外部写者持 BEGIN IMMEDIATE 时仍读 WAL 旧快照；
// 快照在首次读时固定，事务内多次查询一致。以 Rollback 结束。
func (s *Store) BeginReadOnly(ctx context.Context) (domain.UnitOfWork, error) {
	if s == nil || s.db == nil || s.isClosed() {
		return nil, ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pool := s.readDB
	if pool == nil {
		// OpenReadOnly 的 Store：db 本身即 mode=ro 池。
		pool = s.db
	}
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 获取只读事务连接失败: %w", mapErr(err))
	}
	if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
		evictPoolConn(conn)
		return nil, fmt.Errorf("sqlite: 开启只读事务失败: %w", mapErr(err))
	}
	return &unit{store: s, conn: conn, ctx: ctx, readOnly: true}, nil
}

// unit 是一个事务单元，实现 domain.UnitOfWork。
//
// 并发契约（与 memory 一致的语义、SQLite 合适的实现）：
// 同一 UnitOfWork 上的仓储操作与 Commit/Rollback 在 u.mu 上互斥串行；
// 事务结束后一切操作返回 ErrTxnClosed；连接被丢弃后一切操作返回
// ErrConnDiscarded / Rollback 幂等成功（见 discardConn）。
// 这是 database/sql 连接/事务使用的硬性要求，而非对内存锁的照搬。
type unit struct {
	store     *Store
	conn      *sql.Conn
	ctx       context.Context // Begin 的事务 ctx
	opCtx     context.Context // 当前操作合并 ctx（操作 ctx ∩ 事务 ctx）
	mu        sync.Mutex
	done      bool
	readOnly  bool // BeginReadOnly 快照单元：不占 txSem，Commit 失败关闭
	discarded bool // 收尾失败后连接已物理丢弃，事务已随连接关闭回滚
	// erasePending 本事务删除了含明文的行，Commit 后须安全擦除。
	erasePending bool
}

// beginOp 检查事务活跃性与 ctx 并锁定本次操作，返回解锁函数。
// 操作 ctx 与事务 ctx 取交集：任一取消，操作即取消（C-11 双后端一致）。
func (u *unit) beginOp(ctx context.Context) (func(), error) {
	u.mu.Lock()
	if u.done {
		u.mu.Unlock()
		return nil, ErrTxnClosed
	}
	if u.discarded {
		u.mu.Unlock()
		return nil, ErrConnDiscarded
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		u.mu.Unlock()
		return nil, err
	}
	if err := u.ctx.Err(); err != nil {
		u.mu.Unlock()
		return nil, err
	}
	merged, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(u.ctx, cancel)
	u.opCtx = merged
	return func() {
		stop()
		cancel()
		u.opCtx = nil
		u.mu.Unlock()
	}, nil
}

// effectiveCtx 当前操作 ctx（beginOp 内）或事务 ctx。
func (u *unit) effectiveCtx() context.Context {
	if u.opCtx != nil {
		return u.opCtx
	}
	return u.ctx
}

// Tasks 返回任务仓储。
func (u *unit) Tasks() domain.TaskRepository { return taskRepo{u} }

// Inputs 返回输入清单仓储。
func (u *unit) Inputs() domain.ScanInputRepository { return inputRepo{u} }

// Findings 返回发现仓储。
func (u *unit) Findings() domain.FindingRepository { return findingRepo{u} }

// Evidence 返回证据仓储。
func (u *unit) Evidence() domain.EvidenceRepository { return evidenceRepo{u} }

// Fingerprints 返回指纹仓储。
func (u *unit) Fingerprints() domain.FingerprintRepository { return fingerprintRepo{u} }

// Assets 返回资产仓储。
func (u *unit) Assets() domain.AssetRepository { return assetRepo{u} }

// Relationships 返回关系仓储。
func (u *unit) Relationships() domain.RelationshipRepository { return relRepo{u} }

// Audit 返回审计仓储。
func (u *unit) Audit() domain.AuditEventRepository { return auditRepo{u} }

// Registry 返回跨任务注册表仓储。
func (u *unit) Registry() domain.RegistryRepository { return registryRepo{u} }

// Targets 返回目标登记仓储。
func (u *unit) Targets() domain.TargetRepository { return targetRepo{u} }

// Commit 提交事务（COMMIT）。
//
// 收尾语句用独立清理 Context（S1）：COMMIT 与失败后的兜底 ROLLBACK 不因
// 业务 ctx 取消而无法执行。连接最终状态三选一，绝不含糊：
//   - 提交成功 → 连接干净，回池；
//   - 提交失败但兜底 ROLLBACK 成功 → 连接干净，回池；
//   - ROLLBACK 也失败 → 丢弃连接，绝不回池（残留事务不得污染后续 Begin）。
//
// 若业务 ctx 在 Commit 前已取消（含超时），事务视为 doomed——与 database/sql
// Tx 语义一致（"Tx.Commit will return an error if the context is canceled"）：
// 不执行 COMMIT，回滚收尾后返回 ctx 错误。
//
// 连接已丢弃（discardConn）时：事务已随连接关闭被 SQLite 回滚，Commit 必然
// 失败（返回 ErrConnDiscarded），部分删除/部分写入不可能落库。
func (u *unit) Commit() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return ErrTxnClosed
	}
	u.done = true
	defer u.release()

	if u.readOnly {
		// 只读快照单元不得提交写入：回滚收尾并失败关闭。
		ctx, cancel := cleanupCtx()
		_, _ = u.conn.ExecContext(ctx, "ROLLBACK")
		cancel()
		_ = u.conn.Close()
		return ErrTxnClosed
	}
	if u.discarded {
		return fmt.Errorf("sqlite: 提交事务失败: %w", ErrConnDiscarded)
	}

	ctx, cancel := cleanupCtx()
	defer cancel()

	if err := u.ctx.Err(); err != nil {
		// 业务 ctx 已取消：事务不可提交，回滚收尾。
		if _, rbErr := u.conn.ExecContext(ctx, "ROLLBACK"); rbErr != nil {
			u.discardConn()
		} else {
			_ = u.conn.Close()
		}
		return fmt.Errorf("sqlite: 提交事务失败: %w", err)
	}

	if _, err := u.conn.ExecContext(ctx, "COMMIT"); err != nil {
		commitErr := fmt.Errorf("sqlite: 提交事务失败: %w", mapErr(err))
		// COMMIT 失败时尽力回滚（清理 ctx）；回滚失败则丢弃连接。
		if _, rbErr := u.conn.ExecContext(ctx, "ROLLBACK"); rbErr != nil {
			u.discardConn()
			return commitErr
		}
		_ = u.conn.Close()
		return commitErr
	}
	// 提交已成功：连接归还错误不得误报为提交失败（C-22，重试会重复写入）。
	// 安全擦除在同一连接上、事务外执行（VACUUM 不能在事务内）。
	if u.erasePending && !u.store.readOnly {
		ectx, ecancel := context.WithTimeout(context.Background(), eraseTimeout)
		err := secureEraseConn(ectx, u.conn)
		if err == nil {
			err = clearSecureEraseDebt(ectx, u.conn)
		}
		ecancel()
		if err != nil {
			_ = u.conn.Close()
			return err
		}
	}
	_ = u.conn.Close()
	return nil
}

// Rollback 回滚事务（ROLLBACK）。
//
// ROLLBACK 用独立清理 Context（S1）：业务 ctx 取消后仍能执行。
// ROLLBACK 失败时丢弃连接，绝不把可能带残留事务的连接归还连接池。
//
// 连接已丢弃（discardConn）时：事务已在丢弃时随连接关闭被 SQLite 自动回滚，
// Rollback 幂等返回 nil（fail-stop 调用方可正常收尾），不再触碰失效连接。
func (u *unit) Rollback() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return ErrTxnClosed
	}
	u.done = true
	defer u.release()

	if u.discarded {
		return nil
	}

	ctx, cancel := cleanupCtx()
	defer cancel()
	if _, err := u.conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		u.discardConn()
		return fmt.Errorf("sqlite: 回滚事务失败: %w", mapErr(err))
	}
	_ = u.conn.Close() // 回滚已成功，归还错误不误报（C-22）
	return nil
}

// discardConn 丢弃当前连接，绝不归还连接池。
//
// database/sql 惯例：经 Conn.Raw 以 driver.ErrBadConn 结束会话后，
// 连接池直接丢弃底层连接（SQLite 在连接关闭时自动回滚残留事务），
// 而不是放回空闲队列。仅在收尾失败、连接状态不可信时使用。
//
// 丢弃后该 UnitOfWork 进入终止态：仓储操作返回 ErrConnDiscarded，
// Commit 返回 ErrConnDiscarded，Rollback 幂等成功（见 beginOp/Commit/Rollback）。
// 可安全重复调用。
func (u *unit) discardConn() {
	if u.discarded {
		return
	}
	u.discarded = true
	_ = u.conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = u.conn.Close()
}

func (u *unit) release() {
	if u.readOnly {
		return
	}
	select {
	case <-u.store.txSem:
	default:
	}
}

// exec 在当前事务连接上执行语句。
func (u *unit) exec(query string, args ...any) error {
	_, err := u.conn.ExecContext(u.effectiveCtx(), query, args...)
	return mapErr(err)
}

// query 在当前事务连接上查询。
func (u *unit) query(query string, args ...any) (*sql.Rows, error) {
	rows, err := u.conn.QueryContext(u.effectiveCtx(), query, args...)
	return rows, mapErr(err)
}

// queryRow 在当前事务连接上查询单行。
func (u *unit) queryRow(query string, args ...any) *sql.Row {
	return u.conn.QueryRowContext(u.effectiveCtx(), query, args...)
}
