package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"cormorant/internal/domain"
)

// deleteFailPoint 仅测试注入（export_test.go）；生产恒 nil。
var deleteFailPoint func(stage string) error

const (
	failAfterCascade     = "after-cascade"
	failAfterPurge       = "after-purge"
	failAfterFingerprint = "after-fingerprint"
	failAfterAuditPurged = "after-audit-purged"
	failSavepointCleanup = "savepoint-cleanup"
)

func checkDeleteFailPoint(stage string) error {
	if deleteFailPoint != nil {
		return deleteFailPoint(stage)
	}
	return nil
}

// deleteTask 执行 TaskRepository.Delete 的 task rm 契约（B3/B4）。
//
// 语句级原子（P1.1 F-SAVEPOINT）：整个删除过程包在 SAVEPOINT delete_task 内；
// 任一步失败执行 ROLLBACK TO + RELEASE，外层事务其他写入不受影响，
// 且即使调用方误 Commit 也不会留下部分删除——前提是清理语句本身成功。
// 清理任一步失败时立即 discardConn()：连接状态不可信，物理丢弃后 SQLite
// 随连接关闭自动回滚全部事务内容，部分删除绝无可能经误 Commit 落库（F1）。
// 事务级契约不变：返回错误后调用方必须 Rollback（fail-stop）。
// 清理失败不覆盖本函数的原始返回错误。
func deleteTask(u *unit, ctx context.Context, id domain.TaskID) error {
	unlock, err := u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if id == "" {
		return fmt.Errorf("%w: task id 必填", domain.ErrInvalidArgument)
	}

	// 任务存在性（S3）：只有真正"无此行"才 ErrNotFound；
	// ctx 取消/数据库错误按真实语义返回，不得吞成 ErrNotFound。
	var exists int
	if err := u.queryRow(`SELECT 1 FROM scan_tasks WHERE id=?`, string(id)).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return mapErr(err)
	}

	// SAVEPOINT：语句级原子边界。
	if err := u.exec("SAVEPOINT delete_task"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		// 收尾用独立清理 ctx（S1）：业务 ctx 取消也必须完成 SAVEPOINT 回退。
		// 逐步检查（F1）：ROLLBACK TO 失败不得再 RELEASE（否则会把部分删除
		// 合并进外层事务）；任一步失败立即丢弃连接。错误不覆盖返回值。
		ctx, cancel := cleanupCtx()
		defer cancel()
		if err := checkDeleteFailPoint(failSavepointCleanup); err != nil {
			u.discardConn()
			return
		}
		if _, err := u.conn.ExecContext(ctx, "ROLLBACK TO delete_task"); err != nil {
			u.discardConn()
			return
		}
		if _, err := u.conn.ExecContext(ctx, "RELEASE delete_task"); err != nil {
			u.discardConn()
			return
		}
	}()

	// 1. 双端点关系清理（B4）：SQL 子查询判定，不把全部 ID 载入内存、
	// 不全表扫描逐行删除（C-19）。须在级联删除 findings/evidence 前执行。
	purged, err := purgeRelationshipsSQL(u, id)
	if err != nil {
		return err
	}
	if err := checkDeleteFailPoint(failAfterPurge); err != nil {
		return err
	}

	// 1.5 注册表（v6）：行与双状态跨任务保留，只删本任务关联；
	// 无剩余关联的行清空原始值/来源/出处（删任务即删明文，重扫同键恢复）。
	if err := u.exec(`UPDATE finding_registry SET value='', source_id='',
		evidence_ref=NULL, last_finding_id=NULL
		WHERE dedup_key IN (SELECT dedup_key FROM finding_dedup_links WHERE task_id=?)
		AND NOT EXISTS (SELECT 1 FROM finding_dedup_links l2
			WHERE l2.dedup_key=finding_registry.dedup_key AND l2.task_id<>?)`,
		string(id), string(id)); err != nil {
		return err
	}
	if err := u.exec(`UPDATE finding_registry SET last_finding_id=NULL
		WHERE last_finding_id IN (SELECT id FROM findings WHERE task_id=?)`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`DELETE FROM finding_dedup_links WHERE task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`UPDATE finding_registry SET first_task_id=NULL WHERE first_task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`UPDATE finding_registry SET last_task_id=NULL WHERE last_task_id=?`, string(id)); err != nil {
		return err
	}

	// 2. 级联删除：inputs / findings / evidence / task。
	if err := u.exec(`DELETE FROM evidence WHERE task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`DELETE FROM findings WHERE task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`DELETE FROM scan_inputs WHERE task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`DELETE FROM scan_tasks WHERE id=?`, string(id)); err != nil {
		return err
	}
	if err := checkDeleteFailPoint(failAfterCascade); err != nil {
		return err
	}
	// 删除含明文行：登记安全擦除债务，Commit 后 checkpoint+VACUUM（C-03）。
	if err := u.markSecureErasePending(); err != nil {
		return err
	}

	// 3. 指纹历史指针置空（行保留）。
	if err := u.exec(`UPDATE fingerprints SET first_task_id=NULL WHERE first_task_id=?`, string(id)); err != nil {
		return err
	}
	if err := u.exec(`UPDATE fingerprints SET last_task_id=NULL WHERE last_task_id=?`, string(id)); err != nil {
		return err
	}
	if err := checkDeleteFailPoint(failAfterFingerprint); err != nil {
		return err
	}

	// 4. 审计：恰好各一条（B3）。
	detail := map[string]string{"purged": fmt.Sprintf("%d", purged)}
	if err := insertAudit(u, domain.AuditRelationshipPurged, string(domain.EntityTask), string(id), detail); err != nil {
		return err
	}
	if err := checkDeleteFailPoint(failAfterAuditPurged); err != nil {
		return err
	}
	if err := insertAudit(u, domain.AuditTaskRemoved, string(domain.EntityTask), string(id), nil); err != nil {
		return err
	}

	// 成功：释放 SAVEPOINT（合并进外层事务）。
	if err := u.exec("RELEASE delete_task"); err != nil {
		return err
	}
	committed = true
	return nil
}

// purgeRelationshipsSQL 按 B4 清理关系（单条 SQL 子查询删除），返回清理条数。
// findings/evidence 尚存在时调用（子查询据此判定端点归属）。
func purgeRelationshipsSQL(u *unit, taskID domain.TaskID) (int, error) {
	res, err := u.conn.ExecContext(u.effectiveCtx(), `
		DELETE FROM relationships WHERE
			(from_kind='task' AND from_id=?)
			OR (to_kind='task' AND to_id=?)
			OR (from_kind='finding' AND from_id IN (SELECT id FROM findings WHERE task_id=?))
			OR (to_kind='finding' AND to_id IN (SELECT id FROM findings WHERE task_id=?))
			OR evidence_ref IN (SELECT id FROM evidence WHERE task_id=?)`,
		string(taskID), string(taskID), string(taskID), string(taskID), string(taskID))
	if err != nil {
		return 0, mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, mapErr(err)
	}
	return int(n), nil
}

// insertAudit 向当前事务写入一条审计。
func insertAudit(u *unit, action domain.AuditAction, targetKind, targetID string, detail map[string]string) error {
	ev, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor:      domain.ActorSystem,
		Action:     action,
		TargetKind: targetKind,
		TargetID:   targetID,
		Detail:     detail,
	})
	if err != nil {
		return err
	}
	rec := ev.Record()
	var detailJSON any
	if len(rec.Detail) > 0 {
		b, err := json.Marshal(rec.Detail)
		if err != nil {
			return err
		}
		detailJSON = string(b)
	}
	return u.exec(`
		INSERT INTO audit_events(id, at, actor, action, target_kind, target_id, detail_json)
		VALUES(?,?,?,?,?,?,?)`,
		string(rec.ID), formatTime(rec.At), string(rec.Actor), string(rec.Action),
		nullStr(rec.TargetKind), nullStr(rec.TargetID), detailJSON,
	)
}
