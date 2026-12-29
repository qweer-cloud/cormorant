package memory

import (
	"context"
	"fmt"

	"cormorant/internal/domain"
)

// deleteFailPoint 非 nil 时按阶段注入故障（仅测试经 export_test.go 设置；生产恒 nil）。
var deleteFailPoint func(stage string) error

// deleteTask 故障注入阶段（F3 测试用）。
const (
	failAfterCascade     = "after-cascade"      // 级联删除完成后
	failAfterPurge       = "after-purge"        // Relationship 清理完成后
	failAfterFingerprint = "after-fingerprint"  // Fingerprint 指针更新完成后
	failAfterAuditPurged = "after-audit-purged" // relationship.purged 写入后、task.removed 写入前
)

func checkDeleteFailPoint(stage string) error {
	if deleteFailPoint != nil {
		return deleteFailPoint(stage)
	}
	return nil
}

// deleteTask 执行 TaskRepository.Delete 的 task rm 契约（B3/B4）。
//
// 在事务工作副本内完成：
//  1. 级联删除 inputs / findings / evidence；
//  2. 双端点清理 relationships（含 task 端点、被删 finding 端点、被删 evidence_ref）；
//  3. 置空 fingerprints.first/last_task_id（行本身保留）；
//  4. 写审计：relationship.purged（含清理条数，恰好一条）与 task.removed（恰好一条）；
//  5. 不删 audit_events。
//
// 原子性（F3 定案）：
//   - 语句级：全部修改先在整袋副本上完成，成功后一次性换入 u.w；任一步失败
//     即丢弃副本，工作副本零残留（即使调用方误 Commit 也不会部分生效）。
//   - 事务级：Delete 返回错误后调用方必须 Rollback 整个事务（fail-stop 约定，
//     不得 Commit），与 domain.TaskRepository.Delete 契约一致。
//
// 审计责任唯一（B3）：仅本函数写这两类审计；PurgeForTask 只清理不写。
// Actor 取 ActorSystem（仓储层无操作来源上下文，Service 层可另写带 Actor 的审计）。
func deleteTask(u *unit, ctx context.Context, id domain.TaskID) error {
	unlock, err := u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if id == "" {
		return fmt.Errorf("%w: task id 必填", domain.ErrInvalidArgument)
	}
	if _, ok := u.w.tasks[id]; !ok {
		return domain.ErrNotFound
	}

	// 语句级原子：在整袋副本上执行，成功后换入。
	w, err := u.w.clone()
	if err != nil {
		return err
	}

	// 收集待删 finding / evidence 标识（供关系清理）。
	deletedFindings := make(map[domain.FindingID]struct{})
	for fid, f := range w.findings {
		if f.TaskID() == id {
			deletedFindings[fid] = struct{}{}
		}
	}
	deletedEvidence := make(map[domain.EvidenceID]struct{})
	for eid, e := range w.evidence {
		if e.Record().TaskID == id {
			deletedEvidence[eid] = struct{}{}
		}
	}

	// 1. 级联删除（先收集关系清理所需标识，再删实体）。
	for iid, in := range w.inputs {
		if in.Record().TaskID == id {
			delete(w.inputs, iid)
		}
	}
	for fid := range deletedFindings {
		delete(w.findings, fid)
	}
	for eid := range deletedEvidence {
		delete(w.evidence, eid)
	}
	delete(w.tasks, id)
	if err := checkDeleteFailPoint(failAfterCascade); err != nil {
		return err
	}

	// 2. 双端点关系清理（B4）：按删除前收集的 finding/evidence 标识集判定。
	purged := purgeRelationsWith(w, id, deletedFindings, deletedEvidence)
	if err := checkDeleteFailPoint(failAfterPurge); err != nil {
		return err
	}

	// 2.5 注册表：行与双状态保留，只删本任务关联；无剩余关联的行
	// 清空原始值/来源/出处（与 sqlite 一致）。
	linkedKeys := make(map[domain.DedupKey]bool)
	for link, tid := range w.dedupLinks {
		if tid == id {
			linkedKeys[link.key] = true
		}
	}
	for link, tid := range w.dedupLinks {
		if tid == id {
			delete(w.dedupLinks, link)
		}
	}
	stillLinked := make(map[domain.DedupKey]bool)
	for link := range w.dedupLinks {
		stillLinked[link.key] = true
	}
	for key, rec := range w.registry {
		if linkedKeys[key] && !stillLinked[key] {
			rec.Value, rec.SourceID, rec.EvidenceRef, rec.LastFindingID = "", "", "", ""
		}
		if _, gone := deletedFindings[rec.LastFindingID]; gone {
			rec.LastFindingID = ""
		}
		if rec.FirstTaskID == id {
			rec.FirstTaskID = ""
		}
		if rec.LastTaskID == id {
			rec.LastTaskID = ""
		}
		w.registry[key] = rec
	}

	// 3. 指纹历史指针置空（行保留）。
	for v, fp := range w.fingerprints {
		c, err := cloneFingerprint(fp)
		if err != nil {
			return err
		}
		c.ClearTaskPointers(id)
		w.fingerprints[v] = c
	}
	if err := checkDeleteFailPoint(failAfterFingerprint); err != nil {
		return err
	}

	// 4. 审计：恰好各一条（B3）。
	detail := map[string]string{"purged": fmt.Sprintf("%d", purged)}
	if err := writeAudit(w, domain.AuditRelationshipPurged, string(domain.EntityTask), string(id), detail); err != nil {
		return err
	}
	if err := checkDeleteFailPoint(failAfterAuditPurged); err != nil {
		return err
	}
	if err := writeAudit(w, domain.AuditTaskRemoved, string(domain.EntityTask), string(id), nil); err != nil {
		return err
	}

	u.w = w // 语句生效（此前 u.w 从未被修改）
	return nil
}

// purgeRelationsForTask 供 RelationshipRepository.PurgeForTask 调用：
// 从当前 bag 派生该任务的 finding/evidence 集合后做完整双端点清理，只清理不写审计。
func purgeRelationsForTask(w bag, taskID domain.TaskID) int {
	findings := make(map[domain.FindingID]struct{})
	for fid, f := range w.findings {
		if f.TaskID() == taskID {
			findings[fid] = struct{}{}
		}
	}
	evidence := make(map[domain.EvidenceID]struct{})
	for eid, e := range w.evidence {
		if e.Record().TaskID == taskID {
			evidence[eid] = struct{}{}
		}
	}
	return purgeRelationsWith(w, taskID, findings, evidence)
}

// purgeRelationsWith 按 B4 规则清理关系：
//   - from/to 端点为该任务（kind='task'）；
//   - from/to 端点引用被删 finding；
//   - evidence_ref 指向被删 evidence。
//
// 两端实体+证据均存活的关系保留。
func purgeRelationsWith(w bag, taskID domain.TaskID, findings map[domain.FindingID]struct{}, evidence map[domain.EvidenceID]struct{}) int {
	taskStr := string(taskID)
	n := 0
	for rid, rel := range w.relationships {
		rec := rel.Record()
		purge := false
		// task 端点
		if (rec.FromKind == domain.EntityTask && rec.FromID == taskStr) ||
			(rec.ToKind == domain.EntityTask && rec.ToID == taskStr) {
			purge = true
		}
		// finding 端点引用被删 finding
		if rec.FromKind == domain.EntityFinding {
			if _, gone := findings[domain.FindingID(rec.FromID)]; gone {
				purge = true
			}
		}
		if rec.ToKind == domain.EntityFinding {
			if _, gone := findings[domain.FindingID(rec.ToID)]; gone {
				purge = true
			}
		}
		// evidence_ref 指向被删 evidence
		if _, gone := evidence[rec.EvidenceRef]; gone {
			purge = true
		}
		if purge {
			delete(w.relationships, rid)
			n++
		}
	}
	return n
}

// writeAudit 向指定数据袋写入一条审计事件（Delete 契约用）。
func writeAudit(w bag, action domain.AuditAction, targetKind, targetID string, detail map[string]string) error {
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
	c, err := cloneAudit(ev)
	if err != nil {
		return err
	}
	w.audits[c.ID()] = c
	return nil
}
