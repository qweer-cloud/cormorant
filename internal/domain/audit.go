package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// AuditEvent 是审计事件：只增不改，独立保留（不随 task rm 删除）。
//
// detail 不含明文（敏感值禁止进入审计内容）。
type AuditEvent struct {
	id         AuditEventID
	at         time.Time
	actor      Actor
	action     AuditAction
	targetKind string
	targetID   string
	detail     map[string]string
}

// AuditEventOption 创建审计事件的参数。
type AuditEventOption struct {
	Actor      Actor
	Action     AuditAction
	TargetKind string
	TargetID   string
	Detail     map[string]string // 不含明文
	At         time.Time         // 空则取当前时间
}

// AuditEventRecord 是 AuditEvent 的持久化载体。
type AuditEventRecord struct {
	ID         AuditEventID
	At         time.Time
	Actor      Actor
	Action     AuditAction
	TargetKind string
	TargetID   string
	Detail     map[string]string
}

// auditDetailAllowedKeys 是审计 detail 的字段白名单（B16）：只允许枚举码、
// 计数与标识类字段进入审计表；name/reason/error 等自由文本一律哈希化，
// 未知键直接丢弃，避免审计表成为第二份敏感数据副本。
var auditDetailAllowedKeys = map[string]bool{
	"status": true, "input_type": true, "task": true, "task_id": true,
	"finding_id": true, "count": true, "removed": true, "reason_code": true,
	"from_status": true, "to_status": true, "schema_version": true,
}

var auditDetailHashedKeys = map[string]bool{
	"name": true, "reason": true, "error": true, "path": true, "url": true,
}

const maxAuditDetailValueBytes = 128

func sanitizeAuditDetail(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if auditDetailHashedKeys[k] {
			sum := sha256.Sum256([]byte(v))
			out[k+"_hash"] = hex.EncodeToString(sum[:8])
			continue
		}
		if !auditDetailAllowedKeys[k] {
			// 未知键只保留哈希，防自由文本进入审计表。
			sum := sha256.Sum256([]byte(v))
			out[k+"_hash"] = hex.EncodeToString(sum[:8])
			continue
		}
		v = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, v)
		if len(v) > maxAuditDetailValueBytes {
			v = v[:maxAuditDetailValueBytes]
			for !utf8.ValidString(v) && len(v) > 0 {
				v = v[:len(v)-1]
			}
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ValidAuditAction 判断动作是否为已定义集合（开放集合收口为白名单，B16/B25）。
func ValidAuditAction(a AuditAction) bool {
	switch a {
	case AuditTaskCreated, AuditTaskStatusChanged, AuditTaskRemoved,
		AuditFindingStatusChanged, AuditFindingVerdictChanged, AuditFindingReportChanged,
		AuditRelationshipPurged, AuditExportPlaintext,
		AuditDBMigrated, AuditAuditPruned:
		return true
	}
	return false
}

// NewAuditEvent 创建审计事件。
func NewAuditEvent(opt AuditEventOption) (*AuditEvent, error) {
	if !opt.Actor.Valid() {
		return nil, fmt.Errorf("%w: 未知 actor %q", ErrInvalidArgument, opt.Actor)
	}
	if !ValidAuditAction(opt.Action) {
		return nil, fmt.Errorf("%w: 未知 action %q", ErrInvalidArgument, opt.Action)
	}
	at := opt.At
	if at.IsZero() {
		at = time.Now()
	}
	return &AuditEvent{
		id:         AuditEventID(NewULID()),
		at:         at,
		actor:      opt.Actor,
		action:     opt.Action,
		targetKind: opt.TargetKind,
		targetID:   opt.TargetID,
		detail:     sanitizeAuditDetail(opt.Detail),
	}, nil
}

// AuditEventFromRecord 从持久化载体重建。
func AuditEventFromRecord(r AuditEventRecord) (*AuditEvent, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: audit id 必填", ErrInvalidArgument)
	}
	if !r.Actor.Valid() {
		return nil, fmt.Errorf("%w: 未知 actor %q", ErrInvalidArgument, r.Actor)
	}
	if !ValidAuditAction(r.Action) {
		return nil, fmt.Errorf("%w: 未知 action %q", ErrInvalidArgument, r.Action)
	}
	if r.At.IsZero() {
		return nil, fmt.Errorf("%w: at 必填", ErrInvalidArgument)
	}
	return &AuditEvent{
		id:         r.ID,
		at:         r.At,
		actor:      r.Actor,
		action:     r.Action,
		targetKind: r.TargetKind,
		targetID:   r.TargetID,
		detail:     sanitizeAuditDetail(r.Detail),
	}, nil
}

// ID 返回标识。
func (a *AuditEvent) ID() AuditEventID { return a.id }

// Record 返回持久化载体快照（detail 深拷贝）。
func (a *AuditEvent) Record() AuditEventRecord {
	return AuditEventRecord{
		ID:         a.id,
		At:         a.at,
		Actor:      a.actor,
		Action:     a.action,
		TargetKind: a.targetKind,
		TargetID:   a.targetID,
		Detail:     copyMeta(a.detail),
	}
}
