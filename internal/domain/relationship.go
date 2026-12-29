package domain

import (
	"fmt"
)

// Relationship 是实体间关系（含证据支撑）。
//
// 可变性：内容只增不改；生命周期随引用对象清理——task rm 同事务
// PurgeForTask 清理引用被删 finding/evidence 的关系行（无证据不建关系，
// 证据消失则关系必删）。
//
// 多态引用（from/to）无数据库级完整性，由应用层事务清理保证无悬空；
// from_kind/to_kind/rel 取值受枚举约束。
type Relationship struct {
	id          RelationshipID
	fromKind    EntityKind
	fromID      string
	toKind      EntityKind
	toID        string
	rel         RelType
	evidenceRef EvidenceID // 必填：无证据不建关系
	confidence  int
}

// RelationshipOption 创建关系的参数。
type RelationshipOption struct {
	FromKind    EntityKind
	FromID      string
	ToKind      EntityKind
	ToID        string
	Rel         RelType
	EvidenceRef EvidenceID
	Confidence  int // 0 表示未设置，构造时取默认 50
}

// RelationshipRecord 是 Relationship 的持久化载体。
type RelationshipRecord struct {
	ID          RelationshipID
	FromKind    EntityKind
	FromID      string
	ToKind      EntityKind
	ToID        string
	Rel         RelType
	EvidenceRef EvidenceID
	Confidence  int
}

// DefaultRelationConfidence 关系置信度默认值。
const DefaultRelationConfidence = 50

// NewRelationship 创建关系。EvidenceRef 必填（无证据不建关系）。
func NewRelationship(opt RelationshipOption) (*Relationship, error) {
	if !opt.FromKind.Valid() {
		return nil, fmt.Errorf("%w: 未知 from_kind %q", ErrInvalidArgument, opt.FromKind)
	}
	if opt.FromID == "" {
		return nil, fmt.Errorf("%w: from_id 必填", ErrInvalidArgument)
	}
	if !opt.ToKind.Valid() {
		return nil, fmt.Errorf("%w: 未知 to_kind %q", ErrInvalidArgument, opt.ToKind)
	}
	if opt.ToID == "" {
		return nil, fmt.Errorf("%w: to_id 必填", ErrInvalidArgument)
	}
	if !opt.Rel.Valid() {
		return nil, fmt.Errorf("%w: 未知 rel %q", ErrInvalidArgument, opt.Rel)
	}
	if opt.EvidenceRef == "" {
		return nil, fmt.Errorf("%w: evidence_ref 必填（无证据不建关系）", ErrInvalidArgument)
	}
	conf := opt.Confidence
	if conf == 0 {
		conf = DefaultRelationConfidence
	}
	if conf < 0 || conf > 100 {
		return nil, fmt.Errorf("%w: confidence 必须在 0-100", ErrInvalidArgument)
	}
	return &Relationship{
		id:          RelationshipID(NewULID()),
		fromKind:    opt.FromKind,
		fromID:      opt.FromID,
		toKind:      opt.ToKind,
		toID:        opt.ToID,
		rel:         opt.Rel,
		evidenceRef: opt.EvidenceRef,
		confidence:  conf,
	}, nil
}

// RelationshipFromRecord 从持久化载体重建。
func RelationshipFromRecord(r RelationshipRecord) (*Relationship, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: relationship id 必填", ErrInvalidArgument)
	}
	return NewRelationshipWithID(r)
}

// NewRelationshipWithID 带指定标识重建关系（仓储加载用）。
func NewRelationshipWithID(r RelationshipRecord) (*Relationship, error) {
	rel, err := NewRelationship(RelationshipOption{
		FromKind:    r.FromKind,
		FromID:      r.FromID,
		ToKind:      r.ToKind,
		ToID:        r.ToID,
		Rel:         r.Rel,
		EvidenceRef: r.EvidenceRef,
		Confidence:  r.Confidence,
	})
	if err != nil {
		return nil, err
	}
	rel.id = r.ID
	return rel, nil
}

// ID 返回标识。
func (r *Relationship) ID() RelationshipID { return r.id }

// Record 返回持久化载体快照。
func (r *Relationship) Record() RelationshipRecord {
	return RelationshipRecord{
		ID:          r.id,
		FromKind:    r.fromKind,
		FromID:      r.fromID,
		ToKind:      r.toKind,
		ToID:        r.toID,
		Rel:         r.rel,
		EvidenceRef: r.evidenceRef,
		Confidence:  r.confidence,
	}
}
