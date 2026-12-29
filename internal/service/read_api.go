package service

import (
	"context"

	"cormorant/internal/domain"
)

// GetFinding 按 Finding ID 精确读取单条发现（MCP 等只读入口门面薄封装）。
// 不存在时原样返回仓储的 domain.ErrNotFound，不修改底层对象。
func (s *Service) GetFinding(ctx context.Context, id domain.FindingID) (*FindingDTO, error) {
	if id == "" {
		return nil, domain.ErrInvalidArgument
	}
	var out *FindingDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		f, err := uow.Findings().Get(ctx, id)
		if err != nil {
			return err
		}
		d := findingDTO(f)
		out = &d
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetEvidence 按 Evidence ID 精确读取单条证据（只读门面薄封装）。
func (s *Service) GetEvidence(ctx context.Context, id domain.EvidenceID) (*EvidenceDTO, error) {
	if id == "" {
		return nil, domain.ErrInvalidArgument
	}
	var out *EvidenceDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		e, err := uow.Evidence().Get(ctx, id)
		if err != nil {
			return err
		}
		d := evidenceDTO(e.Record())
		out = &d
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListEvidenceByFinding 按 Finding ID 返回全部关联证据（薄封装仓储 ListByFinding）。
// 引擎对单 Finding 的位置条数本身有上限（20 条）；返回切片保证非 nil。
func (s *Service) ListEvidenceByFinding(ctx context.Context, findingID domain.FindingID) ([]EvidenceDTO, error) {
	if findingID == "" {
		return nil, domain.ErrInvalidArgument
	}
	out := make([]EvidenceDTO, 0)
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		es, err := uow.Evidence().ListByFinding(ctx, findingID)
		if err != nil {
			return err
		}
		for _, e := range es {
			out = append(out, evidenceDTO(e.Record()))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListFindingEvidence 兼容门面别名（与 ListEvidenceByFinding 同一薄封装实现）。
func (s *Service) ListFindingEvidence(ctx context.Context, findingID domain.FindingID) ([]EvidenceDTO, error) {
	return s.ListEvidenceByFinding(ctx, findingID)
}
