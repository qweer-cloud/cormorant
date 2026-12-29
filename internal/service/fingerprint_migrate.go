package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
)

// 退役钥的指纹迁移：旧钥算出的指纹在同一事务内换成当前钥的，
// 否则轮换后历史去重会断。

type fingerprintMigrator interface {
	MigrateFingerprint(ctx context.Context, oldValue, newValue domain.FingerprintValue) error
}

// migrateRetiredFingerprint 退役候选命中时同事务迁移到当前钥指纹。
func (s *Service) migrateRetiredFingerprint(ctx context.Context, uow domain.UnitOfWork, ruleID, normalized string, current domain.FingerprintValue) error {
	if s.fp == nil || normalized == "" {
		return nil
	}
	mig, ok := any(uow).(fingerprintMigrator)
	if !ok {
		return nil
	}
	cands, err := s.fp.Candidates(ruleID, normalized)
	if err != nil {
		return fmt.Errorf("service: 指纹候选查询失败 rule=%s: %w", ruleID, err)
	}
	values := make([]domain.FingerprintValue, 0, len(cands))
	for _, c := range cands {
		if !c.Current {
			values = append(values, c.Value)
		}
	}
	_ = fingerprint.Candidate{}
	return migrateCandidates(values, current,
		func(v domain.FingerprintValue) bool {
			_, err := uow.Fingerprints().Get(ctx, v)
			return err == nil
		},
		func(old domain.FingerprintValue) error {
			return mig.MigrateFingerprint(ctx, old, current)
		})
}

// migrateCandidates 纯逻辑：首个存在的退役候选迁移一次。
func migrateCandidates(values []domain.FingerprintValue, current domain.FingerprintValue,
	exists func(domain.FingerprintValue) bool, migrate func(domain.FingerprintValue) error) error {
	for _, v := range values {
		if v == "" || v == current {
			continue
		}
		if exists(v) {
			if err := migrate(v); err != nil {
				return fmt.Errorf("service: 指纹迁移失败: %w", err)
			}
			return nil
		}
	}
	return nil
}

// ErrDBCorrupt QuickCheck 报告损坏/FK 违规（问题字符串非空但 error 为 nil 时）。
var ErrDBCorrupt = errors.New("service: 数据库完整性检查未通过")

type quickChecker interface {
	QuickCheck() (string, error)
}

// QuickCheck 损坏不得当正常：问题字符串非空即 ErrDBCorrupt（保留原文）。
func (s *Service) QuickCheck() error {
	qc, ok := any(s.store).(quickChecker)
	if !ok {
		return nil // 后端不支持时不冒充已检查，调用方按能力判断
	}
	problem, err := qc.QuickCheck()
	if err != nil {
		return fmt.Errorf("service: QuickCheck 失败: %w", err)
	}
	if strings.TrimSpace(problem) != "" {
		return fmt.Errorf("%w: %s", ErrDBCorrupt, problem)
	}
	return nil
}

// DeleteTask 删除任务；Commit/安全擦除类错误明确上抛并保留错误链。
func (s *Service) DeleteTask(ctx context.Context, taskID domain.TaskID) error {
	if taskID == "" {
		return fmt.Errorf("%w: task_id 必填", domain.ErrInvalidArgument)
	}
	if err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		return uow.Tasks().Delete(ctx, taskID)
	}); err != nil {
		return fmt.Errorf("service: 删除任务失败（可能含安全擦除失败）: %w", err)
	}
	return nil
}

// PruneAudit 审计瘦身；错误明确上抛保留链，不静默。
func (s *Service) PruneAudit(ctx context.Context, before time.Time) (int, error) {
	n := 0
	if err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		var err error
		n, err = uow.Audit().Prune(ctx, before)
		return err
	}); err != nil {
		return 0, fmt.Errorf("service: 审计 Prune 失败（可能含安全擦除失败）: %w", err)
	}
	return n, nil
}
