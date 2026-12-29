package service_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

func runReadAPISampleTask(t *testing.T, s *service.Service, name, content string) domain.TaskID {
	t.Helper()
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: name, InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: name + ".txt", Text: content}}); err != nil {
		t.Fatalf("AddInputs: %v", err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	waitDone(t, s, dto.ID)
	return dto.ID
}

func TestReadAPI_GetFindingGetEvidenceAndListByFinding(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		taskA := runReadAPISampleTask(t, s, "task-a", "aws_secret=AKIAIOSFODNN7EXAMPLE\npassword=Sup3rSecret!\n")
		taskB := runReadAPISampleTask(t, s, "task-b", "token=ghp_abcdefghijklmnopqrstuvwxyz123456\napi_key=sk-ABCDEFGHIJKLMNOPQRSTUVWX123456\n")

		findA, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: taskA})
		if err != nil || len(findA) == 0 {
			t.Fatalf("task A findings = %d, err = %v", len(findA), err)
		}
		findB, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: taskB})
		if err != nil || len(findB) == 0 {
			t.Fatalf("task B findings = %d, err = %v", len(findB), err)
		}

		// GetFinding 与 ListFindings 结果一致，且归属各自任务。
		for _, want := range append(append([]service.FindingDTO{}, findA...), findB...) {
			got, err := s.GetFinding(ctx, want.ID)
			if err != nil || got == nil {
				t.Fatalf("GetFinding(%s) = %v, err=%v", want.ID, got, err)
			}
			if got.ID != want.ID || got.TaskID != want.TaskID || got.RuleID != want.RuleID ||
				got.Value != want.Value || got.FingerprintID != want.FingerprintID {
				t.Fatalf("GetFinding 字段与 ListFindings 不一致: got=%+v want=%+v", got, want)
			}
			if !reflect.DeepEqual(got.Meta, want.Meta) {
				t.Fatalf("GetFinding.Meta 与 ListFindings 不一致")
			}
		}
		for _, fa := range findA {
			if fa.TaskID != taskA {
				t.Fatalf("task A finding 归属串号: %s", fa.TaskID)
			}
		}
		for _, fb := range findB {
			if fb.TaskID != taskB {
				t.Fatalf("task B finding 归属串号: %s", fb.TaskID)
			}
		}

		// GetEvidence 与 ListEvidence 一致，且归属对应 Finding/Task。
		allEvA, err := s.ListEvidence(ctx, taskA)
		if err != nil || len(allEvA) == 0 {
			t.Fatalf("ListEvidence(taskA) = %d, err=%v", len(allEvA), err)
		}
		for _, wantEv := range allEvA {
			got, err := s.GetEvidence(ctx, wantEv.ID)
			if err != nil || got == nil {
				t.Fatalf("GetEvidence(%s) = %v, err=%v", wantEv.ID, got, err)
			}
			if got.ID != wantEv.ID || got.TaskID != taskA || got.FindingID != wantEv.FindingID ||
				got.Context != wantEv.Context || got.ReqURL != wantEv.ReqURL || got.InputID != wantEv.InputID {
				t.Fatalf("GetEvidence 字段不一致: got=%+v want=%+v", got, wantEv)
			}
		}

		// ListEvidenceByFinding：非 nil 切片、归属一致、与别名一致。
		someF := findA[0]
		evs, err := s.ListEvidenceByFinding(ctx, someF.ID)
		if err != nil {
			t.Fatalf("ListEvidenceByFinding: %v", err)
		}
		if evs == nil {
			t.Fatal("ListEvidenceByFinding 返回 nil 切片")
		}
		for _, e := range evs {
			if e.FindingID != someF.ID || e.TaskID != someF.TaskID {
				t.Fatalf("ListEvidenceByFinding 返回了其他 Finding 的证据: %+v", e)
			}
		}
		alias, err := s.ListFindingEvidence(ctx, someF.ID)
		if err != nil || !reflect.DeepEqual(alias, evs) {
			t.Fatalf("ListFindingEvidence 别名不一致: err=%v", err)
		}
		// 无证据的 findingID：返回非 nil 空切片而非 nil。
		emptyEvs, err := s.ListEvidenceByFinding(ctx, domain.FindingID("01JNONEXISTENTFINDING00000"))
		if err != nil || emptyEvs == nil || len(emptyEvs) != 0 {
			t.Fatalf("不存在 Finding 的 ListEvidenceByFinding 应为非 nil 空切片: evs=%v err=%v", emptyEvs, err)
		}

		// 不存在与空参数边界。
		if got, err := s.GetFinding(ctx, domain.FindingID("01JNONEXISTENTFINDING00000")); !errors.Is(err, domain.ErrNotFound) || got != nil {
			t.Fatalf("GetFinding 不存在应返回 ErrNotFound 与 nil: got=%v err=%v", got, err)
		}
		if got, err := s.GetEvidence(ctx, domain.EvidenceID("01JNONEXISTENTEVID00000000")); !errors.Is(err, domain.ErrNotFound) || got != nil {
			t.Fatalf("GetEvidence 不存在应返回 ErrNotFound 与 nil: got=%v err=%v", got, err)
		}
		if got, err := s.GetFinding(ctx, ""); !errors.Is(err, domain.ErrInvalidArgument) || got != nil {
			t.Fatalf("GetFinding 空 ID 应返回 ErrInvalidArgument: got=%v err=%v", got, err)
		}
		if got, err := s.GetEvidence(ctx, ""); !errors.Is(err, domain.ErrInvalidArgument) || got != nil {
			t.Fatalf("GetEvidence 空 ID 应返回 ErrInvalidArgument: got=%v err=%v", got, err)
		}
		if _, err := s.ListEvidenceByFinding(ctx, ""); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("ListEvidenceByFinding 空 ID 应返回 ErrInvalidArgument: err=%v", err)
		}

		// 只读门面不产生状态修改或写副作用（重复读取值不变）。
		again, err := s.GetFinding(ctx, someF.ID)
		if err != nil || again.Value != someF.Value || again.Status != someF.Status {
			t.Fatalf("重复 GetFinding 产生副作用: %+v err=%v", again, err)
		}
	})
}
