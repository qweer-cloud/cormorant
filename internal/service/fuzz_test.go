package service_test

import (
	"context"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// FuzzAddInputsSpec 对 AddInputs 的任意 InputSpec 组合做健壮性验证：
// 不 panic；失败时无部分副作用（清单/TotalFiles 不变），成功时清单与 TotalFiles 自洽。
func FuzzAddInputsSpec(f *testing.F) {
	f.Add([]byte(""), "a.txt", uint8(0))
	f.Add([]byte("password=S3cretValue!"), "a.txt", uint8(1))
	f.Add([]byte("手机 13912345678"), "", uint8(2))
	f.Add([]byte("x"), "dir/../a\u202e.txt", uint8(3))
	f.Add([]byte(""), "", uint8(7))

	f.Fuzz(func(t *testing.T, data []byte, path string, flags uint8) {
		if len(data) > 2048 {
			data = data[:2048]
		}
		if len(path) > 128 {
			path = path[:128]
		}
		text := string(data)

		fp, err := fingerprint.New(fingerprint.StaticSecret(make([]byte, fingerprint.KeySize)))
		if err != nil {
			t.Fatal(err)
		}
		s, err := service.New(memory.New(), fp, service.Config{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		dto, err := s.CreateTask(ctx, service.CreateTaskRequest{Name: "fuzz", InputType: domain.InputTypeText})
		if err != nil {
			t.Fatal(err)
		}
		taskID := dto.ID

		beforeIns, err := s.ListInputs(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}
		beforeTask, err := s.GetTask(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}

		var kind domain.ChunkKind
		switch flags % 4 {
		case 1:
			kind = domain.ChunkText
		case 2:
			kind = domain.ChunkFile
		case 3:
			kind = domain.ChunkKind("bogus")
		}
		spec := service.InputSpec{
			Path:      path,
			Text:      text,
			ChunkKind: kind,
			Encoding:  domain.InputEncoding(""),
		}
		if flags&8 != 0 {
			spec.Encoding = domain.InputEncoding("gb18030")
		}
		if flags&16 != 0 {
			idx := int(flags) * 100000
			spec.EntryIndex = &idx
		}
		specs := []service.InputSpec{spec}
		if flags%6 == 0 {
			// 附加一个纯元数据项，覆盖混合输入与重复路径/ID 场景。
			specs = append(specs, service.InputSpec{
				Path:      path,
				SHA256:    "deadbeef",
				ChunkKind: domain.ChunkFile,
			})
		}

		got, addErr := s.AddInputs(ctx, taskID, specs)
		afterIns, err := s.ListInputs(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}
		afterTask, err := s.GetTask(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}
		if addErr != nil {
			if len(afterIns) != len(beforeIns) {
				t.Fatalf("AddInputs 失败但清单发生变化: before=%d after=%d err=%v", len(beforeIns), len(afterIns), addErr)
			}
			if afterTask.TotalFiles != beforeTask.TotalFiles {
				t.Fatalf("AddInputs 失败但 TotalFiles 变化: before=%d after=%d", beforeTask.TotalFiles, afterTask.TotalFiles)
			}
			if len(got) != 0 {
				t.Fatalf("AddInputs 失败却返回输入: %v", got)
			}
			return
		}
		if len(got) != len(specs) {
			t.Fatalf("成功时应返回 %d 项，实际 %d", len(specs), len(got))
		}
		if len(afterIns) != len(beforeIns)+len(specs) {
			t.Fatalf("清单数量不自洽: before=%d after=%d added=%d", len(beforeIns), len(afterIns), len(specs))
		}
		if afterTask.TotalFiles != len(afterIns) {
			t.Fatalf("TotalFiles=%d 与清单数 %d 不一致", afterTask.TotalFiles, len(afterIns))
		}
		seen := map[domain.InputID]bool{}
		for _, in := range afterIns {
			if in.ID == "" {
				t.Fatalf("InputID 为空: %+v", in)
			}
			if seen[in.ID] {
				t.Fatalf("InputID 重复: %s", in.ID)
			}
			seen[in.ID] = true
		}
	})
}
