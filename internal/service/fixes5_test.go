package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// Z1-A-1：Path + 非空 Text + ChunkFile → 拒绝；零副作用，任务仍可用合法输入启动。
func TestZ1TextWithFileChunkKindRejected(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const textContent = "z1textmarker password=Z1TextOnlySecretAAA111\n"
		path := writeTempFile(t, "z1file.txt", "plain file without secret\n")

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, Text: textContent, ChunkKind: domain.ChunkFile},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("AddInputs 错误=%v，期望 ErrInvalidArgument", err)
		}
		// 零副作用：无输入、无文本载荷、TotalFiles 未增加、任务仍 Pending。
		ins, err := s.ListInputs(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 0 {
			t.Errorf("拒绝后 ScanInput=%d，期望 0（无部分写入）", len(ins))
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("拒绝后 texts=%d，期望 0", n)
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusPending || d.Progress.TotalInputs != 0 {
			t.Errorf("拒绝后 status=%s total=%d，期望 Pending/0", d.Status, d.Progress.TotalInputs)
		}

		// 之后追加合法文本输入仍可正常扫描（文件无秘密，仅文本产生证据）。
		validIns, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "text-label", Text: textContent},
		})
		if err != nil {
			t.Fatalf("合法 AddInputs 失败: %v", err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("findings=%d，期望 1", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 1 {
			t.Fatalf("evidence=%d，期望 1（仅合法文本输入）", len(evs))
		}
		assertEvidenceFields(t, evs, findings, dto.ID)
		ev := evs[0]
		if ev.InputID != validIns[0].ID {
			t.Errorf("Evidence.InputID=%s，期望合法文本输入 %s", ev.InputID, validIns[0].ID)
		}
		if ev.SourceSHA256 != sha256String(textContent) {
			t.Errorf("SourceSHA256=%s，期望文本实际哈希 %s", ev.SourceSHA256, sha256String(textContent))
		}
		if !strings.Contains(ev.Context, "z1textmarker") {
			t.Errorf("Context=%q 未含文本标记", ev.Context)
		}
		if findings[0].ExposureContext != domain.ExposureConfig {
			t.Errorf("ExposureContext=%q，期望 %q", findings[0].ExposureContext, domain.ExposureConfig)
		}
		inputs := inputsByID(t, s, dto.ID)
		if _, ok := inputs[ev.InputID]; !ok {
			t.Errorf("Evidence.InputID=%s 对应 ScanInput 不存在", ev.InputID)
		}
		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		// 自动发现的文件输入 + 文本输入各 1。
		if detail.Progress.TotalInputs != 2 || detail.Progress.Processed != 2 {
			t.Errorf("进度=%d/%d，期望 2/2（文件+文本执行单元）", detail.Progress.Processed, detail.Progress.TotalInputs)
		}
	})
}

// Z1-A-2：Path + 非空 Text + ChunkHAREntry → 拒绝，零副作用。
func TestZ1TextWithHAREntryChunkKindRejected(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		harPath := writeTempFile(t, "z1.har", harFixture())
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeHAR, InputPath: harPath})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: harPath, Text: "password=Z1HarConflictSecretBBB222", ChunkKind: domain.ChunkHAREntry},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("AddInputs 错误=%v，期望 ErrInvalidArgument", err)
		}
		ins, err := s.ListInputs(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 0 {
			t.Errorf("拒绝后 ScanInput=%d，期望 0", len(ins))
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("拒绝后 texts=%d，期望 0", n)
		}
		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 0 || detail.Status != domain.TaskStatusPending {
			t.Errorf("拒绝后 status=%s total=%d，期望 Pending/0", detail.Status, detail.Progress.TotalInputs)
		}
	})
}

// Z1-A-3：空 Text + ChunkText → 拒绝（不支持空文本输入，不能登记成永不扫描的输入）。
func TestZ1EmptyTextChunkTextRejected(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "empty", SHA256: sha256String(""), ChunkKind: domain.ChunkText},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("AddInputs 错误=%v，期望 ErrInvalidArgument", err)
		}
		ins, err := s.ListInputs(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 0 {
			t.Errorf("拒绝后 ScanInput=%d，期望 0", len(ins))
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("拒绝后 texts=%d，期望 0", n)
		}
		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 0 {
			t.Errorf("拒绝后 TotalInputs=%d，期望 0", detail.Progress.TotalInputs)
		}
	})
}

// Z1-A-4：非空 Text + ChunkKind 为空 → 默认 ChunkText；显式 ChunkText 同样合法。
func TestZ1TextChunkKindDefaultsAndExplicitText(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const contentA = "z1defaultmarker password=Z1DefaultTextSecretCCC333\n"
		const contentB = "z1explicitmarker password=Z1ExplicitTextSecretDDD444\n"
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same", Text: contentA},
			{Path: "same", Text: contentB, ChunkKind: domain.ChunkText},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 2 || ins[0].ID == ins[1].ID {
			t.Fatalf("inputs=%d，期望两条独立输入", len(ins))
		}
		for i, in := range ins {
			if in.ChunkKind != domain.ChunkText {
				t.Errorf("输入[%d].ChunkKind=%q，期望 %q", i, in.ChunkKind, domain.ChunkText)
			}
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		if byInput[ins[0].ID] != 1 || byInput[ins[1].ID] != 1 {
			t.Errorf("归属 A=%d B=%d，期望各 1", byInput[ins[0].ID], byInput[ins[1].ID])
		}
		wantSHA := map[domain.InputID]string{
			ins[0].ID: sha256String(contentA),
			ins[1].ID: sha256String(contentB),
		}
		marker := map[domain.InputID]string{
			ins[0].ID: "z1defaultmarker",
			ins[1].ID: "z1explicitmarker",
		}
		inputs := inputsByID(t, s, dto.ID)
		for _, ev := range evs {
			if ev.SourceSHA256 != wantSHA[ev.InputID] {
				t.Errorf("Evidence(Input=%s).SourceSHA256=%s，期望 %s", ev.InputID, ev.SourceSHA256, wantSHA[ev.InputID])
			}
			if !strings.Contains(ev.Context, marker[ev.InputID]) {
				t.Errorf("Evidence(Input=%s).Context=%q 未含 %s", ev.InputID, ev.Context, marker[ev.InputID])
			}
			if _, ok := inputs[ev.InputID]; !ok {
				t.Errorf("Evidence.InputID=%s 对应 ScanInput 不存在", ev.InputID)
			}
		}
	})
}

// Z1-A-5：空 Text + 未指定 ChunkKind 的文件清单登记仍按 ChunkFile 工作；非法 ChunkKind 拒绝；HAR 不受影响。
func TestZ1EmptyTextFileManifestAndInvalidKind(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const content = "z1manifestmarker password=Z1ManifestSecretEEE555\n"
		path := writeTempFile(t, "z1manifest.txt", content)
		actual := sha256File(t, path)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})

		// 非法 ChunkKind 值拒绝。
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, SHA256: actual, ChunkKind: domain.ChunkKind("bogus")},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("非法 ChunkKind 错误=%v，期望 ErrInvalidArgument", err)
		}
		if ins, err := s.ListInputs(ctx, dto.ID); err != nil {
			t.Fatal(err)
		} else if len(ins) != 0 {
			t.Errorf("非法 ChunkKind 后 ScanInput=%d，期望 0", len(ins))
		}

		// Text 为空、ChunkKind 未指定 → 默认 ChunkFile 元数据项。
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, SHA256: actual},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 1 || ins[0].ChunkKind != domain.ChunkFile {
			t.Fatalf("输入=%+v，期望 1 条 ChunkFile", ins)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("findings=%d，期望 1", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 1 {
			t.Fatalf("evidence=%d，期望 1", len(evs))
		}
		assertEvidenceFields(t, evs, findings, dto.ID)
		if evs[0].InputID != ins[0].ID {
			t.Errorf("Evidence.InputID=%s，期望清单输入 %s", evs[0].InputID, ins[0].ID)
		}
		if evs[0].SourceSHA256 != actual {
			t.Errorf("SourceSHA256=%s，期望实际文件哈希 %s", evs[0].SourceSHA256, actual)
		}
		if !strings.Contains(evs[0].Context, "z1manifestmarker") {
			t.Errorf("Context=%q 未含标记", evs[0].Context)
		}

		// HAR 文件输入不受影响（ChunkHAREntry 元数据项正常扫描多 Chunk）。
		harPath := writeTempFile(t, "z1ok.har", harFixture())
		harSHA := sha256File(t, harPath)
		dHar := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeHAR, InputPath: harPath})
		hIns, err := s.AddInputs(ctx, dHar.ID, []service.InputSpec{
			{Path: harPath, SHA256: harSHA, ChunkKind: domain.ChunkHAREntry},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(hIns) != 1 || hIns[0].ChunkKind != domain.ChunkHAREntry {
			t.Fatalf("HAR 输入=%+v", hIns)
		}
		if err := s.StartScan(ctx, dHar.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dHar.ID)
		hEvs, err := s.ListEvidenceForTest(dHar.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(hEvs) != 4 {
			t.Fatalf("HAR evidence=%d，期望 4（两个秘密 + 两个 request.url 端点）", len(hEvs))
		}
		for _, ev := range hEvs {
			if ev.InputID != hIns[0].ID {
				t.Errorf("HAR Evidence.InputID=%s，期望 %s", ev.InputID, hIns[0].ID)
			}
			if ev.SourceSHA256 != harSHA {
				t.Errorf("HAR Evidence.SourceSHA256=%s，期望 %s", ev.SourceSHA256, harSHA)
			}
		}
	})
}

// Z1-A-6：AddInputs 批次中途出错（前面的项合法、后面的项冲突）→ 整批回滚、无部分输入、
// 之前已登记的合法输入不受影响并能正常扫描。
func TestZ1AddInputsFailureAtomicity(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const keepContent = "z1keepmarker password=Z1KeepSecretFFF666\n"
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		kept, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "keep", Text: keepContent},
		})
		if err != nil {
			t.Fatal(err)
		}
		if n := s.TextPayloadCount(); n != 1 {
			t.Fatalf("初始 texts=%d，期望 1", n)
		}

		// 第二个 item 冲突：整批失败，第一个合法 item 也不得写入。
		_, err = s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "new-valid", Text: "z1shouldnotexist password=Z1RejectedSecretGGG777\n"},
			{Path: "conflict", Text: "z1conflictmarker password=Z1ConflictSecretHHH888\n", ChunkKind: domain.ChunkFile},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("AddInputs 错误=%v，期望 ErrInvalidArgument", err)
		}
		ins, err := s.ListInputs(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 1 || ins[0].ID != kept[0].ID {
			t.Errorf("失败后 ScanInput=%+v，期望仅保留既有输入 %s", ins, kept[0].ID)
		}
		if n := s.TextPayloadCount(); n != 1 {
			t.Errorf("失败后 texts=%d，期望仍为 1（无非法/部分文本残留）", n)
		}
		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 1 {
			t.Errorf("失败后 TotalInputs=%d，期望 1（未因失败批次增加）", detail.Progress.TotalInputs)
		}

		// 任务仍可正常启动，且只产生既有合法输入的 Evidence。
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || len(evs) != 1 {
			t.Fatalf("findings=%d evidence=%d，期望 1/1（仅既有合法输入）", len(findings), len(evs))
		}
		assertEvidenceFields(t, evs, findings, dto.ID)
		if evs[0].InputID != kept[0].ID {
			t.Errorf("Evidence.InputID=%s，期望 %s", evs[0].InputID, kept[0].ID)
		}
		if evs[0].SourceSHA256 != sha256String(keepContent) {
			t.Errorf("SourceSHA256=%s，期望 %s", evs[0].SourceSHA256, sha256String(keepContent))
		}
		if !strings.Contains(evs[0].Context, "z1keepmarker") {
			t.Errorf("Context=%q 未含既有输入标记", evs[0].Context)
		}
		detail, err = s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusCompleted || detail.Progress.TotalInputs != 1 || detail.Progress.Processed != 1 {
			t.Errorf("终态=%s 进度=%d/%d，期望 Completed 1/1", detail.Status, detail.Progress.Processed, detail.Progress.TotalInputs)
		}
	})
}

// Z1-B-1：不同 InputID、相同 Path / 相同内容仍合法且身份独立（文本与文件两侧）。
func TestZ1SamePathDifferentInputIDsAllowed(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		// 文本：同 Path、同内容、不同 ID → 两条 Evidence 各归各。
		const sameContent = "z1samecontentmarker password=Z1SameTextSecretIII999\n"
		dText := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		tIns, err := s.AddInputs(ctx, dText.ID, []service.InputSpec{
			{Path: "same.txt", Text: sameContent},
			{Path: "same.txt", Text: sameContent},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(tIns) != 2 || tIns[0].ID == tIns[1].ID {
			t.Fatalf("text inputs=%d，期望两条独立 ID", len(tIns))
		}
		if err := s.StartScan(ctx, dText.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dText.ID)
		tEvs, err := s.ListEvidenceForTest(dText.ID)
		if err != nil {
			t.Fatal(err)
		}
		tFindings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dText.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(tEvs) != 2 {
			t.Fatalf("text evidence=%d，期望 2", len(tEvs))
		}
		byInput := assertEvidenceFields(t, tEvs, tFindings, dText.ID)
		if byInput[tIns[0].ID] != 1 || byInput[tIns[1].ID] != 1 {
			t.Errorf("文本归属 A=%d B=%d，期望各 1", byInput[tIns[0].ID], byInput[tIns[1].ID])
		}

		// 文件：同 Path、同内容、不同 ID → 1 Finding + 2 Evidence 各归各。
		const fileContent = "z1samefilemarker password=Z1SameFileSecretJJJ000\n"
		path := writeTempFile(t, "z1same.txt", fileContent)
		actual := sha256File(t, path)
		dFile := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		fIns, err := s.AddInputs(ctx, dFile.ID, []service.InputSpec{
			{Path: path, SHA256: actual, ChunkKind: domain.ChunkFile},
			{Path: path, SHA256: actual, ChunkKind: domain.ChunkFile},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(fIns) != 2 || fIns[0].ID == fIns[1].ID {
			t.Fatalf("file inputs=%d，期望两条独立 ID", len(fIns))
		}
		if err := s.StartScan(ctx, dFile.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dFile.ID)
		fEvs, err := s.ListEvidenceForTest(dFile.ID)
		if err != nil {
			t.Fatal(err)
		}
		fFindings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dFile.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(fFindings) != 1 || len(fEvs) != 2 {
			t.Fatalf("file findings=%d evidence=%d，期望 1/2", len(fFindings), len(fEvs))
		}
		fByInput := assertEvidenceFields(t, fEvs, fFindings, dFile.ID)
		if fByInput[fIns[0].ID] != 1 || fByInput[fIns[1].ID] != 1 {
			t.Errorf("文件归属 A=%d B=%d，期望各 1", fByInput[fIns[0].ID], fByInput[fIns[1].ID])
		}
		for _, ev := range fEvs {
			if ev.SourceSHA256 != actual {
				t.Errorf("文件 SourceSHA256=%s，期望 %s", ev.SourceSHA256, actual)
			}
			if !strings.Contains(ev.Context, "z1samefilemarker") {
				t.Errorf("文件 Context=%q 未含标记", ev.Context)
			}
		}
	})
}

// Z1-B-2：文件与文本混合输入（同展示路径）每个 InputID 只对应其合法执行单元。
func TestZ1MixedFileAndTextSameDisplayPath(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const fileContent = "z1mixfilemarker password=Z1MixFileSecretKKK111\n"
		const textContent = "z1mixtextmarker password=Z1MixTextSecretLLL222\n"
		path := writeTempFile(t, "z1mix.txt", fileContent)
		fileSHA := sha256File(t, path)
		textSHA := sha256String(textContent)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		tIns, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, Text: textContent}, // 与文件同展示路径的文本输入，合法
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 2 || len(evs) != 2 {
			t.Fatalf("findings=%d evidence=%d，期望 2/2", len(findings), len(evs))
		}
		assertEvidenceFields(t, evs, findings, dto.ID)
		inputs := inputsByID(t, s, dto.ID)
		if len(inputs) != 2 {
			t.Fatalf("ScanInput=%d，期望 2（自动文件输入 + 文本输入）", len(inputs))
		}
		sawFile, sawText := false, false
		for _, ev := range evs {
			in, ok := inputs[ev.InputID]
			if !ok {
				t.Fatalf("Evidence.InputID=%s 对应 ScanInput 不存在", ev.InputID)
			}
			if in.ID == tIns[0].ID {
				sawText = true
				if ev.SourceSHA256 != textSHA {
					t.Errorf("文本 SourceSHA256=%s，期望 %s", ev.SourceSHA256, textSHA)
				}
				if !strings.Contains(ev.Context, "z1mixtextmarker") {
					t.Errorf("文本 Context=%q 未含标记", ev.Context)
				}
			} else {
				sawFile = true
				if in.Path != path {
					t.Errorf("文件输入 Path=%q，期望 %q", in.Path, path)
				}
				if ev.SourceSHA256 != fileSHA {
					t.Errorf("文件 SourceSHA256=%s，期望 %s", ev.SourceSHA256, fileSHA)
				}
				if !strings.Contains(ev.Context, "z1mixfilemarker") {
					t.Errorf("文件 Context=%q 未含标记", ev.Context)
				}
			}
		}
		if !sawFile || !sawText {
			t.Errorf("混合归属缺失 file=%v text=%v", sawFile, sawText)
		}
		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 2 || detail.Progress.Processed != 2 {
			t.Errorf("进度=%d/%d，期望 2/2", detail.Progress.Processed, detail.Progress.TotalInputs)
		}
	})
}
