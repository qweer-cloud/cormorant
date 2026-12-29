package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/input"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// TestServiceAddInputsTextPayloadSizeLimit AddInputs 文本载荷单条与累计大小上限：
// 超限返回 domain.ErrInvalidArgument，校验先于任何持久化/内存副作用（原子失败）。
func TestServiceAddInputsTextPayloadSizeLimit(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()

	// 单条超限：4 MiB + 1。
	big1 := strings.Repeat("x", service.MaxTextPayloadBytes+1)
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "text-limit", InputType: domain.InputTypeText})
	_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: big1}})
	if !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("单条文本载荷超限应返回 ErrInvalidArgument，实际 %v", err)
	}
	if ins, lerr := s.ListInputs(ctx, dto.ID); lerr != nil || len(ins) != 0 {
		t.Fatalf("超限失败不得登记输入: len=%d err=%v", len(ins), lerr)
	}
	detail, derr := s.GetTask(ctx, dto.ID)
	if derr != nil || detail.TotalFiles != 0 || detail.TotalFindings != 0 {
		t.Fatalf("超限失败不得改变任务统计: %+v err=%v", detail, derr)
	}

	// 累计超限：9 × 4 MiB > MaxTaskTextBytes（32 MiB），单条均合法。
	exact := strings.Repeat("y", service.MaxTextPayloadBytes)
	specs := make([]service.InputSpec, 9)
	for i := range specs {
		specs[i] = service.InputSpec{Text: exact}
	}
	if service.MaxTaskTextBytes >= 9*service.MaxTextPayloadBytes {
		t.Fatalf("测试前提失败: MaxTaskTextBytes=%d 应小于 9*MaxTextPayloadBytes=%d", service.MaxTaskTextBytes, 9*service.MaxTextPayloadBytes)
	}
	_, err = s.AddInputs(ctx, dto.ID, specs)
	if !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("累计文本载荷超限应返回 ErrInvalidArgument，实际 %v", err)
	}
	if ins, lerr := s.ListInputs(ctx, dto.ID); lerr != nil || len(ins) != 0 {
		t.Fatalf("累计超限失败不得登记输入: len=%d err=%v", len(ins), lerr)
	}
	// 无文本残留：随后登记合法文本并可正常扫描。
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "手机 13800138000"}}); err != nil {
		t.Fatalf("超限失败后合法输入应可登记: %v", err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("合法文本扫描失败: %v", err)
	}
	fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
	if err != nil || len(fs) == 0 {
		t.Fatalf("合法文本应产生 Finding: len=%d err=%v", len(fs), err)
	}

	// 恰好等于单条上限应被接受（边界不是 > 拒绝）。
	dto2 := mustCreate(t, s, service.CreateTaskRequest{Name: "text-boundary", InputType: domain.InputTypeText})
	ins2, err := s.AddInputs(ctx, dto2.ID, []service.InputSpec{{Text: exact}})
	if err != nil || len(ins2) != 1 {
		t.Fatalf("上限内文本应被接受: ins=%d err=%v", len(ins2), err)
	}
}

// TestServiceFingerprintFromSecretProviderHMAC 生产扫描链路确实通过注入的
// SecretProvider/fingerprint.Service 计算 HMAC 指纹（不是旧无密钥 SHA-256）。
func TestServiceFingerprintFromSecretProviderHMAC(t *testing.T) {
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(0x20 + i)
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	s, err := service.New(memory.New(), fp, service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "hmac", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "联系 13800138000"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
	if err != nil {
		t.Fatal(err)
	}
	want, err := fp.Compute("cn_mobile", "13800138000")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.RuleID != "cn_mobile" {
			continue
		}
		found = true
		if f.FingerprintID != want {
			t.Fatalf("入库指纹=%s 期望 HMAC=%s", f.FingerprintID, want)
		}
		if len(f.FingerprintID) != 32 {
			t.Fatalf("HMAC 指纹长度=%d 期望 32", len(f.FingerprintID))
		}
		sum := sha256.Sum256([]byte("cn_mobile\x00" + "13800138000"))
		if string(f.FingerprintID) == hex.EncodeToString(sum[:8]) {
			t.Fatal("入库指纹仍是旧无密钥 SHA-256 截断值")
		}
	}
	if !found {
		t.Fatalf("未找到 cn_mobile Finding: %+v", fs)
	}
}

// TestServiceFingerprintErrorFailsClosed 指纹计算失败（如规范化值含 NUL 被拒）时任务
// 失败关闭：无 Finding 落库，失败原因明确，不降级使用弱指纹。
func TestServiceFingerprintErrorFailsClosed(t *testing.T) {
	badRule := &rule.Rule{
		ID: "nul_norm", Name: "含NUL规范化", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`TOKEN_[a-z]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: "bad\x00norm", Confidence: 99}
		},
	}
	s := newMemService(t, service.Config{Rules: []*rule.Rule{badRule}})
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "fp-fail", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "prefix TOKEN_secret suffix"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, dto.ID)
	if werr == nil {
		t.Fatal("指纹计算失败应使任务失败并返回错误")
	}
	if !strings.Contains(werr.Error(), "计算指纹失败") {
		t.Fatalf("错误应明确指向指纹计算失败: %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed {
		t.Fatalf("任务状态应 Failed，实际 %s", detail.Status)
	}
	if !strings.Contains(detail.FailReason, "计算指纹失败") {
		t.Fatalf("失败原因应保留指纹失败信息: %q", detail.FailReason)
	}
	fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("fail closed 不得落库 Finding: %+v", fs)
	}
}

// TestServiceProcessBudgetExplicitFailureAndRecovery 进程级预算不足时任务明确失败（不静默）；
// 任务结束（含失败）释放预算，后续任务可正常完成。
func TestServiceProcessBudgetExplicitFailureAndRecovery(t *testing.T) {
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := input.SetProcessBudgetBytes(64 << 10)
	t.Cleanup(func() { input.SetProcessBudgetBytes(old) })

	s := newMemService(t, service.Config{})
	ctx := context.Background()
	big := writeTempFile(t, "big.txt", strings.Repeat("a", 120<<10))
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "over-budget", InputType: domain.InputTypeFile, InputPath: big})
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, dto.ID)
	if werr == nil {
		t.Fatal("超过进程级预算的任务应失败")
	}
	if !strings.Contains(werr.Error(), "预算") {
		t.Fatalf("错误应明确包含预算信息: %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed || !strings.Contains(detail.FailReason, "预算") {
		t.Fatalf("任务应 Failed 且原因含预算: status=%s reason=%q", detail.Status, detail.FailReason)
	}
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("失败任务结束后预算应释放: used=%d", got)
	}
	// 预算释放后，较小任务可在同一进程严格配额内正常完成。
	small := writeTempFile(t, "small.txt", strings.Repeat("b", 16<<10))
	dto2 := mustCreate(t, s, service.CreateTaskRequest{Name: "fit-budget", InputType: domain.InputTypeFile, InputPath: small})
	if err := s.StartScan(ctx, dto2.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto2.ID); err != nil {
		t.Fatalf("预算内任务应完成: %v", err)
	}
	detail2, err := s.GetTask(ctx, dto2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail2.Status != domain.TaskStatusCompleted {
		t.Fatalf("预算内任务状态应 Completed，实际 %s（%s）", detail2.Status, detail2.FailReason)
	}
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("任务完成后预算应释放: used=%d", got)
	}
}

// TestServiceCancelReleasesBudget 取消任务后预算释放，其他任务可立即使用。
func TestServiceCancelReleasesBudget(t *testing.T) {
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := input.SetProcessBudgetBytes(320 << 10)
	t.Cleanup(func() { input.SetProcessBudgetBytes(old) })

	s := newMemService(t, service.Config{})
	ctx := context.Background()
	content := strings.Repeat("手机号 13800138000 与文本 ", 3000) // 约 96KB（原始+解码约 192KB < 320KB）
	file := writeTempFile(t, "cancel.txt", content)
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "cancel-budget", InputType: domain.InputTypeFile, InputPath: file})
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	// 立即取消（若已完成则 Cancel 返回终态错误，忽略；两种情况都必须释放预算）。
	_ = s.Cancel(ctx, dto.ID, "test cancel")
	_ = s.Wait(ctx, dto.ID)
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("取消/结束任务后预算应释放: used=%d", got)
	}
	dto2 := mustCreate(t, s, service.CreateTaskRequest{Name: "after-cancel", InputType: domain.InputTypeFile, InputPath: file})
	if err := s.StartScan(ctx, dto2.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto2.ID); err != nil {
		t.Fatalf("取消释放后新任务应完成: %v", err)
	}
	detail2, err := s.GetTask(ctx, dto2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail2.Status != domain.TaskStatusCompleted {
		t.Fatalf("新任务状态应 Completed，实际 %s（%s）", detail2.Status, detail2.FailReason)
	}
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("新任务完成后预算应释放: used=%d", got)
	}
}

// TestServiceTextPayloadParticipatesInBudget 文本载荷同样计入任务/进程预算：
// 超限时任务明确失败，不静默跳过文本输入。
func TestServiceTextPayloadParticipatesInBudget(t *testing.T) {
	old := input.SetProcessBudgetBytes(64)
	t.Cleanup(func() { input.SetProcessBudgetBytes(old) })
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "text-budget", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: strings.Repeat("13800138000 ", 200)}}); err != nil {
		t.Fatalf("登记文本载荷不应受扫描预算限制: %v", err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, dto.ID)
	if werr == nil || !strings.Contains(werr.Error(), "预算") {
		t.Fatalf("文本载荷超预算应明确失败，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed || !strings.Contains(detail.FailReason, "预算") {
		t.Fatalf("任务应 Failed 且原因含预算: status=%s reason=%q", detail.Status, detail.FailReason)
	}
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("失败后预算应释放: used=%d", got)
	}
}

// TestServiceConcurrentTasksShareProcessBudget 并发扫描任务共享进程级总资源约束：
// 任务1持有预算期间任务2因进程总预算不足明确失败；任务1结束释放后预算归零。
func TestServiceConcurrentTasksShareProcessBudget(t *testing.T) {
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("前置条件：进程预算应为 0，实际 %d", got)
	}
	old := input.SetProcessBudgetBytes(150 << 10)
	t.Cleanup(func() { input.SetProcessBudgetBytes(old) })

	scanning := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	slowRule := &rule.Rule{
		ID: "slow_test_rule", Name: "阻塞规则", Tier: rule.TierB, Priority: 90,
		Pattern: regexp.MustCompile(`SLEEP`),
		Validate: func(text string, idx []int) *rule.Match {
			once.Do(func() { close(scanning) })
			<-release
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
		},
	}
	s := newMemService(t, service.Config{Rules: []*rule.Rule{slowRule}})
	ctx := context.Background()
	content := strings.Repeat("SLEEP ", 10000) // 约 60KB：原始 60KB + 解码 60KB = 120KB
	f1 := writeTempFile(t, "one.txt", content)
	f2 := writeTempFile(t, "two.txt", content)

	t1 := mustCreate(t, s, service.CreateTaskRequest{Name: "task-1", InputType: domain.InputTypeFile, InputPath: f1})
	t2 := mustCreate(t, s, service.CreateTaskRequest{Name: "task-2", InputType: domain.InputTypeFile, InputPath: f2})
	if err := s.StartScan(ctx, t1.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanning:
	case <-time.After(5 * time.Second):
		t.Fatal("任务1未进入扫描阶段")
	}
	// 此时任务1已持有 120KB 进程预算（原始+解码），任务2需要另一份 120KB > 剩余 30KB。
	if err := s.StartScan(ctx, t2.ID); err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, t2.ID)
	if werr == nil || !strings.Contains(werr.Error(), "预算") {
		t.Fatalf("任务2应因进程级预算失败，实际 %v", werr)
	}
	detail2, err := s.GetTask(ctx, t2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail2.Status != domain.TaskStatusFailed || !strings.Contains(detail2.FailReason, "预算") {
		t.Fatalf("任务2应 Failed 且原因含预算: status=%s reason=%q", detail2.Status, detail2.FailReason)
	}
	releaseFn()
	if err := s.Wait(ctx, t1.ID); err != nil {
		t.Fatalf("任务1应完成: %v", err)
	}
	detail1, err := s.GetTask(ctx, t1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail1.Status != domain.TaskStatusCompleted {
		t.Fatalf("任务1状态应 Completed，实际 %s（%s）", detail1.Status, detail1.FailReason)
	}
	if got := input.ProcessBudgetUsed(); got != 0 {
		t.Fatalf("全部任务结束后预算应释放: used=%d", got)
	}
}

// TestServiceScanNoSecretKeyLeak 运行期错误与状态不含密钥字节/hex；生产路径使用
// SecretProvider 构造的指纹服务（此处直接注入固定测试密钥验证无泄露）。
func TestServiceScanNoSecretKeyLeak(t *testing.T) {
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(0x11 * (i%16 + 1))
	}
	fp, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	s, err := service.New(memory.New(), fp, service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "no-leak", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "手机 13800138000 邮箱 a@b.cn"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(key)
	check := func(what, s string) {
		if strings.Contains(s, keyHex) || strings.Contains(s, string(key)) || strings.Contains(s, "13800138000") {
			t.Errorf("%s 泄露密钥或完整敏感值: %q", what, s)
		}
	}
	check("任务详情", detail.FailReason+detail.ConfigSnapshot+detail.Name)
	fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		// Raw-First：Value 保存原始提取值；HMAC FingerprintID 绝不为明文秘密。
		check("Finding.FingerprintID", string(f.FingerprintID))
		if strings.Contains(string(f.FingerprintID), keyHex) {
			t.Errorf("指纹包含密钥原文: %+v", f)
		}
	}
	// 输入元数据落库也不含明文文本。
	ins, err := s.ListInputs(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range ins {
		check("Input.Path", in.Path)
		check("Input.SHA256", in.SHA256)
	}
}
