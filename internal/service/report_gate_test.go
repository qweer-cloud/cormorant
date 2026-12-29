package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

const (
	gateGoodTitle   = "生产环境云访问密钥泄露在配置文件中"
	gateGoodSummary = "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。"
)

func gateRow(t *testing.T, list []service.RegistryDTO, ruleID, valuePart string) service.RegistryDTO {
	t.Helper()
	for _, r := range list {
		if r.RuleID == ruleID && strings.Contains(r.Value, valuePart) {
			return r
		}
	}
	t.Fatalf("注册表无 rule=%s value~%q 的行: %+v", ruleID, valuePart, list)
	return service.RegistryDTO{}
}

func gateCheck(t *testing.T, res *service.GateResult, key domain.DedupKey, check string) service.GateCheck {
	t.Helper()
	for _, c := range res.Checks {
		if c.Key == key && c.Check == check {
			return c
		}
	}
	t.Fatalf("门禁结果无 %s:%s 检查: %+v", key, check, res.Checks)
	return service.GateCheck{}
}

func gateItem(key domain.DedupKey) service.ReportItem {
	return service.ReportItem{Key: key, Title: gateGoodTitle, Summary: gateGoodSummary}
}

// 验收：低危/占位/表达式/宽松/重复/裸标题逐项打回且归属正确；
// 干净样本通过且只有 Apply 写 ready，失败不写。
func TestReportGateChecksAndApply(t *testing.T) {
	ctx := context.Background()
	s := newMemService(t, service.Config{})
	dir := t.TempDir()
	content := "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n" +
		"admin_email = ops@company.com.cn\n" +
		"password = \"test123456\"\n" +
		"token: someVariableName\n" +
		"db_password = \"RiverStone2026!x\"\n" +
		"log_path = /var/log/app/error.log\n"
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	scanDir(t, s, dir)
	list, err := s.ListRegistry(ctx, domain.RegistryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	ak := gateRow(t, list, "cloud_ak", "AKIA")
	email := gateRow(t, list, "email", "ops@")
	placeholder := gateRow(t, list, "hardcoded_cred", "test123456")
	expr := gateRow(t, list, "hardcoded_cred", "someVariableName")
	cred := gateRow(t, list, "hardcoded_cred", "RiverStone")
	loose := gateRow(t, list, "server_path", "/var/log")

	keys := []domain.DedupKey{ak.Key, email.Key, placeholder.Key, expr.Key, cred.Key, loose.Key}
	if _, err := s.MarkVerdict(ctx, keys, domain.VerdictConfirmed, service.MarkActorHuman, ""); err != nil {
		t.Fatal(err)
	}

	check := func(items ...service.ReportItem) *service.GateResult {
		t.Helper()
		res, err := s.CheckReportGate(ctx, items, service.GateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	wantFail := func(res *service.GateResult, key domain.DedupKey, check, owner string) {
		t.Helper()
		c := gateCheck(t, res, key, check)
		if c.Pass || c.Owner != owner || c.Fix == "" {
			t.Errorf("%s:%s = %+v，期望 fail owner=%s 且有修复文案", key, check, c, owner)
		}
		if res.Pass {
			t.Errorf("含失败项时 Pass 应为 false: %+v", res)
		}
	}

	// 低危不进可交集合（text：移出集合）；显式调低门槛后该项通过。
	res := check(gateItem(email.Key))
	wantFail(res, email.Key, "severity", service.GateOwnerText)
	res, err = s.CheckReportGate(ctx, []service.ReportItem{gateItem(email.Key)},
		service.GateOptions{MinSeverity: domain.SeverityLow})
	if err != nil {
		t.Fatal(err)
	}
	if c := gateCheck(t, res, email.Key, "severity"); !c.Pass {
		t.Errorf("显式 min_severity=low 后 severity 应通过: %+v", c)
	}
	if res.MinSeverity != domain.SeverityLow {
		t.Errorf("结果应记录显式门槛: %+v", res)
	}

	// 占位/表达式/宽松线索不得作真实秘密（operator）；表达式同时低置信。
	wantFail(check(gateItem(placeholder.Key)), placeholder.Key, "demoted", service.GateOwnerOperator)
	res = check(gateItem(expr.Key))
	wantFail(res, expr.Key, "demoted", service.GateOwnerOperator)
	wantFail(res, expr.Key, "confidence", service.GateOwnerOperator)
	wantFail(check(gateItem(loose.Key)), loose.Key, "demoted", service.GateOwnerOperator)

	// 重复只留一条（text），第一条 duplicate 项通过。
	res = check(gateItem(ak.Key), gateItem(ak.Key))
	dups := 0
	for _, c := range res.Checks {
		if c.Check == "duplicate" && !c.Pass {
			dups++
			if c.Owner != service.GateOwnerText {
				t.Errorf("duplicate 归属应为 text: %+v", c)
			}
		}
	}
	if dups != 1 {
		t.Errorf("重复项应恰好打回一条，got %d: %+v", dups, res.Checks)
	}
	// 重复的失败项：failed_ids 去重、failed 与去重后计数一致，重复仍打回。
	res = check(gateItem(placeholder.Key), gateItem(placeholder.Key), gateItem(placeholder.Key))
	if res.Pass {
		t.Errorf("重复失败项集合不得通过: %+v", res)
	}
	if res.Failed != len(res.FailedIDs) {
		t.Errorf("failed 应等于去重后 failed_ids 长度: failed=%d ids=%v", res.Failed, res.FailedIDs)
	}
	seenIDs := map[string]bool{}
	for _, id := range res.FailedIDs {
		if seenIDs[id] {
			t.Errorf("failed_ids 不得重复: %v", res.FailedIDs)
		}
		seenIDs[id] = true
	}
	if !seenIDs[string(placeholder.Key)+":duplicate"] || !seenIDs[string(placeholder.Key)+":demoted"] {
		t.Errorf("failed_ids 应含 duplicate 与 demoted 各一条: %v", res.FailedIDs)
	}
	// 上一轮回传含重复 failed_ids：去重后同集应判 repeated_problem（计数一致）。
	prevDup := append(append([]string(nil), res.FailedIDs...), res.FailedIDs...)
	res2, err := s.CheckReportGate(ctx,
		[]service.ReportItem{gateItem(placeholder.Key), gateItem(placeholder.Key)},
		service.GateOptions{Round: 2, PrevFailedIDs: prevDup})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Failed != res.Failed {
		t.Errorf("同集合不同重复次数 failed 应一致: %d vs %d", res2.Failed, res.Failed)
	}

	// 裸规则名标题 + TODO 残留（text）。
	res = check(service.ReportItem{Key: ak.Key, Title: "cloud_ak", Summary: "TODO 待补充影响说明，拿到密钥可访问生产云资源。"})
	wantFail(res, ak.Key, "title", service.GateOwnerText)
	wantFail(res, ak.Key, "placeholder_text", service.GateOwnerText)

	// 未知去重键：exists 打回（operator），且全 operator 第一轮 stop。
	res = check(gateItem(domain.DedupKey(strings.Repeat("a", 32))))
	wantFail(res, domain.DedupKey(strings.Repeat("a", 32)), "exists", service.GateOwnerOperator)
	if !res.Stop || res.StopReason != "operator_only" || res.Round != 1 {
		t.Errorf("operator-only 应第一轮 stop: %+v", res)
	}

	// 干净样本：dry 检查通过但不写；Apply 通过写 ready；重复 Apply 幂等。
	clean := []service.ReportItem{gateItem(ak.Key), gateItem(cred.Key)}
	res = check(clean...)
	if !res.Pass || res.Applied || res.Stop {
		t.Fatalf("干净样本 dry 检查应通过且未写入: %+v", res)
	}
	if dto, _ := s.GetRegistry(ctx, ak.Key); dto.ReportStatus != domain.ReportNone {
		t.Fatalf("dry 检查不应写 ready: %+v", dto)
	}
	res, err = s.ApplyReportGate(ctx, clean, service.GateOptions{})
	if err != nil || !res.Pass || !res.Applied {
		t.Fatalf("Apply 干净样本应通过并写入: %+v err=%v", res, err)
	}
	for _, k := range []domain.DedupKey{ak.Key, cred.Key} {
		if dto, _ := s.GetRegistry(ctx, k); dto.ReportStatus != domain.ReportReady {
			t.Errorf("Apply 后应为 ready: %+v", dto)
		}
	}
	if res, err = s.ApplyReportGate(ctx, clean, service.GateOptions{}); err != nil || !res.Pass {
		t.Fatalf("ready 状态重复 Apply 应幂等通过: %+v err=%v", res, err)
	}

	// 打回时 Apply 不写任何状态。
	res, err = s.ApplyReportGate(ctx, []service.ReportItem{gateItem(email.Key)}, service.GateOptions{})
	if err != nil || res.Pass || res.Applied {
		t.Fatalf("低危 Apply 应打回且不写入: %+v err=%v", res, err)
	}
	if dto, _ := s.GetRegistry(ctx, email.Key); dto.ReportStatus != domain.ReportNone {
		t.Errorf("打回后不应写 ready: %+v", dto)
	}
}

// 验收：缺出处（删任务后证据已清）打回 operator 且第一轮 stop。
func TestReportGateMissingEvidenceOperatorOnly(t *testing.T) {
	ctx := context.Background()
	s := newMemService(t, service.Config{})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"),
		[]byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskID := scanDir(t, s, dir)
	list, err := s.ListRegistry(ctx, domain.RegistryFilter{})
	if err != nil || len(list) == 0 {
		t.Fatalf("registry: %v %d", err, len(list))
	}
	key := list[0].Key
	if _, err := s.MarkVerdict(ctx, []domain.DedupKey{key}, domain.VerdictConfirmed, service.MarkActorHuman, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTask(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	res, err := s.CheckReportGate(ctx, []service.ReportItem{gateItem(key)}, service.GateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if c := gateCheck(t, res, key, "evidence"); c.Pass || c.Owner != service.GateOwnerOperator {
		t.Errorf("缺出处应 operator 打回: %+v", c)
	}
	if !res.Stop || res.StopReason != "operator_only" {
		t.Errorf("剩余全 operator 应第一轮 stop: %+v", res)
	}
}

// 验收：连改轮次计数、延长到 5、重复/不减/上限 stop、人 override。
func TestReportGateRoundProtocol(t *testing.T) {
	ctx := context.Background()
	s := newMemService(t, service.Config{})
	dir := t.TempDir()
	content := "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n" +
		"db_password = \"RiverStone2026!x\"\n"
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	scanDir(t, s, dir)
	list, err := s.ListRegistry(ctx, domain.RegistryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	ak := gateRow(t, list, "cloud_ak", "AKIA")
	cred := gateRow(t, list, "hardcoded_cred", "RiverStone")
	if _, err := s.MarkVerdict(ctx, []domain.DedupKey{ak.Key, cred.Key},
		domain.VerdictConfirmed, service.MarkActorHuman, ""); err != nil {
		t.Fatal(err)
	}

	badA := service.ReportItem{Key: ak.Key, Title: "cloud_ak", Summary: "TODO"}
	badB := service.ReportItem{Key: cred.Key, Title: "hardcoded_cred", Summary: "太短"}
	run := func(items []service.ReportItem, opts service.GateOptions) *service.GateResult {
		t.Helper()
		res, err := s.CheckReportGate(ctx, items, opts)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	prev := func(res *service.GateResult) service.GateOptions {
		n := res.Failed
		return service.GateOptions{Round: res.Round + 1, PrevFailures: &n, PrevFailedIDs: res.FailedIDs}
	}

	// 第 1 轮：A 标题/摘要/占位符 3 项 + B 标题/摘要 2 项。
	r1 := run([]service.ReportItem{badA, badB}, service.GateOptions{Round: 1})
	if r1.Failed != 5 || r1.Stop || r1.Round != 1 {
		t.Fatalf("第 1 轮应失败 5 项不停: %+v", r1)
	}
	// 同问题原样重交：repeated_problem 立即 stop。
	r2 := run([]service.ReportItem{badA, badB}, prev(r1))
	if !r2.Stop || r2.StopReason != "repeated_problem" {
		t.Fatalf("同问题重复应 stop: %+v", r2)
	}
	// 逐轮改好：失败严格减少，第 3、4 轮延长不停。
	fixA := badA
	fixA.Title = gateGoodTitle
	r2 = run([]service.ReportItem{fixA, badB}, prev(r1))
	if r2.Failed != 4 || r2.Stop {
		t.Fatalf("第 2 轮应失败 4 项不停: %+v", r2)
	}
	fixA.Summary = gateGoodSummary
	r3 := run([]service.ReportItem{fixA, badB}, prev(r2))
	if r3.Failed != 2 || r3.Stop || r3.Round != 3 {
		t.Fatalf("第 3 轮失败严格减少应延长不停: %+v", r3)
	}
	fixB := badB
	fixB.Title = gateGoodTitle
	r4 := run([]service.ReportItem{fixA, fixB}, prev(r3))
	if r4.Failed != 1 || r4.Stop || r4.Round != 4 {
		t.Fatalf("第 4 轮应继续延长不停: %+v", r4)
	}
	// 第 5 轮仍不过（失败未减）：stop。
	r5 := run([]service.ReportItem{fixA, fixB}, prev(r4))
	if !r5.Stop || r5.Round != 5 {
		t.Fatalf("第 5 轮应 stop: %+v", r5)
	}
	// 第 5 轮即使在减少也到硬上限。
	n := 10
	r5 = run([]service.ReportItem{fixA, fixB}, service.GateOptions{Round: 5, PrevFailures: &n})
	if !r5.Stop || r5.StopReason != "max_rounds" {
		t.Fatalf("第 5 轮应 max_rounds stop: %+v", r5)
	}
	// 第 3 轮无上一轮记录无法证明进步：round_limit stop；人 override 解除并记录。
	r3 = run([]service.ReportItem{fixA, badB}, service.GateOptions{Round: 3})
	if !r3.Stop || r3.StopReason != "round_limit" {
		t.Fatalf("第 3 轮无进步证据应 stop: %+v", r3)
	}
	r3 = run([]service.ReportItem{fixA, badB}, service.GateOptions{Round: 3, Override: true})
	if r3.Stop || !r3.Override || r3.Pass {
		t.Fatalf("override 应解除 stop、记录在输出且不绕过门禁: %+v", r3)
	}
	// 失败不减反增（问题集已变化）：failures_not_decreasing。
	n = 1
	r2 = run([]service.ReportItem{badA, badB}, service.GateOptions{Round: 2, PrevFailures: &n})
	if !r2.Stop || r2.StopReason != "failures_not_decreasing" {
		t.Fatalf("失败不减应 stop: %+v", r2)
	}
}
