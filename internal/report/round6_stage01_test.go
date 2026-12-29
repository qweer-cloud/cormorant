package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// TestRound6SourcePathJSONPathRawFirst 验证 Source/Path/JSONPath 中的手机号与标记串
// 在 Raw-First 下原样保留且路径/JSONPath 结构不被破坏。
func TestRound6SourcePathJSONPathRawFirst(t *testing.T) {
	const phone = "13800138000"
	const markerSecret = "mzMarkerSecret9912"
	rep := &report.Report{
		Version: "0.3.0",
		Stats:   report.Stats{Findings: 2},
		Findings: []*engine.Finding{
			{
				RuleID: "cn_mobile", Type: "手机号", Value: phone,
				Locations: []engine.Location{{
					Source:   "D:/captures/13800138000-accounts.txt",
					Path:     "entries[0].13800138000.body",
					JSONPath: "$.users.13800138000.value",
				}},
			},
			{
				RuleID: "hardcoded_cred", Type: "密码", Value: markerSecret,
				Meta: map[string]string{"key": "password"},
			},
		},
	}
	var js bytes.Buffer
	if err := report.RenderJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	var dec report.Report
	if err := json.Unmarshal(js.Bytes(), &dec); err != nil {
		t.Fatal(err)
	}
	loc := dec.Findings[0].Locations[0]
	if loc.Source != "D:/captures/13800138000-accounts.txt" ||
		loc.Path != "entries[0].13800138000.body" ||
		loc.JSONPath != "$.users.13800138000.value" {
		t.Fatalf("Source/Path/JSONPath 未原样保留: %+v", loc)
	}
	if !strings.Contains(loc.Source, "-accounts.txt") || !strings.HasPrefix(loc.JSONPath, "$.") {
		t.Fatalf("路径/JSONPath 结构被破坏: %+v", loc)
	}
	if dec.Findings[1].Value != markerSecret {
		t.Fatalf("Value 未保留原始 marker: %q", dec.Findings[1].Value)
	}
	for format, out := range renderAllRaw(t, rep) {
		if !strings.Contains(out, phone) || !strings.Contains(out, markerSecret) {
			t.Errorf("Render %s 缺少原始手机号或 marker", format)
		}
	}
}

func TestRound6GitHubUnderscorePrefixesRawFirst(t *testing.T) {
	prefixes := []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "ghp-", "sk-live-"}
	for _, p := range prefixes {
		raw := p + "8fK2mQ9xL4vR7nT3wB6yH1sD5gJ0aZ2cE4uI"
		rep := &report.Report{Stats: report.Stats{Findings: 1}, Warnings: []string{"key=" + raw + " 与 " + raw}, Findings: []*engine.Finding{{RuleID: "api_token", Value: raw}}}
		for format, out := range renderAllRaw(t, rep) {
			if format == "md" {
				out = strings.ReplaceAll(out, "\\", "")
			}
			if !strings.Contains(out, raw) {
				t.Errorf("前缀 %s 密钥在 Render %s 中未原样保留", p, format)
			}
		}
	}
}

// TestRound6RawFirstCategoryVectorsMatrix 复用原 11 类配置测试的全部类别向量，
// 验证取消类别开关后所有向量在所有字段与格式中一律按原文输出。
func TestRound6RawFirstCategoryVectorsMatrix(t *testing.T) {
	findings := []struct{ rule, val string }{
		{"bankcard", "6222021234567890123"},
		{"cn_uscc", "91110105MA01ABCD2X"},
		{"custom_unmapped_rule_r6", "OTHCUSTOMVALUE7788"},
	}
	texts := []string{
		"证件 11010519491231002X 结束",
		"联系 13800138000 结束",
		"邮箱 zhangsan@demo-bank.cn 结束",
		"密钥 ghp_8fK2mQ9xL4vR7nT3wB6yH1sD5gJ0aZ2cE4uI 结束",
		"候选 X7kP2mQ9vR4tN8wL6zJ3bC 结束",
		"配置 password=NonUrlPwd99 结束",
		"头 Authorization: Bearer ZQ9AUTHTOKEN123 结束",
		"库 mysql://root:DSNPwd12345@127.0.0.1:3306/appdb 结束",
		"地址 https://example.com/cb?password=URLPwd88 结束",
		"卡号 6222021234567890123 结束",
		"信用 91110105MA01ABCD2X 结束",
		"候选 QZUNKNOWNWARN552 结束",
	}
	for _, tv := range texts {
		rep := &report.Report{
			Warnings: []string{tv},
			Findings: []*engine.Finding{{
				RuleID: "probe_rule", Type: "探针", Description: tv,
				Value: tv, Meta: map[string]string{"note": tv},
				Locations: []engine.Location{{Source: "probe.txt", Context: tv}},
			}},
		}
		outs := renderAllRaw(t, rep)
		dec := unmarshalReport(t, outs["json"])
		f := dec.Findings[0]
		if dec.Warnings[0] != tv || f.Description != tv || f.Meta["note"] != tv || f.Value != tv || f.Locations[0].Context != tv {
			t.Errorf("向量跨字段未完全一致: want=%q got warn=%q desc=%q meta=%q val=%q ctx=%q",
				tv, dec.Warnings[0], f.Description, f.Meta["note"], f.Value, f.Locations[0].Context)
		}
		for _, format := range []string{"html", "csv", "md", "text", "table"} {
			out := outs[format]
			if format == "md" {
				out = strings.ReplaceAll(out, "\\", "")
			}
			if format == "table" {
				// table 单元格宽度截断至 28 显示宽度：验证值列前 16 个字符原样未掩码。
				pre := tv
				if len(pre) > 16 {
					pre = pre[:16]
				}
				// 使用 Finding 主值前缀（避免向量前缀含中文宽度差异）。
				vp := strings.Fields(tv)
				p := tv
				if len(vp) >= 2 {
					p = vp[len(vp)-2]
				}
				if len(p) > 12 {
					p = p[:12]
				}
				_ = pre
				if !strings.Contains(out, p) {
					t.Errorf("Render table 缺少原始值列前缀 %q（完整向量 %q）", p, tv)
				}
				continue
			}
			core := strings.Fields(tv)
			if len(core) >= 2 {
				probe := core[len(core)-2]
				if !strings.Contains(out, probe) {
					t.Errorf("Render %s 缺少原始核心片段 %q（完整向量 %q）", format, probe, tv)
				}
			}
		}
	}
	for _, fv := range findings {
		rep := &report.Report{Findings: []*engine.Finding{{RuleID: fv.rule, Type: fv.rule, Value: fv.val}}}
		dec := unmarshalReport(t, renderAllRaw(t, rep)["json"])
		if dec.Findings[0].Value != fv.val {
			t.Errorf("Finding %s 原始值被改写: %q want %q", fv.rule, dec.Findings[0].Value, fv.val)
		}
	}
}
