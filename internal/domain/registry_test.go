package domain_test

import (
	"testing"

	"cormorant/internal/domain"
)

func TestNormalizeWindowsPath(t *testing.T) {
	cases := map[string]string{
		`C:\Users\Mei\Scan\A.TXT`:    "c:/users/mei/scan/a.txt",
		"c:/users/mei/scan/a.txt":    "c:/users/mei/scan/a.txt",
		`C:\a\..\b\.\c.txt`:          "c:/b/c.txt",
		`\\Server\Share\Dir\F.har`:   "//server/share/dir/f.har",
		`\\?\C:\A\B.txt`:             "c:/a/b.txt",
		`\\?\UNC\Server\Share\F.txt`: "//server/share/f.txt",
		"relative\\Dir\\File.txt":    "relative/dir/file.txt",
		"/tmp/Scan/A.txt":            "/tmp/scan/a.txt",
		`C:\a\b\`:                    "c:/a/b",
		"":                           "",
	}
	for in, want := range cases {
		if got := domain.NormalizeWindowsPath(in); got != want {
			t.Errorf("NormalizeWindowsPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// 同一文件不同写法（大小写/分隔符）应同键；不同值/规则应异键。
func TestDedupKeyStability(t *testing.T) {
	a := domain.SourceIdentity{Path: `D:\Work\app.js`}.Normalized()
	b := domain.SourceIdentity{Path: "d:/work/APP.JS"}.Normalized()
	if a != b {
		t.Fatalf("来源规范化不一致: %q vs %q", a, b)
	}
	k1 := domain.ComputeDedupKey("aws_key", a, "AKIAEXAMPLE")
	k2 := domain.ComputeDedupKey("aws_key", b, "AKIAEXAMPLE")
	if k1 != k2 || !k1.Valid() || len(k1) != domain.DedupKeyHexLen {
		t.Errorf("同键期望: %s vs %s", k1, k2)
	}
	if domain.ComputeDedupKey("aws_key", a, "OTHER") == k1 {
		t.Error("不同提取值应异键")
	}
	if domain.ComputeDedupKey("other_rule", a, "AKIAEXAMPLE") == k1 {
		t.Error("不同规则应异键")
	}
}

// HAR 用 entry 事务标识：entry 索引漂移、query 签名轮换不换键；
// 不同 URL 路径/部位异键。
func TestHARSourceIdentity(t *testing.T) {
	idx3, idx9 := 3, 9
	base := domain.SourceIdentity{
		Path: `C:\cap\a.har`, EntryMethod: "get",
		EntryURL: "HTTPS://API.Example.com:443/v1/data?sign=aaa&ts=1",
		Part:     "resp.body", EntryIndex: &idx3,
	}
	drifted := base
	drifted.EntryIndex = &idx9
	drifted.EntryURL = "https://api.example.com/v1/data?ts=2&sign=bbb"
	if base.Normalized() != drifted.Normalized() {
		t.Errorf("entry 漂移不应换标识:\n%s\n%s", base.Normalized(), drifted.Normalized())
	}
	other := base
	other.EntryURL = "https://api.example.com/v1/other?sign=aaa"
	if other.Normalized() == base.Normalized() {
		t.Error("不同 URL 路径应异标识")
	}
	otherPart := base
	otherPart.Part = "req.headers"
	if otherPart.Normalized() == base.Normalized() {
		t.Error("不同部位应异标识")
	}
}

func TestEffectiveVerdictHumanFirst(t *testing.T) {
	r := domain.RegistryRecord{AIVerdict: domain.VerdictFalsePositive}
	if r.EffectiveVerdict() != domain.VerdictFalsePositive {
		t.Errorf("无人裁决应取 AI: %s", r.EffectiveVerdict())
	}
	r.HumanVerdict = domain.VerdictConfirmed
	if r.EffectiveVerdict() != domain.VerdictConfirmed {
		t.Errorf("人的裁决优先: %s", r.EffectiveVerdict())
	}
	r.HumanVerdict = domain.VerdictPending
	if r.EffectiveVerdict() != domain.VerdictPending {
		t.Errorf("人显式 pending 也优先于 AI: %s", r.EffectiveVerdict())
	}
}

func TestReportTransitions(t *testing.T) {
	legal := [][2]domain.ReportStatus{
		{domain.ReportNone, domain.ReportReady},
		{domain.ReportReady, domain.ReportSubmitted},
		{domain.ReportReady, domain.ReportNone},
		{domain.ReportSubmitted, domain.ReportAccepted},
		{domain.ReportSubmitted, domain.ReportRejected},
		{domain.ReportSubmitted, domain.ReportDuplicate},
		{domain.ReportRejected, domain.ReportNone},
		{domain.ReportDuplicate, domain.ReportNone},
	}
	for _, c := range legal {
		if !domain.CanTransitionReport(c[0], c[1]) {
			t.Errorf("%s -> %s 应合法", c[0], c[1])
		}
	}
	illegal := [][2]domain.ReportStatus{
		{domain.ReportNone, domain.ReportSubmitted},
		{domain.ReportNone, domain.ReportAccepted},
		{domain.ReportSubmitted, domain.ReportReady},
		{domain.ReportAccepted, domain.ReportSubmitted},
		{domain.ReportReady, domain.ReportReady},
	}
	for _, c := range illegal {
		if domain.CanTransitionReport(c[0], c[1]) {
			t.Errorf("%s -> %s 应非法", c[0], c[1])
		}
	}
}
