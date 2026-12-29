package report_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// 批次 5 样本：2 条主发现（其一为非 loose 的 Tentative）+ 2 条 loose 线索，
// loose 故意排在主发现之前，验证分区而非依赖输入顺序。
func looseSampleReport() *report.Report {
	return &report.Report{
		Version: "test", GeneratedAt: "2026-12-27T00:00:00Z",
		Stats: report.Stats{
			Sources: 1, Chunks: 1, RawHits: 4, EffectiveHits: 4,
			Findings: 4, TotalFindings: 4, VisibleEffectiveHits: 4,
			ByType: map[string]int{"手机号": 1, "JS API 端点": 1, "服务器路径": 1, "内网域名": 1},
		},
		Findings: []*engine.Finding{
			{RuleID: "server_path", Type: "服务器路径", Tier: "C", Value: "/home/deploy/app/config.yml",
				Confidence: 58, Tentative: true, Loose: true, Count: 1,
				Meta:      map[string]string{"loose": "1", "os": "unix"},
				Locations: []engine.Location{{Source: "a.txt", Line: 1, Column: 1}}},
			{RuleID: "cn_mobile", Type: "手机号", Tier: "A", Value: "13800138000",
				Confidence: 90, Count: 1,
				Locations: []engine.Location{{Source: "a.txt", Line: 2, Column: 1}}},
			{RuleID: "internal_domain", Type: "内网域名", Tier: "C", Value: "db.internal",
				Confidence: 58, Tentative: true, Loose: true, Count: 1,
				Meta:      map[string]string{"loose": "1"},
				Locations: []engine.Location{{Source: "a.txt", Line: 3, Column: 1}}},
			{RuleID: "js_api_endpoint", Type: "JS API 端点", Tier: "B", Value: "/api/users",
				Confidence: 52, Tentative: true, Count: 1,
				Locations: []engine.Location{{Source: "a.js", Line: 4, Column: 1}}},
		},
	}
}

func TestLoosePartitionTextMarkdownHTML(t *testing.T) {
	rep := looseSampleReport()
	render := map[string]func(*bytes.Buffer) error{
		"text":     func(b *bytes.Buffer) error { return report.RenderText(b, rep) },
		"markdown": func(b *bytes.Buffer) error { return report.RenderMarkdown(b, rep) },
		"table":    func(b *bytes.Buffer) error { return report.RenderTable(b, rep) },
		"html":     func(b *bytes.Buffer) error { return report.RenderHTML(b, rep) },
	}
	for name, fn := range render {
		var buf bytes.Buffer
		if err := fn(&buf); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := buf.String()
		if !strings.Contains(out, "线索（待确认）") {
			t.Errorf("%s 缺少线索分区标题", name)
		}
		if name == "html" {
			// HTML 分区在内嵌脚本中按 loose 字段渲染，静态断言脚本与数据。
			if !strings.Contains(out, `"loose":true`) || !strings.Contains(out, "宽松线索") {
				t.Errorf("html 内嵌数据/脚本缺少 loose 标记")
			}
			continue
		}
		// 主发现必须出现在线索分区之前，loose 值只在分区之后出现。
		marker := map[string]string{
			"text": "== 线索（待确认）", "markdown": "## 线索（待确认）",
			"table": "线索（待确认）（2 条",
		}[name]
		sec := strings.Index(out, marker)
		if sec < 0 {
			t.Fatalf("%s 缺少线索分区标题 %q", name, marker)
		}
		if i := strings.Index(out, "13800138000"); i < 0 || i > sec {
			t.Errorf("%s 主发现未在线索分区之前", name)
		}
		if i := strings.Index(out, "/home/deploy/app/config.yml"); i < sec {
			t.Errorf("%s loose 线索混入主区", name)
		}
		if !strings.Contains(out, "宽松线索") {
			t.Errorf("%s 缺少宽松线索标记", name)
		}
	}
	// 非 loose 的 Tentative（JS 端点）留在主区：其值出现在分区标题之前。
	var buf bytes.Buffer
	if err := report.RenderText(&buf, rep); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if i, sec := strings.Index(out, "/api/users"), strings.Index(out, "== 线索（待确认）"); i < 0 || sec < 0 || i > sec {
		t.Errorf("非 loose Tentative 应留在主区:\n%s", out)
	}
	if !strings.Contains(out, "其中线索（待确认）2 条") {
		t.Errorf("text 统计应注明线索条数:\n%s", out)
	}
}

func TestLooseJSONAndCSVFieldsAndStats(t *testing.T) {
	rep := looseSampleReport()

	var jbuf bytes.Buffer
	if err := report.RenderJSON(&jbuf, rep); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Stats struct {
			Findings      int `json:"findings"`
			LooseFindings int `json:"loose_findings"`
		} `json:"stats"`
		Findings []struct {
			RuleID string `json:"rule_id"`
			Loose  bool   `json:"loose"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(jbuf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	loose := 0
	for _, f := range decoded.Findings {
		if f.Loose {
			loose++
		}
	}
	if loose != 2 || decoded.Stats.LooseFindings != 2 || decoded.Stats.Findings != 4 {
		t.Errorf("JSON loose 口径不一致: findings=%d loose=%d stats.loose=%d",
			decoded.Stats.Findings, loose, decoded.Stats.LooseFindings)
	}

	var cbuf bytes.Buffer
	if err := report.RenderCSV(&cbuf, rep); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(cbuf.Bytes(), []byte{0xEF, 0xBB, 0xBF}))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	header := records[0]
	if header[len(header)-2] != "宽松线索" || header[len(header)-1] != "报告分区" {
		t.Fatalf("CSV 末尾应为宽松线索/报告分区列: %v", header)
	}
	looseRows, mainRows := 0, 0
	for _, rec := range records[1:] {
		if len(rec) != len(header) {
			t.Fatalf("CSV 行列数不对齐: %v", rec)
		}
		switch rec[len(rec)-1] {
		case "线索（待确认）":
			looseRows++
			if rec[len(rec)-2] != "是" {
				t.Errorf("loose 行宽松线索列应为是: %v", rec)
			}
		case "发现":
			mainRows++
			if rec[len(rec)-2] != "否" {
				t.Errorf("主发现行宽松线索列应为否: %v", rec)
			}
		default:
			t.Errorf("未知报告分区 %q", rec[len(rec)-1])
		}
	}
	if looseRows != 2 || mainRows != 2 {
		t.Errorf("CSV 分区行数 loose=%d main=%d，期望 2/2", looseRows, mainRows)
	}

	// FilteredReport 同步重算 loose 统计。
	filtered := report.FilteredReport(rep, rep.Findings[:3], "test")
	if filtered.Stats.LooseFindings != 2 || filtered.Stats.Findings != 3 {
		t.Errorf("FilteredReport loose 统计错误: %+v", filtered.Stats)
	}
}

// 无 loose 时不出现分区标题，旧输出形态不变。
func TestNoLooseNoPartition(t *testing.T) {
	rep := looseSampleReport()
	rep.Findings = rep.Findings[1:2]
	rep.Stats.Findings, rep.Stats.TotalFindings = 1, 1
	for name, fn := range map[string]func(*bytes.Buffer) error{
		"text":     func(b *bytes.Buffer) error { return report.RenderText(b, rep) },
		"markdown": func(b *bytes.Buffer) error { return report.RenderMarkdown(b, rep) },
		"table":    func(b *bytes.Buffer) error { return report.RenderTable(b, rep) },
	} {
		var buf bytes.Buffer
		if err := fn(&buf); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "线索（待确认）") {
			t.Errorf("%s 无 loose 时不应出现线索分区", name)
		}
	}
}
