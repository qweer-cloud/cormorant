package rule

import "testing"

// 批次 5：loose 清单固定为 C 类三条规则（server_path 一条，
// Unix/Windows 合并为交替正则）；TierC 必须 loose，TierA/B 不得整规则 loose（逐条降级已覆盖，
// 整规则标记会误伤真命中）。新增/改动 loose 规则须同步更新本清单与报告。
func TestLooseRuleInventory(t *testing.T) {
	want := map[string]int{
		"internal_domain": 1,
		"server_path":     1,
		"stack_trace":     1,
	}
	got := map[string]int{}
	for _, r := range All() {
		if r.Tier == TierC && !r.Loose {
			t.Errorf("TierC 规则 %s 未标 Loose", r.ID)
		}
		if r.Loose && r.Tier != TierC {
			t.Errorf("非 TierC 规则 %s 标了 Loose，须先论证逐条降级为何不够", r.ID)
		}
		if r.Loose {
			got[r.ID]++
		}
	}
	if len(got) != len(want) {
		t.Fatalf("loose 规则清单变化: got=%v want=%v", got, want)
	}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("loose 规则 %s 注册项=%d，期望 %d", id, got[id], n)
		}
	}
	if LooseConfidenceCap >= 60 {
		t.Errorf("LooseConfidenceCap=%d 必须低于高置信门槛 60", LooseConfidenceCap)
	}
}
