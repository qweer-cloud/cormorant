package rule

import "testing"

// 注册层 ID 必须唯一：config_snapshot 的 rule_ids/rule_count 与
// list_rules 计数同源，不得出现同 ID 注册两次（如旧 server_path）。
func TestAllRuleIDsUnique(t *testing.T) {
	all := All()
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r.ID] {
			t.Errorf("规则 ID 重复注册: %s", r.ID)
		}
		seen[r.ID] = true
	}
	if len(seen) != len(all) {
		t.Errorf("rule_count=%d 与唯一 ID 数 %d 不一致", len(all), len(seen))
	}
	if len(all) != 20 {
		t.Errorf("内置规则应为 20 条，实际 %d", len(all))
	}
}
