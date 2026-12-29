package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/service"
)

// 验收：扫描登记注册表，findings list 筛选、mark 标记、
// 手工 ready 被拒、重扫不新增行。
func TestCLIFindingsRegistry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "c.db"))
	target := filepath.Join(dir, "creds.txt")
	if err := os.WriteFile(target, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	listRegistry := func(args ...string) []service.RegistryDTO {
		t.Helper()
		code, out, errOut := runCLI(append([]string{"findings", "list", "--show-full-values", "--json"}, args...)...)
		if code != 0 {
			t.Fatalf("findings list 失败: code=%d stderr=%s", code, errOut)
		}
		var list []service.RegistryDTO
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			t.Fatalf("解析注册表 JSON 失败: %v\n%s", err, out)
		}
		return list
	}

	if code, _, errOut := runCLI("scan", "--show-full-values", target); code != 0 {
		t.Fatalf("scan 失败: code=%d stderr=%s", code, errOut)
	}
	first := listRegistry()
	if len(first) == 0 {
		t.Fatal("扫描后注册表为空")
	}
	key := string(first[0].Key)

	// 手工 ready 被拒。
	code, _, errOut := runCLI("findings", "mark", "--report", "ready", key)
	if code == 0 || !strings.Contains(errOut, "ready") {
		t.Errorf("手工 ready 应失败: code=%d stderr=%s", code, errOut)
	}
	// 标记确认后按真实性筛选命中。
	if code, _, errOut := runCLI("findings", "mark", "--verdict", "confirmed", key); code != 0 {
		t.Fatalf("mark confirmed 失败: code=%d stderr=%s", code, errOut)
	}
	confirmed := listRegistry("--verdict", "confirmed")
	found := false
	for _, r := range confirmed {
		if string(r.Key) == key && r.Verdict == "confirmed" {
			found = true
		}
	}
	if !found {
		t.Errorf("confirmed 筛选未命中: %+v", confirmed)
	}

	// 重扫同一文件：行数不变、次数累加、裁决保留。
	if code, _, errOut := runCLI("scan", "--show-full-values", target); code != 0 {
		t.Fatalf("重扫失败: code=%d stderr=%s", code, errOut)
	}
	second := listRegistry()
	if len(second) != len(first) {
		t.Fatalf("重扫行数变化: %d -> %d", len(first), len(second))
	}
	for _, r := range second {
		if string(r.Key) == key {
			if r.SeenCount != 2 {
				t.Errorf("seen_count = %d, want 2", r.SeenCount)
			}
			if r.Verdict != "confirmed" {
				t.Errorf("重扫后裁决丢失: %s", r.Verdict)
			}
		}
	}

	// backfill 幂等（新扫描已登记，回填 0 条）。
	code, out, errOut := runCLI("findings", "backfill", "--json")
	if code != 0 || !strings.Contains(out, `"backfilled_findings": 0`) {
		t.Errorf("backfill 应幂等为 0: code=%d out=%s stderr=%s", code, out, errOut)
	}
}
