package present_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/present"
	"cormorant/internal/service"
)

func sampleSummary() service.TaskSummary {
	return service.TaskSummary{
		ID:            domain.TaskID("TASK_R6_1"),
		Name:          "扫描-13800138000",
		Status:        domain.TaskStatusFailed,
		InputType:     domain.InputTypeHAR,
		InputPath:     "C:/data/13800138000.har",
		CreatedAt:     time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
		TotalFindings: 3, TotalRawHits: 5,
		FailReason: "service: 读取 13800138000.har 失败 password=DbSecret99",
		Warnings: []string{
			"Content-Encoding=13800138000 但数据不是压缩流",
			"password=WarnPwd7788",
		},
	}
}

// TestSafeTaskSummaryDTORawFields 验证 SafeTaskSummaryDTO 只精简任务元数据，
// 不再做自动掩码：Name/InputPath/FailReason/Warnings 完整保留原始内容，JSON 结构稳定。
func TestSafeTaskSummaryDTORawFields(t *testing.T) {
	in := sampleSummary()
	out := present.TaskSummary(in)
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, raw := range []string{"13800138000", "DbSecret99", "WarnPwd7788"} {
		if !strings.Contains(js, raw) {
			t.Errorf("Raw-First SafeTaskSummaryDTO JSON 必须包含原始内容 %q: %s", raw, js)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "name", "status", "input_type", "input_path", "created_at", "total_findings", "fail_reason", "warnings"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON 缺少保留字段 %q: %s", key, js)
		}
	}
	if list, ok := decoded["warnings"].([]any); !ok || len(list) != 2 {
		t.Errorf("warnings 数组结构/条数未保留: %v", decoded["warnings"])
	}
	// 切片隔离：修改输出 Warnings 不影响输入结构体。
	out.Warnings[0] = "mutated"
	if in.Warnings[0] != "Content-Encoding=13800138000 但数据不是压缩流" {
		t.Fatal("TaskSummary 输出副本必须深拷贝 Warnings 切片")
	}
	if in.FailReason != "service: 读取 13800138000.har 失败 password=DbSecret99" {
		t.Fatal("TaskSummary 转换修改了输入结构体")
	}
	if empty := present.TaskSummaries(nil); empty == nil || len(empty) != 0 {
		t.Fatal("空历史应返回非 nil 空切片")
	}
}

// TestSafeTaskSummaryDTOConsistentRaw 验证无论调用多少次均一致返回原始字段。
func TestSafeTaskSummaryDTOConsistentRaw(t *testing.T) {
	in := sampleSummary()
	a, b := present.TaskSummary(in), present.TaskSummary(in)
	if a.InputPath != in.InputPath || b.InputPath != in.InputPath ||
		a.FailReason != in.FailReason || b.FailReason != in.FailReason ||
		a.Name != in.Name || b.Name != in.Name {
		t.Errorf("多次转换结果不一致或被脱敏: %+v %+v", a, b)
	}
}
