package domain_test

import (
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
)

// 依赖方向检查：domain 生产代码只允许 import 标准库。
// 违反即失败——domain 不得依赖 store/engine/rule/cli/gui/第三方包。
func TestDomainImportsStdlibOnly(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("期望单包，实际 %d", len(pkgs))
	}
	for _, pkg := range pkgs {
		for name, f := range pkg.Files {
			for _, imp := range f.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				if strings.HasPrefix(path, "cormorant") {
					t.Errorf("%s: 禁止依赖项目内其他包 %s", name, path)
				}
				// 标准库路径不含点（heuristic：首段无 '.'）
				first := path
				if i := strings.IndexByte(path, '/'); i >= 0 {
					first = path[:i]
				}
				if strings.Contains(first, ".") {
					t.Errorf("%s: 禁止第三方依赖 %s（domain 仅限 stdlib）", name, path)
				}
			}
		}
	}
}

// 所有领域实体字段不导出：创建后不可变/只经语义方法修改。
func TestEntitiesUnexportedFields(t *testing.T) {
	entities := map[string]any{
		"ScanTask":     domain.ScanTask{},
		"ScanInput":    domain.ScanInput{},
		"Finding":      domain.Finding{},
		"Evidence":     domain.Evidence{},
		"Fingerprint":  domain.Fingerprint{},
		"Asset":        domain.Asset{},
		"Relationship": domain.Relationship{},
		"AuditEvent":   domain.AuditEvent{},
	}
	for name, v := range entities {
		typ := reflect.TypeOf(v)
		if typ.NumField() == 0 {
			t.Errorf("%s 应有字段", name)
		}
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).IsExported() {
				t.Errorf("%s.%s 必须不导出（可变性只经语义方法）", name, typ.Field(i).Name)
			}
		}
	}
}

// ---- 关联实体行为补测 ----

func TestFingerprintLifecycle(t *testing.T) {
	fp, err := domain.NewFingerprint("00112233445566778899aabbccddeeff", "private_key", 2,
		time.Now(), taskA)
	if err != nil {
		t.Fatal(err)
	}
	if err := fp.RecordHit(time.Now(), taskB); err != nil {
		t.Fatal(err)
	}
	rec := fp.Record()
	if rec.TotalHits != 2 {
		t.Errorf("total_hits = %d", rec.TotalHits)
	}
	if rec.FirstTaskID != taskA {
		t.Error("first_task_id 不可改写")
	}
	if rec.LastTaskID != taskB {
		t.Error("last_task_id 应刷新")
	}
	// task rm 语义：指针置空，行保留
	fp.ClearTaskPointers(taskB)
	rec = fp.Record()
	if rec.LastTaskID != "" || rec.FirstTaskID != taskA {
		t.Errorf("指针置空错误: %+v", rec)
	}

	if _, err := domain.NewFingerprint("", "r", 2, time.Now(), taskA); err == nil {
		t.Error("空指纹值应拒绝")
	}
	if _, err := domain.NewFingerprint("aa", "r", 0, time.Now(), taskA); err == nil {
		t.Error("norm_version <1 应拒绝")
	}
}

func TestRelationshipRequiresEvidence(t *testing.T) {
	if _, err := domain.NewRelationship(domain.RelationshipOption{
		FromKind: domain.EntityFinding, FromID: "a",
		ToKind: domain.EntityAsset, ToID: "b",
		Rel: domain.RelFoundIn,
	}); err == nil {
		t.Error("无证据不得建关系")
	}
	rel, err := domain.NewRelationship(domain.RelationshipOption{
		FromKind: domain.EntityFinding, FromID: "a",
		ToKind: domain.EntityAsset, ToID: "b",
		Rel: domain.RelFoundIn, EvidenceRef: "EV1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rel.Record().Confidence != domain.DefaultRelationConfidence {
		t.Errorf("默认 confidence = %d", rel.Record().Confidence)
	}
}

func TestAuditEventImmutableAndCopy(t *testing.T) {
	detail := map[string]string{"count": "3"}
	ev, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor: domain.ActorCLI, Action: domain.AuditTaskRemoved, Detail: detail,
	})
	if err != nil {
		t.Fatal(err)
	}
	detail["count"] = "evil"
	if ev.Record().Detail["count"] != "3" {
		t.Error("审计 detail 必须拷贝")
	}
	if _, err := domain.NewAuditEvent(domain.AuditEventOption{Actor: "ghost", Action: "x"}); err == nil {
		t.Error("非法 actor 应拒绝")
	}
}

func TestScanInputImmutability(t *testing.T) {
	in, err := domain.NewScanInput(taskA, domain.ScanInputOption{Path: "a.txt", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})
	if err != nil {
		t.Fatal(err)
	}
	rec := in.Record()
	if rec.TaskID != taskA || rec.Path != "a.txt" {
		t.Errorf("Record 错误: %+v", rec)
	}
	if _, err := domain.NewScanInput("", domain.ScanInputOption{Path: "a", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}); err == nil {
		t.Error("缺 task_id 应拒绝")
	}
	it := reflect.TypeOf(domain.ScanInput{})
	for i := 0; i < it.NumField(); i++ {
		if it.Field(i).IsExported() {
			t.Errorf("ScanInput.%s 必须不导出", it.Field(i).Name)
		}
	}
}
