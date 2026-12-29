package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"cormorant/internal/domain"
)

// TestCoreH3RawFirstURLAndContextPersistence 复用原 CORE-H3 全部 URL 向量，验证：
// Repository 写入前不再自动掩码 URL/DSN/userinfo/query/path 中的敏感值；
// 关闭重开后 Finding.Value、Evidence.Context、Evidence.ReqURL 与原始输入逐字节一致；
// 库内已有自定义表与内容在 Open/迁移过程中不被清理或重写。
func TestCoreH3RawFirstURLAndContextPersistence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "raw-h3.db")
	ctx := context.Background()

	// 预建一个非 Cormorant 业务表 h3_notes（含明文敏感 URL），验证 Open 不动自定义表。
	pre, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.Exec(`CREATE TABLE h3_notes (id INTEGER PRIMARY KEY, u TEXT, ctx TEXT)`); err != nil {
		t.Fatal(err)
	}
	customU := "https://example.com/api/users?token=SECRET123&page=2"
	customC := "mysql://root:RealDbPass_2026x@10.3.4.5:3306/prod order https://example.com/api/orders/1001/detail?page=2"
	// 标记为 Cormorant 库（application_id）：C-08 后任意外来库会被拒绝收编，
	// 本用例验证的是 Cormorant 库内自定义表不被迁移清理。
	if _, err := pre.Exec(`PRAGMA application_id=1129271885`); err != nil {
		t.Fatal(err)
	}
	if _, err := pre.Exec(`INSERT INTO h3_notes(id, u, ctx) VALUES(1, ?, ?)`, customU, customC); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()

	rows := []struct{ u, ctxText string }{
		{"mysql://root:RealDbPass_2026x@10.3.4.5:3306/prod", "mysql://root:RealDbPass_2026x@10.3.4.5:3306/prod order https://example.com/api/orders/1001/detail?page=2"},
		{"https://example.com/api/users?token=SECRET123&page=2", `{"mobile":"13800138000","Authorization":"Bearer AbcDefToken1234567890"}`},
		{"https://example.com/api/users?password=P%40ssWORD&api_key=AK123&debug=false#FRAGSECRET", "Authorization: Bearer AbcDefToken1234567890 密码 P@ssw0rd"},
		{"https://api.example.cn/api/v1/export/7f3a9c1e8b2d4f60718293a4b5c6d7e8/status", "files https://api.example.cn/api/files/mnbvcxzlkjhgfdsaqwertyuiopas"},
		{"https://api.example.cn/api/callback?code=Ab9xK2m7&sign=Qz7wE4rT&state=ok", "callback?code=Ab9xK2m7&sign=Qz7wE4rT&state=ok"},
		{"https://api.example.cn/api/v1/list?password=Pw%26Secret99&token=TK3xLm2p&verification_code=123456&page=2", "https://api.example.cn/api/v1/hooks?ticket=Tk9xLm2p&nonce=Nc8wQz3r"},
		{"https://api.final-audit.cn/api/cb?code=8f3a2b1c&page=1", "code=abcdef12 code=deadbeef code=200"},
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "raw-h3", InputType: domain.InputTypeFile, InputPath: "C:/raw-h3.log",
		EngineVersion: "v0.3.0", RuleSetVersion: "v1", SchemaVersion: schemaVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Create(ctx, task); err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	tid := task.ID()

	var fids []domain.FindingID
	var wantVals []string
	var wantCtx []string
	var wantURL []string
	for i, r := range rows {
		fpVal := domain.FingerprintValue(fmt.Sprintf("%032x", i+1))
		fp, err := domain.NewFingerprint(fpVal, "hardcoded_cred", 1, time.Now(), tid)
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Fingerprints().Upsert(ctx, fp); err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		f, err := domain.NewFinding(domain.FindingOption{
			TaskID: tid, FingerprintID: fpVal, RuleID: "hardcoded_cred", Category: "凭据",
			Tier: domain.TierB, MatchConfidence: 90, Severity: domain.SeverityHigh,
			ValidationStatus: domain.ValidationUnverified, Value: r.u,
		})
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Findings().Create(ctx, f); err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		ev, err := domain.NewEvidence(f, domain.EvidenceOption{
			ReqMethod: "GET", ReqURL: r.u, Part: domain.PartReqURL, Context: r.ctxText, Line: i + 1, Column: 2,
		})
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Evidence().Create(ctx, ev); err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		fids = append(fids, f.ID())
		wantVals = append(wantVals, r.u)
		wantCtx = append(wantCtx, r.ctxText)
		wantURL = append(wantURL, r.u)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 关闭后重开：逐条验证仓储读取无二次掩码。
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	u2, err := st2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Rollback()
	for i, id := range fids {
		f, err := u2.Findings().Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Record().Value; got != wantVals[i] {
			t.Errorf("重开后 Finding[%d].Value 不一致:\n got %q\nwant %q", i, got, wantVals[i])
		}
		evs, err := u2.Evidence().ListByFinding(ctx, id)
		if err != nil || len(evs) != 1 {
			t.Fatalf("Evidence 查询异常: len=%d err=%v", len(evs), err)
		}
		er := evs[0].Record()
		if er.Context != wantCtx[i] || er.ReqURL != wantURL[i] {
			t.Errorf("重开后 Evidence[%d] 被二次掩码:\n got ctx=%q url=%q\nwant ctx=%q url=%q", i, er.Context, er.ReqURL, wantCtx[i], wantURL[i])
		}
	}
}

// TestCoreH3RawFirstCustomTableUntouchedAndPhysicalColumns 验证自定义表原样保留，
// 且直接读物理列 value_masked / context_masked 即可看到新写入的完整原始值。
func TestCoreH3RawFirstCustomTableUntouchedAndPhysicalColumns(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "raw-phys.db")
	ctx := context.Background()
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TABLE IF NOT EXISTS extra_kv (k TEXT PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT OR REPLACE INTO extra_kv(k, v) VALUES('k1', 'v-untouched-token-SECRET')`); err != nil {
		t.Fatal(err)
	}

	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "phys", InputType: domain.InputTypeText, InputPath: "<text>",
		EngineVersion: "v0.3.0", RuleSetVersion: "v1", SchemaVersion: schemaVersion,
	})
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Tasks().Create(ctx, task); err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	fp, err := domain.NewFingerprint("0123456789abcdef0123456789abcdef", "jwt", 1, time.Now(), task.ID())
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Fingerprints().Upsert(ctx, fp); err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	const rawVal = "eyJhbGciOiJIUzI1NiJ9.payloadRaw.sig-XYZ"
	f, err := domain.NewFinding(domain.FindingOption{
		TaskID: task.ID(), FingerprintID: domain.FingerprintValue("0123456789abcdef0123456789abcdef"), RuleID: "jwt",
		Tier: domain.TierA, MatchConfidence: 95, Severity: domain.SeverityCritical,
		ValidationStatus: domain.ValidationFormatValid, Value: rawVal,
	})
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Findings().Create(ctx, f); err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	const rawCtx = `token=` + rawVal + ` password=P@ssw0rd`
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{Part: domain.PartText, Context: rawCtx})
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Evidence().Create(ctx, ev); err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	var physVal, physCtx string
	if err := rawDB.QueryRow(`SELECT value_masked FROM findings WHERE id=?`, string(f.ID())).Scan(&physVal); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.QueryRow(`SELECT context_masked FROM evidence WHERE id=?`, string(ev.ID())).Scan(&physCtx); err != nil {
		t.Fatal(err)
	}
	if physVal != rawVal || physCtx != rawCtx {
		t.Errorf("物理列直接落库值不是完整原文: val=%q ctx=%q", physVal, physCtx)
	}
	var extraVal string
	if err := rawDB.QueryRow(`SELECT v FROM extra_kv WHERE k='k1'`).Scan(&extraVal); err != nil || extraVal != "v-untouched-token-SECRET" {
		t.Errorf("自定义表内容被改动: %q err=%v", extraVal, err)
	}
}
