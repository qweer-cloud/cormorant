package sqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// TestSQLiteRawFirstReopenWALCheckpointAndSQLi 覆盖 SQLite Raw-First 专项：
// 新原始写入 → 读取一致 → WAL checkpoint 不产生掩码转换 → 关闭重开仍完整 →
// Repository 多次读取不掩码；含 SQL 注入片段的特殊字符原始值通过参数化安全存取。
func TestSQLiteRawFirstReopenWALCheckpointAndSQLi(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "raw-wal.db")

	rawValue := `tok_Live9f8e7d6c' OR '1'='1; DROP TABLE findings; -- <tag>&"quote"`
	rawCtx := `{"token":"` + rawValue + `","password":"P@ss&word=99","phone":"13800138000"}`
	rawReqURL := "https://api.example.com/cb?code=Ab9xK2m7&token=" + rawValue

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	writeOne := func(seq int, taskName string) (domain.FindingID, domain.EvidenceID) {
		u, err := st.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		task, err := domain.NewScanTask(domain.ScanTaskOption{
			Name: taskName, InputType: domain.InputTypeText, InputPath: "<text>",
			EngineVersion: "v0.3.0", RuleSetVersion: "v1", SchemaVersion: 4,
		})
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Tasks().Create(ctx, task); err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		fpVal := domain.FingerprintValue(fmt.Sprintf("%032x", seq))
		fp, err := domain.NewFingerprint(fpVal, "api_token", 1, time.Now(), task.ID())
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Fingerprints().Upsert(ctx, fp); err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		f, err := domain.NewFinding(domain.FindingOption{
			TaskID: task.ID(), FingerprintID: fpVal, RuleID: "api_token",
			Tier: domain.TierB, MatchConfidence: 95, Severity: domain.SeverityHigh,
			ValidationStatus: domain.ValidationUnverified, Value: rawValue,
			Meta: map[string]string{"url": rawReqURL, "note": rawCtx},
		})
		if err != nil {
			_ = u.Rollback()
			t.Fatal(err)
		}
		if err := u.Findings().Create(ctx, f); err != nil {
			_ = u.Rollback()
			t.Fatalf("原始 Finding 写入失败（含 SQL 注入字符）: %v", err)
		}
		ev, err := domain.NewEvidence(f, domain.EvidenceOption{
			Part: domain.PartRespBody, ReqMethod: "GET", ReqURL: rawReqURL, Context: rawCtx, Line: 1, Column: 1,
		})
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
		return f.ID(), ev.ID()
	}

	fid1, evID1 := writeOne(1, "scan-1")
	fid2, evID2 := writeOne(2, "scan-2")

	// 执行 WAL checkpoint（TRUNCATE）：checkpoint 只落盘，不做任何脱敏转换。
	rawConn, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	var busy, logN, ckpt int
	if err := rawConn.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logN, &ckpt); err != nil {
		t.Fatal(err)
	}
	var physCnt int
	if err := rawConn.QueryRow(`SELECT COUNT(*) FROM findings WHERE value_masked=?`, rawValue).Scan(&physCnt); err != nil {
		t.Fatalf("参数化查询失败（findings 表可能被注入破坏）: %v", err)
	}
	if physCnt != 2 {
		t.Errorf("物理 value_masked 列精确匹配行数=%d，期望 2", physCnt)
	}
	_ = rawConn.Close()

	mainBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mainBytes), rawValue) {
		t.Error("checkpoint 后 SQLite 主库文件应包含完整原始 Finding 值")
	}

	// 关闭并重新打开。
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	checkRow := func(fid domain.FindingID, eid domain.EvidenceID) {
		u, err := st2.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Rollback()
		f, err := u.Findings().Get(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		if f.Record().Value != rawValue || f.Record().Meta["url"] != rawReqURL || f.Record().Meta["note"] != rawCtx {
			t.Errorf("Repository 读取发生二次掩码或改写: %+v", f.Record())
		}
		ev, err := u.Evidence().Get(ctx, eid)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Record().Context != rawCtx || ev.Record().ReqURL != rawReqURL {
			t.Errorf("Evidence 读取发生二次掩码: ctx=%q url=%q", ev.Record().Context, ev.Record().ReqURL)
		}
	}
	checkRow(fid1, evID1)
	checkRow(fid2, evID2)
	// 第三次重复读取：确认多次读取不产生任何累积变化。
	checkRow(fid1, evID1)

	// SQL 注入片段作为 Findings 查询字面值（如未来扩展过滤条件同样参数化）由 SQLite 安全处理。
	rawCheck, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawCheck.Close()
	var tables int
	if err := rawCheck.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='findings'`).Scan(&tables); err != nil || tables != 1 {
		t.Errorf("findings 表结构完好: tables=%d err=%v", tables, err)
	}
}
