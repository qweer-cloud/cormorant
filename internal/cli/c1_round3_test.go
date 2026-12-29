package cli_test

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIRawFirstURLSecretsOutput(t *testing.T) {
	rawCLIEnv(t)
	urls := []string{
		"https://u:PassAlpha@a.test/?token=TokAlpha&p=1#fragA",
		"mysql://root:DbAlpha@127.0.0.1:3306/db",
		"https://b.test/cb?password=PwBeta&token=TokBeta",
	}
	p := filepath.Join(t.TempDir(), "urls.txt")
	if err := os.WriteFile(p, []byte(strings.Join(urls, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text", "html"} {
		code, out, errOut := runCLI("scan", "--show-full-values", p, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: code=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "TokAlpha") || !strings.Contains(out, "DbAlpha") || !strings.Contains(out, "TokBeta") {
			t.Errorf("format=%s 默认输出应包含原始 URL/DSN 凭据片段:\n%s", format, out)
		}
		if strings.Contains(out, "token=***") {
			t.Errorf("format=%s 输出不应出现脱敏 token=***", format)
		}
	}
}

// TestCLIRound3PartialHARWarningsVisible 生产 CLI 路径（文件与 stdin）必须展示解析告警。
func TestCLIRound3PartialHARWarningsVisible(t *testing.T) {
	raw := `{"log":{"version":"1.2","entries":[` +
		`{"request":{"method":"GET","url":"https://ok.test/a"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345678"}}},` +
		`"not-an-object",` +
		`{"request":{"method":"GET","url":"https://ok.test/b"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345679"}}}` +
		`]}}`
	p := filepath.Join(t.TempDir(), "partial.har")
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("scan", "--show-full-values", p, "--format", "json")
	if code != 0 {
		t.Fatalf("partial HAR scan failed: code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "解析告警") || !strings.Contains(errOut, "entries[1]") {
		t.Errorf("CLI stderr 未展示部分损坏告警: %q", errOut)
	}
	if !strings.Contains(out, `"warnings"`) || !strings.Contains(out, "entries[1]") {
		t.Errorf("CLI JSON 报告未包含解析告警: %s", out)
	}
	// stdin 路径同样保留告警并展示。
	code, out2, errOut2 := runCLIWithStdin(raw, "scan", "--show-full-values", "--format", "json", "-")
	if code != 0 {
		t.Fatalf("stdin partial HAR scan failed: code=%d stderr=%s", code, errOut2)
	}
	if !strings.Contains(errOut2, "解析告警") && !strings.Contains(out2, "entries[1]") {
		t.Errorf("stdin 路径未展示解析告警: out=%s err=%s", out2, errOut2)
	}
}

func createLegacyV1ForCLITest(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, q := range []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`,
		`INSERT INTO schema_migrations(version, applied_at, note) VALUES(1,'2026-01-01T00:00:00.000000000Z','v1')`,
		`CREATE TABLE scan_tasks (
  id TEXT PRIMARY KEY, name TEXT, status TEXT NOT NULL, input_type TEXT NOT NULL, input_path TEXT,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  total_files INTEGER NOT NULL DEFAULT 0, scanned_files INTEGER NOT NULL DEFAULT 0,
  total_raw_hits INTEGER NOT NULL DEFAULT 0, total_findings INTEGER NOT NULL DEFAULT 0,
  engine_version TEXT NOT NULL, rule_set_version TEXT NOT NULL, config_snapshot TEXT,
  fail_reason TEXT, schema_version INTEGER NOT NULL)`,
		`CREATE TABLE scan_inputs (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  size_bytes INTEGER, encoding TEXT, chunk_kind TEXT, entry_index INTEGER)`,
		`CREATE TABLE fingerprints (fingerprint TEXT PRIMARY KEY, rule_id TEXT NOT NULL, norm_version INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, total_hits INTEGER NOT NULL DEFAULT 1, first_task_id TEXT, last_task_id TEXT)`,
		`CREATE TABLE findings (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, fingerprint_id TEXT NOT NULL,
  rule_id TEXT NOT NULL, category TEXT, tier TEXT NOT NULL, match_confidence INTEGER NOT NULL,
  severity TEXT NOT NULL, validation_status TEXT NOT NULL, exposure_context TEXT,
  status TEXT NOT NULL, value_masked TEXT NOT NULL, value_enc BLOB, meta_json TEXT,
  placeholder INTEGER NOT NULL DEFAULT 0, tentative INTEGER NOT NULL DEFAULT 0,
  found_at TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(id, task_id))`,
		`CREATE TABLE evidence (
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, task_id TEXT NOT NULL, input_id TEXT,
  source_sha256 TEXT, entry_index INTEGER, req_method TEXT, req_url TEXT, resp_status INTEGER,
  mime_type TEXT, part TEXT, json_path TEXT, line INTEGER, column INTEGER, byte_offset INTEGER,
  context_masked TEXT, rule_id TEXT, found_at TEXT NOT NULL,
  FOREIGN KEY (finding_id, task_id) REFERENCES findings(id, task_id) ON DELETE CASCADE)`,
		`CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END`,
		`INSERT INTO scan_tasks(id,name,status,input_type,input_path,created_at,started_at,finished_at,total_files,scanned_files,total_raw_hits,total_findings,engine_version,rule_set_version,schema_version)
VALUES('LEGACYTASK','legacy','completed','file','old.har','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:06.000000000Z',1,1,1,1,'v0.3.0','v1',1)`,
		`INSERT INTO scan_inputs(id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index) VALUES('INPUTLEGACY','LEGACYTASK','old.har','deadbeef',10,'utf-8','har-entry',0)`,
		`INSERT INTO fingerprints(fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id) VALUES('FPLEGACY','oss_url',1,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z',1,'LEGACYTASK','LEGACYTASK')`,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('FINDINGLEGACY','LEGACYTASK','FPLEGACY','oss_url','对象存储 URL','A',90,'high','format-valid','config','open',
  'https://bucket.s3.amazonaws.com/v1/CLI3LEGACYPATHSECRET?signature=CLI3LEGACYQUERYSECRET#CLI3LEGACYFRAG',NULL,NULL,0,0,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO evidence(id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at)
VALUES('EVLEGACY','FINDINGLEGACY','LEGACYTASK','INPUTLEGACY','deadbeef',0,'GET',
  'https://CLI3LEGACYUSER:CLI3LEGACYPASS@old.example.com/a?token=CLI3LEGACYURLSECRET',200,'text/plain','req.url',NULL,1,1,NULL,
  'GET https://CLI3LEGACYUSER:CLI3LEGACYPASS@old.example.com/a?token=CLI3LEGACYURLSECRET','oss_url','2026-01-02T03:04:05.000000000Z')`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建旧库夹具失败: %v\nSQL: %s", err, q)
		}
	}
}

func TestCLIDBSanitizeCommandRemovedAndRejected(t *testing.T) {
	_, dbPath := rawCLIEnv(t)
	// 先正常扫描产生数据库。
	code, _, errOut := runCLI("scan", "--show-full-values", "--text", "password=\"KeepRawDbPass99\"")
	if code != 0 {
		t.Fatalf("前置扫描失败: %s", errOut)
	}
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"db", "sanitize", "--db", dbPath}, {"db", "sanitize"}, {"sanitize", "--db", dbPath, "--json"}} {
		code, out, errOut := runCLI(args...)
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("旧净化子命令必须明确拒绝: args=%v code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	after, err := os.ReadFile(dbPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("被拒绝的净化命令不得修改数据库文件")
	}
}
