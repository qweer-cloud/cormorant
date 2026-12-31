package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// schemaVersion 当前 Schema 版本（写入 schema_migrations）。
// v1 初版；v2 findings.hit_count/locations_truncated；v3 scan_tasks.warnings_json；
// v4 Raw-First；v5 加固：cormorant_meta（key 绑定/擦除债务）、
// fingerprints.key_id、application_id 魔数、结构完整性校验与修复、
// 新建库约束补强（CHECK/UNIQUE）；v6 跨任务 finding 注册表
// （finding_registry 去重键+双状态、finding_dedup_links 关联）；
// v7 多目标分区：scan_tasks.target/session_id + targets 备注表。
const schemaVersion = 7

// applicationID PRAGMA application_id 魔数（"CORM"），防收编任意 SQLite 文件（C-08）。
const applicationID = 0x434F524D

// ErrForeignDatabase 路径指向非 Cormorant 的 SQLite 数据库，拒绝收编改写。
var ErrForeignDatabase = fmt.Errorf("sqlite: 不是 Cormorant 数据库（application_id/核心表不匹配），拒绝打开")

// tableDDL 当前版本完整表 DDL 模板（%TABLE% 为表名占位，供修复重建）。
// 兼容说明：物理列 value_masked/context_masked 为旧库列，保留不删除；
// Raw-First 新记录在这两列写入完整原始值与上下文。
func tableDDL() map[string]string {
	return map[string]string{
		"schema_migrations": `CREATE TABLE %TABLE% (
  version     INTEGER PRIMARY KEY,
  applied_at   TEXT NOT NULL,
  note        TEXT
)`,
		"scan_tasks": `CREATE TABLE %TABLE% (
  id                TEXT PRIMARY KEY,
  name              TEXT,
  status            TEXT NOT NULL CHECK(status IN
                    ('pending','running','completed','failed','cancelled')),
  input_type        TEXT NOT NULL,
  input_path        TEXT,
  created_at        TEXT NOT NULL,
  started_at        TEXT,
  finished_at       TEXT,
  total_files       INTEGER NOT NULL DEFAULT 0 CHECK(total_files >= 0),
  scanned_files     INTEGER NOT NULL DEFAULT 0 CHECK(scanned_files >= 0),
  total_raw_hits    INTEGER NOT NULL DEFAULT 0 CHECK(total_raw_hits >= 0),
  total_findings    INTEGER NOT NULL DEFAULT 0 CHECK(total_findings >= 0),
  engine_version    TEXT NOT NULL,
  rule_set_version  TEXT NOT NULL,
  config_snapshot   TEXT,
  fail_reason       TEXT,
  warnings_json     TEXT,
  schema_version    INTEGER NOT NULL,
  target            TEXT NOT NULL DEFAULT 'unassigned',
  session_id        TEXT
)`,
		"targets": `CREATE TABLE %TABLE% (
  name       TEXT PRIMARY KEY,
  note       TEXT,
  updated_at TEXT NOT NULL
)`,
		"scan_inputs": `CREATE TABLE %TABLE% (
  id            TEXT PRIMARY KEY,
  task_id       TEXT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
  path          TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  size_bytes    INTEGER CHECK(size_bytes IS NULL OR size_bytes >= 0),
  encoding      TEXT,
  chunk_kind    TEXT,
  entry_index   INTEGER
)`,
		"fingerprints": `CREATE TABLE %TABLE% (
  fingerprint     TEXT PRIMARY KEY,
  rule_id         TEXT NOT NULL,
  norm_version    INTEGER NOT NULL CHECK(norm_version >= 1),
  first_seen      TEXT NOT NULL,
  last_seen       TEXT NOT NULL,
  total_hits      INTEGER NOT NULL DEFAULT 1 CHECK(total_hits >= 1),
  first_task_id   TEXT,
  last_task_id    TEXT,
  key_id          TEXT
)`,
		"findings": `CREATE TABLE %TABLE% (
  id                TEXT PRIMARY KEY,
  task_id           TEXT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
  fingerprint_id    TEXT NOT NULL REFERENCES fingerprints(fingerprint),
  rule_id           TEXT NOT NULL,
  category          TEXT,
  tier              TEXT NOT NULL CHECK(tier IN ('A','B','C')),
  match_confidence  INTEGER NOT NULL CHECK(match_confidence BETWEEN 0 AND 100),
  severity          TEXT NOT NULL CHECK(severity IN
                    ('critical','high','medium','low','info')),
  validation_status TEXT NOT NULL DEFAULT 'unverified' CHECK(validation_status IN
                    ('format-valid','checksum-valid','unverified','verified-authorized')),
  exposure_context  TEXT,
  status            TEXT NOT NULL DEFAULT 'open' CHECK(status IN
                    ('open','confirmed','false_positive','resolved')),
  value_masked      TEXT NOT NULL,
  value_enc         BLOB,
  meta_json         TEXT,
  placeholder       INTEGER NOT NULL DEFAULT 0 CHECK(placeholder IN (0,1)),
  tentative         INTEGER NOT NULL DEFAULT 0 CHECK(tentative IN (0,1)),
  hit_count           INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
  locations_truncated INTEGER NOT NULL DEFAULT 0 CHECK(locations_truncated IN (0,1)),
  found_at          TEXT NOT NULL,
  created_at        TEXT NOT NULL,
  UNIQUE (id, task_id)
)`,
		"evidence": `CREATE TABLE %TABLE% (
  id              TEXT PRIMARY KEY,
  finding_id      TEXT NOT NULL,
  task_id         TEXT NOT NULL,
  input_id        TEXT,
  source_sha256   TEXT,
  entry_index     INTEGER,
  req_method      TEXT,
  req_url         TEXT,
  resp_status     INTEGER,
  mime_type       TEXT,
  part            TEXT,
  json_path       TEXT,
  line            INTEGER,
  column          INTEGER,
  byte_offset     INTEGER,
  context_masked  TEXT,
  rule_id         TEXT,
  found_at        TEXT NOT NULL,
  FOREIGN KEY (finding_id, task_id) REFERENCES findings(id, task_id) ON DELETE CASCADE,
  FOREIGN KEY (task_id) REFERENCES scan_tasks(id) ON DELETE CASCADE,
  FOREIGN KEY (input_id) REFERENCES scan_inputs(id) ON DELETE CASCADE
)`,
		"assets": `CREATE TABLE %TABLE% (
  id                  TEXT PRIMARY KEY,
  asset_type          TEXT NOT NULL,
  normalized_identifier TEXT NOT NULL,
  fingerprint_id      TEXT,
  first_seen          TEXT,
  last_seen           TEXT,
  confidence          INTEGER CHECK(confidence IS NULL OR confidence BETWEEN 0 AND 100),
  UNIQUE (asset_type, normalized_identifier)
)`,
		"relationships": `CREATE TABLE %TABLE% (
  id            TEXT PRIMARY KEY,
  from_kind     TEXT NOT NULL CHECK(from_kind IN ('finding','asset','task','fingerprint')),
  from_id       TEXT NOT NULL,
  to_kind       TEXT NOT NULL CHECK(to_kind IN ('finding','asset','task','fingerprint')),
  to_id         TEXT NOT NULL,
  rel           TEXT NOT NULL CHECK(rel IN
                ('same_fingerprint','found_in','discovered_by','resolves_to','same_cred')),
  evidence_ref  TEXT NOT NULL,
  confidence    INTEGER NOT NULL DEFAULT 50 CHECK(confidence BETWEEN 0 AND 100),
  CHECK (from_kind <> to_kind OR from_id <> to_id),
  UNIQUE (from_kind, from_id, to_kind, to_id, rel, evidence_ref)
)`,
		"audit_events": `CREATE TABLE %TABLE% (
  id           TEXT PRIMARY KEY,
  at           TEXT NOT NULL,
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL,
  target_kind  TEXT,
  target_id    TEXT,
  detail_json  TEXT
)`,
		"cormorant_meta": `CREATE TABLE %TABLE% (
  key           TEXT PRIMARY KEY,
  value         TEXT NOT NULL
)`,
		// 跨任务注册表（v6）：去重键为身份，双状态跨扫描保留。
		// value/source_id 为完整原始值与规范化来源（Raw-First）；
		// task rm 后无剩余关联时清空这两列与 evidence_ref，行与状态保留。
		"finding_registry": `CREATE TABLE %TABLE% (
  dedup_key        TEXT PRIMARY KEY,
  rule_id          TEXT NOT NULL,
  source_id        TEXT NOT NULL DEFAULT '',
  value            TEXT NOT NULL DEFAULT '',
  category         TEXT,
  severity         TEXT,
  first_seen       TEXT NOT NULL,
  last_seen        TEXT NOT NULL,
  seen_count       INTEGER NOT NULL DEFAULT 1 CHECK(seen_count >= 0),
  first_task_id    TEXT,
  last_task_id     TEXT,
  last_finding_id  TEXT,
  ai_verdict       TEXT NOT NULL DEFAULT 'pending' CHECK(ai_verdict IN
                   ('pending','confirmed','false_positive','ignored')),
  ai_verdict_at    TEXT,
  ai_note          TEXT,
  human_verdict    TEXT CHECK(human_verdict IS NULL OR human_verdict IN
                   ('pending','confirmed','false_positive','ignored')),
  human_verdict_at TEXT,
  human_note       TEXT,
  report_status    TEXT NOT NULL DEFAULT 'none' CHECK(report_status IN
                   ('none','ready','submitted','accepted','rejected','duplicate')),
  report_status_at TEXT,
  evidence_ref     TEXT,
  last_entry_index INTEGER,
  last_byte_offset INTEGER
)`,
		"finding_dedup_links": `CREATE TABLE %TABLE% (
  finding_id TEXT NOT NULL,
  dedup_key  TEXT NOT NULL,
  task_id    TEXT NOT NULL,
  PRIMARY KEY (finding_id, dedup_key)
)`,
	}
}

// tableOrder 建表顺序（evidence 依赖 findings 复合唯一，单独处理）。
var tableOrder = []string{
	"schema_migrations", "scan_tasks", "targets", "scan_inputs", "fingerprints",
	"findings", "assets", "relationships", "audit_events", "cormorant_meta",
	"finding_registry", "finding_dedup_links",
	"evidence",
}

var requiredTables = []string{
	"schema_migrations", "scan_tasks", "targets", "scan_inputs", "fingerprints", "findings",
	"evidence", "assets", "relationships", "audit_events", "cormorant_meta",
	"finding_registry", "finding_dedup_links",
}

type colSpec struct {
	name   string
	addDDL string // ALTER TABLE ADD COLUMN 的列定义；主键列为空（不可补加）
}

// expectedColumns 各表完整列集（结构校验与缺列修复，C-07）。
var expectedColumns = map[string][]colSpec{
	"schema_migrations": {
		{"version", ""}, {"applied_at", "TEXT NOT NULL DEFAULT ''"}, {"note", "TEXT"},
	},
	"scan_tasks": {
		{"id", ""}, {"name", "TEXT"}, {"status", "TEXT NOT NULL DEFAULT 'failed'"},
		{"input_type", "TEXT NOT NULL DEFAULT ''"}, {"input_path", "TEXT"},
		{"created_at", "TEXT NOT NULL DEFAULT ''"}, {"started_at", "TEXT"}, {"finished_at", "TEXT"},
		{"total_files", "INTEGER NOT NULL DEFAULT 0"}, {"scanned_files", "INTEGER NOT NULL DEFAULT 0"},
		{"total_raw_hits", "INTEGER NOT NULL DEFAULT 0"}, {"total_findings", "INTEGER NOT NULL DEFAULT 0"},
		{"engine_version", "TEXT NOT NULL DEFAULT ''"}, {"rule_set_version", "TEXT NOT NULL DEFAULT ''"},
		{"config_snapshot", "TEXT"}, {"fail_reason", "TEXT"}, {"warnings_json", "TEXT"},
		{"schema_version", "INTEGER NOT NULL DEFAULT 1"},
		{"target", "TEXT NOT NULL DEFAULT 'unassigned'"}, {"session_id", "TEXT"},
	},
	"targets": {
		{"name", ""}, {"note", "TEXT"}, {"updated_at", "TEXT NOT NULL DEFAULT ''"},
	},
	"scan_inputs": {
		{"id", ""}, {"task_id", "TEXT NOT NULL DEFAULT ''"}, {"path", "TEXT NOT NULL DEFAULT ''"},
		{"sha256", "TEXT NOT NULL DEFAULT ''"}, {"size_bytes", "INTEGER"}, {"encoding", "TEXT"},
		{"chunk_kind", "TEXT"}, {"entry_index", "INTEGER"},
	},
	"fingerprints": {
		{"fingerprint", ""}, {"rule_id", "TEXT NOT NULL DEFAULT ''"},
		{"norm_version", "INTEGER NOT NULL DEFAULT 1"}, {"first_seen", "TEXT NOT NULL DEFAULT ''"},
		{"last_seen", "TEXT NOT NULL DEFAULT ''"}, {"total_hits", "INTEGER NOT NULL DEFAULT 1"},
		{"first_task_id", "TEXT"}, {"last_task_id", "TEXT"}, {"key_id", "TEXT"},
	},
	"findings": {
		{"id", ""}, {"task_id", "TEXT NOT NULL DEFAULT ''"}, {"fingerprint_id", "TEXT NOT NULL DEFAULT ''"},
		{"rule_id", "TEXT NOT NULL DEFAULT ''"}, {"category", "TEXT"}, {"tier", "TEXT NOT NULL DEFAULT 'C'"},
		{"match_confidence", "INTEGER NOT NULL DEFAULT 0"}, {"severity", "TEXT NOT NULL DEFAULT 'info'"},
		{"validation_status", "TEXT NOT NULL DEFAULT 'unverified'"}, {"exposure_context", "TEXT"},
		{"status", "TEXT NOT NULL DEFAULT 'open'"}, {"value_masked", "TEXT NOT NULL DEFAULT ''"},
		{"value_enc", "BLOB"}, {"meta_json", "TEXT"}, {"placeholder", "INTEGER NOT NULL DEFAULT 0"},
		{"tentative", "INTEGER NOT NULL DEFAULT 0"}, {"hit_count", "INTEGER NOT NULL DEFAULT 0"},
		{"locations_truncated", "INTEGER NOT NULL DEFAULT 0"}, {"found_at", "TEXT NOT NULL DEFAULT ''"},
		{"created_at", "TEXT NOT NULL DEFAULT ''"},
	},
	"evidence": {
		{"id", ""}, {"finding_id", "TEXT NOT NULL DEFAULT ''"}, {"task_id", "TEXT NOT NULL DEFAULT ''"},
		{"input_id", "TEXT"}, {"source_sha256", "TEXT"}, {"entry_index", "INTEGER"},
		{"req_method", "TEXT"}, {"req_url", "TEXT"}, {"resp_status", "INTEGER"}, {"mime_type", "TEXT"},
		{"part", "TEXT"}, {"json_path", "TEXT"}, {"line", "INTEGER"}, {"column", "INTEGER"},
		{"byte_offset", "INTEGER"}, {"context_masked", "TEXT"}, {"rule_id", "TEXT"},
		{"found_at", "TEXT NOT NULL DEFAULT ''"},
	},
	"assets": {
		{"id", ""}, {"asset_type", "TEXT NOT NULL DEFAULT ''"},
		{"normalized_identifier", "TEXT NOT NULL DEFAULT ''"}, {"fingerprint_id", "TEXT"},
		{"first_seen", "TEXT"}, {"last_seen", "TEXT"}, {"confidence", "INTEGER"},
	},
	"relationships": {
		{"id", ""}, {"from_kind", "TEXT NOT NULL DEFAULT 'finding'"}, {"from_id", "TEXT NOT NULL DEFAULT ''"},
		{"to_kind", "TEXT NOT NULL DEFAULT 'finding'"}, {"to_id", "TEXT NOT NULL DEFAULT ''"},
		{"rel", "TEXT NOT NULL DEFAULT 'found_in'"}, {"evidence_ref", "TEXT NOT NULL DEFAULT ''"},
		{"confidence", "INTEGER NOT NULL DEFAULT 50"},
	},
	"audit_events": {
		{"id", ""}, {"at", "TEXT NOT NULL DEFAULT ''"}, {"actor", "TEXT NOT NULL DEFAULT ''"},
		{"action", "TEXT NOT NULL DEFAULT ''"}, {"target_kind", "TEXT"}, {"target_id", "TEXT"},
		{"detail_json", "TEXT"},
	},
	"cormorant_meta": {
		{"key", ""}, {"value", "TEXT NOT NULL DEFAULT ''"},
	},
	"finding_registry": {
		{"dedup_key", ""}, {"rule_id", "TEXT NOT NULL DEFAULT ''"},
		{"source_id", "TEXT NOT NULL DEFAULT ''"}, {"value", "TEXT NOT NULL DEFAULT ''"},
		{"category", "TEXT"}, {"severity", "TEXT"},
		{"first_seen", "TEXT NOT NULL DEFAULT ''"}, {"last_seen", "TEXT NOT NULL DEFAULT ''"},
		{"seen_count", "INTEGER NOT NULL DEFAULT 1"},
		{"first_task_id", "TEXT"}, {"last_task_id", "TEXT"}, {"last_finding_id", "TEXT"},
		{"ai_verdict", "TEXT NOT NULL DEFAULT 'pending'"}, {"ai_verdict_at", "TEXT"},
		{"ai_note", "TEXT"}, {"human_verdict", "TEXT"}, {"human_verdict_at", "TEXT"},
		{"human_note", "TEXT"}, {"report_status", "TEXT NOT NULL DEFAULT 'none'"},
		{"report_status_at", "TEXT"}, {"evidence_ref", "TEXT"},
		{"last_entry_index", "INTEGER"}, {"last_byte_offset", "INTEGER"},
	},
	"finding_dedup_links": {
		{"finding_id", ""}, {"dedup_key", "TEXT NOT NULL DEFAULT ''"},
		{"task_id", "TEXT NOT NULL DEFAULT ''"},
	},
}

type indexSpec struct {
	name string
	stmt string
}

func baseSchemaIndexes() []indexSpec {
	return []indexSpec{
		{"idx_scan_tasks_status", `CREATE INDEX IF NOT EXISTS idx_scan_tasks_status ON scan_tasks(status, started_at)`},
		{"idx_scan_tasks_target", `CREATE INDEX IF NOT EXISTS idx_scan_tasks_target ON scan_tasks(target, created_at)`},
		{"idx_inputs_task", `CREATE INDEX IF NOT EXISTS idx_inputs_task ON scan_inputs(task_id)`},
		{"idx_inputs_sha", `CREATE INDEX IF NOT EXISTS idx_inputs_sha ON scan_inputs(sha256)`},
		{"idx_findings_task", `CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id)`},
		{"idx_findings_fp", `CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint_id)`},
		{"idx_findings_rule", `CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id)`},
		{"idx_findings_severity", `CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)`},
		{"idx_findings_status", `CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)`},
		{"idx_evidence_finding", `CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id)`},
		{"idx_evidence_task", `CREATE INDEX IF NOT EXISTS idx_evidence_task ON evidence(task_id)`},
		{"idx_rel_from", `CREATE INDEX IF NOT EXISTS idx_rel_from ON relationships(from_kind, from_id)`},
		{"idx_rel_to", `CREATE INDEX IF NOT EXISTS idx_rel_to ON relationships(to_kind, to_id)`},
		{"idx_audit_at", `CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_events(at)`},
		{"idx_fingerprints_key", `CREATE INDEX IF NOT EXISTS idx_fingerprints_key ON fingerprints(key_id)`},
		{"idx_registry_rule", `CREATE INDEX IF NOT EXISTS idx_registry_rule ON finding_registry(rule_id)`},
		{"idx_registry_last_seen", `CREATE INDEX IF NOT EXISTS idx_registry_last_seen ON finding_registry(last_seen)`},
		{"idx_dedup_links_key", `CREATE INDEX IF NOT EXISTS idx_dedup_links_key ON finding_dedup_links(dedup_key)`},
		{"idx_dedup_links_task", `CREATE INDEX IF NOT EXISTS idx_dedup_links_task ON finding_dedup_links(task_id)`},
	}
}

// expectedFKs 各表期望外键（from 列组 -> 目标表.列组）。
var expectedFKs = map[string][]string{
	"scan_inputs": {"task_id->scan_tasks.id"},
	"findings":    {"task_id->scan_tasks.id", "fingerprint_id->fingerprints.fingerprint"},
	"evidence": {
		"finding_id,task_id->findings.id,task_id",
		"task_id->scan_tasks.id",
		"input_id->scan_inputs.id",
	},
}

const evidenceTriggerDDL = `CREATE TRIGGER evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
  SELECT RAISE(ABORT, 'evidence is immutable');
END`

type schemaState struct {
	version     int
	versions    map[int]bool
	appID       int64
	tables      map[string]bool // 全部用户表
	columns     map[string]map[string]bool
	indexes     map[string]bool
	triggerSQL  string
	findingsUQ  bool // findings 存在 UNIQUE(id,task_id)
	foreignKeys map[string]map[string]bool
}

func inspectSchema(ctx context.Context, conn *sql.Conn) (*schemaState, error) {
	st := &schemaState{
		versions:    map[int]bool{},
		tables:      map[string]bool{},
		columns:     map[string]map[string]bool{},
		indexes:     map[string]bool{},
		foreignKeys: map[string]map[string]bool{},
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&st.appID); err != nil {
		return nil, fmt.Errorf("sqlite: 读取 application_id 失败: %w", mapErr(err))
	}
	rows, err := conn.QueryContext(ctx,
		`SELECT name, type, COALESCE(sql,'') FROM sqlite_master WHERE type IN ('table','trigger','index') AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 读取 schema 元数据失败: %w", mapErr(err))
	}
	for rows.Next() {
		var name, typ, sqlText string
		if err := rows.Scan(&name, &typ, &sqlText); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("sqlite: 读取 schema 元数据失败: %w", mapErr(err))
		}
		switch typ {
		case "table":
			st.tables[name] = true
		case "index":
			st.indexes[name] = true
		case "trigger":
			if name == "evidence_no_update" {
				st.triggerSQL = sqlText
			}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, mapErr(err)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	for _, t := range requiredTables {
		if !st.tables[t] {
			continue
		}
		cols, err := tableColumns(ctx, conn, t)
		if err != nil {
			return nil, err
		}
		st.columns[t] = cols
		fks, err := tableForeignKeys(ctx, conn, t)
		if err != nil {
			return nil, err
		}
		st.foreignKeys[t] = fks
	}
	if st.tables["findings"] {
		uq, err := findingsHasCompositeUnique(ctx, conn)
		if err != nil {
			return nil, err
		}
		st.findingsUQ = uq
	}
	if st.tables["schema_migrations"] && st.columns["schema_migrations"]["version"] {
		vrows, err := conn.QueryContext(ctx, `SELECT version FROM schema_migrations`)
		if err != nil {
			return nil, fmt.Errorf("sqlite: 读取 schema 版本失败: %w", mapErr(err))
		}
		for vrows.Next() {
			var v int
			if err := vrows.Scan(&v); err != nil {
				_ = vrows.Close()
				return nil, mapErr(err)
			}
			st.versions[v] = true
			if v > st.version {
				st.version = v
			}
		}
		if err := vrows.Close(); err != nil {
			return nil, mapErr(err)
		}
		if err := vrows.Err(); err != nil {
			return nil, mapErr(err)
		}
	}
	return st, nil
}

func tableColumns(ctx context.Context, conn *sql.Conn, table string) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 读取表 %s 列失败: %w", table, mapErr(err))
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, mapErr(err)
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

// tableForeignKeys 返回外键集合，格式 "from1,from2->table.to1,to2"（C-07：
// 用 PRAGMA foreign_key_list 判断，不做 DDL 字符串匹配）。
func tableForeignKeys(ctx context.Context, conn *sql.Conn, table string) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_list(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 读取表 %s 外键失败: %w", table, mapErr(err))
	}
	defer rows.Close()
	type part struct{ from, to string }
	groups := map[int][]part{}
	targets := map[int]string{}
	for rows.Next() {
		var id, seq int
		var tbl, from, onUpdate, onDelete, match string
		var to sql.NullString
		if err := rows.Scan(&id, &seq, &tbl, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return nil, mapErr(err)
		}
		// seq 顺序即列组顺序；用 seq 占位保证拼接顺序。
		for len(groups[id]) <= seq {
			groups[id] = append(groups[id], part{})
		}
		groups[id][seq] = part{from: strings.ToLower(from), to: strings.ToLower(to.String)}
		targets[id] = strings.ToLower(tbl)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	out := map[string]bool{}
	for id, parts := range groups {
		var froms, tos []string
		for _, p := range parts {
			froms = append(froms, p.from)
			tos = append(tos, p.to)
		}
		out[strings.Join(froms, ",")+"->"+targets[id]+"."+strings.Join(tos, ",")] = true
	}
	return out, nil
}

// findingsHasCompositeUnique 经 index_list/index_info 判断 UNIQUE(id,task_id)。
func findingsHasCompositeUnique(ctx context.Context, conn *sql.Conn) (bool, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA index_list('findings')`)
	if err != nil {
		return false, mapErr(err)
	}
	var uniqueIndexes []string
	for rows.Next() {
		var seq, unique, partial int
		var name, origin string
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			_ = rows.Close()
			return false, mapErr(err)
		}
		if unique == 1 {
			uniqueIndexes = append(uniqueIndexes, name)
		}
	}
	if err := rows.Close(); err != nil {
		return false, mapErr(err)
	}
	if err := rows.Err(); err != nil {
		return false, mapErr(err)
	}
	for _, idx := range uniqueIndexes {
		cols, err := indexColumns(ctx, conn, idx)
		if err != nil {
			return false, err
		}
		if len(cols) == 2 && cols[0] == "id" && cols[1] == "task_id" {
			return true, nil
		}
	}
	return false, nil
}

func indexColumns(ctx context.Context, conn *sql.Conn, index string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA index_info(`+quoteIdent(index)+`)`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var seqno, cid int
		var name sql.NullString
		if err := rows.Scan(&seqno, &cid, &name); err != nil {
			return nil, mapErr(err)
		}
		cols = append(cols, strings.ToLower(name.String))
	}
	return cols, rows.Err()
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// deficiencies 列出结构缺陷（空 = 结构完整）。版本行与 application_id
// 单独判定，不计入结构缺陷。
func (st *schemaState) deficiencies() []string {
	var out []string
	for _, t := range requiredTables {
		if !st.tables[t] {
			out = append(out, "缺表 "+t)
			continue
		}
		for _, c := range expectedColumns[t] {
			if !st.columns[t][c.name] {
				out = append(out, "缺列 "+t+"."+c.name)
			}
		}
		for _, fk := range expectedFKs[t] {
			if !st.foreignKeys[t][fk] {
				out = append(out, "缺外键 "+t+"("+fk+")")
			}
		}
	}
	if st.tables["findings"] && !st.findingsUQ {
		out = append(out, "findings 缺 UNIQUE(id,task_id)")
	}
	for _, ix := range baseSchemaIndexes() {
		if !st.indexes[ix.name] {
			out = append(out, "缺索引 "+ix.name)
		}
	}
	if st.tables["evidence"] && !triggerOK(st.triggerSQL) {
		out = append(out, "evidence_no_update 触发器缺失或内容异常")
	}
	sort.Strings(out)
	return out
}

func triggerOK(sqlText string) bool {
	norm := strings.ToLower(strings.Join(strings.Fields(sqlText), " "))
	return strings.Contains(norm, "before update on evidence") &&
		strings.Contains(norm, "raise(abort") &&
		strings.Contains(norm, "evidence is immutable")
}

func (st *schemaState) needsUpgrade() bool {
	return st.version < schemaVersion || st.appID != applicationID || len(st.deficiencies()) > 0
}

// validateAdoption 防收编任意 SQLite 文件（C-08）：
//   - application_id 为其他应用魔数 -> 拒绝；
//   - 无用户表 -> 全新库，允许；
//   - application_id=0 的旧库须同时有 schema_migrations+scan_tasks
//     才认定为 Cormorant 旧库，否则拒绝。
func (st *schemaState) validateAdoption() error {
	if st.appID != 0 && st.appID != applicationID {
		return fmt.Errorf("%w（application_id=%d）", ErrForeignDatabase, st.appID)
	}
	if len(st.tables) == 0 {
		return nil
	}
	if st.appID == applicationID {
		return nil
	}
	if st.tables["schema_migrations"] && st.tables["scan_tasks"] {
		return nil
	}
	return ErrForeignDatabase
}

// migrate 建表/修复结构并登记 schema_migrations。
// 先只读检查；确需变更才进写事务，事务内复检、修复、结构复验、
// foreign_key_check，任一失败回滚并明确报错（不假成功，C-07）。
func migrate(ctx context.Context, conn *sql.Conn, doBackup bool) error {
	st, err := inspectSchema(ctx, conn)
	if err != nil {
		return err
	}
	if st.version > schemaVersion {
		return fmt.Errorf("sqlite: 数据库 schema 版本 %d 超过本程序支持的 %d", st.version, schemaVersion)
	}
	if err := st.validateAdoption(); err != nil {
		return err
	}
	if !st.needsUpgrade() {
		return nil
	}
	// 旧库升级前备份一次（v7 多目标迁移）：VACUUM INTO 同目录 .pre-v7.bak，
	// 已有备份不覆盖；迁移前任务/findings 条数记入 cormorant_meta 供核对。
	backupNote := ""
	if doBackup && st.version > 0 && st.version < schemaVersion && st.tables["scan_tasks"] {
		note, berr := backupBeforeUpgrade(ctx, conn)
		if berr != nil {
			return berr
		}
		backupNote = note
	}
	// 表重建需要关闭外键（PRAGMA 在事务内为 no-op，须在 BEGIN 前设置）。
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return fmt.Errorf("sqlite: 迁移准备失败: %w", mapErr(err))
	}
	defer func() {
		rctx, cancel := cleanupCtx()
		_, _ = conn.ExecContext(rctx, "PRAGMA foreign_keys=ON")
		cancel()
	}()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("sqlite: 迁移事务开启失败: %w", mapErr(err))
	}
	committed := false
	defer func() {
		if !committed {
			rctx, cancel := cleanupCtx()
			_, _ = conn.ExecContext(rctx, "ROLLBACK")
			cancel()
		}
	}()
	st, err = inspectSchema(ctx, conn)
	if err != nil {
		return err
	}
	if st.version > schemaVersion {
		return fmt.Errorf("sqlite: 数据库 schema 版本 %d 超过本程序支持的 %d", st.version, schemaVersion)
	}
	if err := st.validateAdoption(); err != nil {
		return err
	}
	if st.needsUpgrade() {
		if err := applySchemaUpgrade(ctx, conn, st); err != nil {
			return err
		}
		// 结构复验：修复后仍有缺陷则回滚报错，绝不登记假成功。
		st2, err := inspectSchema(ctx, conn)
		if err != nil {
			return err
		}
		if defs := st2.deficiencies(); len(defs) > 0 {
			return fmt.Errorf("sqlite: schema 修复后仍不完整: %s", strings.Join(defs, "; "))
		}
		if err := foreignKeyCheck(ctx, conn); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("sqlite: 迁移提交失败: %w", mapErr(err))
	}
	committed = true
	if backupNote != "" {
		_, _ = conn.ExecContext(ctx,
			`INSERT INTO cormorant_meta(key,value) VALUES('pre_v7_backup',?)
			 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, backupNote)
	}
	return nil
}

// backupBeforeUpgrade 迁移前整库备份（只做一次）并返回条数说明。
// 备份含明文秘密，与主库同目录同权限假设；失败则拒绝迁移，不裸奔升级。
func backupBeforeUpgrade(ctx context.Context, conn *sql.Conn) (string, error) {
	var seq int
	var name, file string
	if err := conn.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&seq, &name, &file); err != nil {
		return "", fmt.Errorf("sqlite: 读取数据库路径失败: %w", mapErr(err))
	}
	if file == "" {
		return "", nil // 内存库无需备份
	}
	var tasks, findings int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_tasks`).Scan(&tasks); err != nil {
		return "", fmt.Errorf("sqlite: 迁移前统计任务失败: %w", mapErr(err))
	}
	_ = conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&findings)
	bak := file + ".pre-v7.bak"
	if _, err := os.Stat(bak); err == nil {
		return "existing backup " + bak + " tasks=" + strconv.Itoa(tasks) + " findings=" + strconv.Itoa(findings), nil
	}
	esc := strings.ReplaceAll(bak, "'", "''")
	if _, err := conn.ExecContext(ctx, `VACUUM INTO '`+esc+`'`); err != nil {
		return "", fmt.Errorf("sqlite: 迁移前备份失败，拒绝升级: %w", mapErr(err))
	}
	_ = os.Chmod(bak, 0o600)
	return "backup " + bak + " tasks=" + strconv.Itoa(tasks) + " findings=" + strconv.Itoa(findings), nil
}

// foreignKeyCheck 执行 PRAGMA foreign_key_check，有违规返回错误（C-21）。
func foreignKeyCheck(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("sqlite: 外键检查失败: %w", mapErr(err))
	}
	defer rows.Close()
	var violations []string
	for rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return mapErr(err)
		}
		violations = append(violations, table+"(rowid="+strconv.FormatInt(rowid.Int64, 10)+")->"+parent)
		if len(violations) >= 10 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return mapErr(err)
	}
	if len(violations) > 0 {
		return fmt.Errorf("sqlite: 外键完整性违规: %s", strings.Join(violations, "; "))
	}
	return nil
}

// applySchemaUpgrade 在写事务内修复结构（外键已关闭）。
func applySchemaUpgrade(ctx context.Context, conn *sql.Conn, st *schemaState) error {
	ddls := tableDDL()
	// 1) 创建缺失表（evidence 最后，待 findings 复合唯一修复后）。
	for _, t := range tableOrder {
		if t == "evidence" || st.tables[t] {
			continue
		}
		stmt := strings.Replace(ddls[t], "%TABLE%", quoteIdent(t), 1)
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite: 创建表 %s 失败: %w", t, mapErr(err))
		}
	}
	// 2) 补齐缺失列（全表全列，不止增量列）。
	for _, t := range requiredTables {
		if t == "evidence" && !st.tables[t] {
			continue
		}
		cols, err := tableColumns(ctx, conn, t)
		if err != nil {
			return err
		}
		for _, c := range expectedColumns[t] {
			if cols[c.name] {
				continue
			}
			if c.addDDL == "" {
				return fmt.Errorf("sqlite: 表 %s 缺主键列 %s，无法自动修复", t, c.name)
			}
			stmt := "ALTER TABLE " + quoteIdent(t) + " ADD COLUMN " + quoteIdent(c.name) + " " + c.addDDL
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("sqlite: 补列 %s.%s 失败: %w", t, c.name, mapErr(err))
			}
		}
	}
	// 3) findings 复合唯一缺失 -> 重建表修复。
	if st.tables["findings"] && !st.findingsUQ {
		if err := rebuildTable(ctx, conn, "findings"); err != nil {
			return err
		}
	}
	// 4) evidence 缺失则创建；外键缺陷表重建修复。
	if !st.tables["evidence"] {
		stmt := strings.Replace(ddls["evidence"], "%TABLE%", quoteIdent("evidence"), 1)
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite: 创建表 evidence 失败: %w", mapErr(err))
		}
	} else {
		cols, err := tableColumns(ctx, conn, "evidence")
		if err != nil {
			return err
		}
		for _, c := range expectedColumns["evidence"] {
			if !cols[c.name] && c.addDDL != "" {
				stmt := "ALTER TABLE " + quoteIdent("evidence") + " ADD COLUMN " + quoteIdent(c.name) + " " + c.addDDL
				if _, err := conn.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("sqlite: 补列 evidence.%s 失败: %w", c.name, mapErr(err))
				}
			}
		}
	}
	for _, t := range []string{"scan_inputs", "findings", "evidence"} {
		fks, err := tableForeignKeys(ctx, conn, t)
		if err != nil {
			return err
		}
		missing := false
		for _, fk := range expectedFKs[t] {
			if !fks[fk] {
				missing = true
			}
		}
		if missing {
			if err := rebuildTable(ctx, conn, t); err != nil {
				return err
			}
		}
	}
	// 4.5) 旧库指纹回填：v1 等旧库可能没有 fingerprints 表/行，
	// findings.fingerprint_id 悬空。指纹注册表可由 findings 派生，
	// 按 fingerprint_id 聚合回填缺失行（不改 findings 原文），
	// 使外键完整性成立而非拒绝打开旧库。任务等不可派生的悬空引用
	// 仍由 foreign_key_check 检出拒绝（真损坏）。
	if err := backfillFingerprints(ctx, conn); err != nil {
		return err
	}
	// 5) 触发器：删后重建，保证内容正确。
	if _, err := conn.ExecContext(ctx, `DROP TRIGGER IF EXISTS evidence_no_update`); err != nil {
		return fmt.Errorf("sqlite: 重建触发器失败: %w", mapErr(err))
	}
	if _, err := conn.ExecContext(ctx, evidenceTriggerDDL); err != nil {
		return fmt.Errorf("sqlite: 创建 evidence 不可变触发器失败: %w", mapErr(err))
	}
	// 6) 索引。
	for _, ix := range baseSchemaIndexes() {
		if _, err := conn.ExecContext(ctx, ix.stmt); err != nil {
			return fmt.Errorf("sqlite: 创建索引 %s 失败: %w", ix.name, mapErr(err))
		}
	}
	// 7) application_id 魔数。
	if _, err := conn.ExecContext(ctx, "PRAGMA application_id="+strconv.Itoa(applicationID)); err != nil {
		return fmt.Errorf("sqlite: 写入 application_id 失败: %w", mapErr(err))
	}
	// 8) 版本行：只登记实际状态；缺失的旧版本行注明结构复验后补登记，
	// 不伪造历史时间线（applied_at 为补登记时刻）。
	notes := map[int]string{
		1: "p1.2 initial schema (v1)",
		2: "v2: findings.hit_count/locations_truncated",
		3: "v3: scan_tasks.warnings_json",
		4: "v4: raw-first storage (legacy value_masked/context_masked columns store raw values)",
		5: "v5: hardening (cormorant_meta, fingerprints.key_id, application_id, structural repair)",
		6: "v6: finding registry (dedup key + verdict/report dual status)",
		7: "v7: multi-target partition (scan_tasks.target/session_id, targets notes)",
	}
	now := formatTime(time.Now().UTC())
	for v := 1; v <= schemaVersion; v++ {
		if st.versions[v] {
			continue
		}
		note := notes[v]
		if v <= st.version {
			note += " [backfilled after structural verification]"
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO schema_migrations(version, applied_at, note) VALUES(?,?,?)`,
			v, now, note); err != nil {
			return fmt.Errorf("sqlite: 登记 schema 版本 %d 失败: %w", v, mapErr(err))
		}
	}
	return nil
}

// backfillFingerprints 为 findings 中悬空的 fingerprint_id 回填指纹行。
// 仅补缺失行（NOT EXISTS），已有指纹行不改动；first/last_seen 取该指纹
// findings 的 found_at 范围，total_hits 取条数，rule_id 取最小值
// （同指纹本应同规则）。found_at/rule_id 为空的极端旧行用占位值满足
// NOT NULL/CHECK，finding 原文不动。
func backfillFingerprints(ctx context.Context, conn *sql.Conn) error {
	now := formatTime(time.Now().UTC())
	_, err := conn.ExecContext(ctx, `
		INSERT INTO fingerprints(fingerprint, rule_id, norm_version, first_seen, last_seen,
			total_hits, first_task_id, last_task_id, key_id)
		SELECT f.fingerprint_id,
			COALESCE(NULLIF(MIN(f.rule_id), ''), 'legacy-unknown'),
			1,
			COALESCE(MIN(NULLIF(f.found_at, '')), ?),
			COALESCE(MAX(NULLIF(f.found_at, '')), ?),
			COUNT(*), MIN(f.task_id), MAX(f.task_id), NULL
		FROM findings f
		WHERE f.fingerprint_id <> ''
		  AND NOT EXISTS (SELECT 1 FROM fingerprints fp WHERE fp.fingerprint = f.fingerprint_id)
		GROUP BY f.fingerprint_id`, now, now)
	if err != nil {
		return fmt.Errorf("sqlite: 回填旧库指纹行失败: %w", mapErr(err))
	}
	return nil
}

type physicalColumn struct {
	name string
	typ  string
	dflt sql.NullString
}

// physicalColumns 按声明顺序返回表的物理列（名/类型/默认值）。
func physicalColumns(ctx context.Context, conn *sql.Conn, table string) ([]physicalColumn, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 读取表 %s 列失败: %w", table, mapErr(err))
	}
	defer rows.Close()
	var out []physicalColumn
	for rows.Next() {
		var cid, notNull, pk int
		var c physicalColumn
		if err := rows.Scan(&cid, &c.name, &c.typ, &notNull, &c.dflt, &pk); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// dependentObjects 返回挂在表上的索引/触发器 DDL（sql 非空者；
// UNIQUE 约束的自动索引 sql 为空，由新表 DDL 自带，不在此列）。
// DROP TABLE 会连带删除它们，重建后须按原文恢复，自定义索引/触发器
// 不得被迁移吞掉。
func dependentObjects(ctx context.Context, conn *sql.Conn, table string) ([]string, error) {
	rows, err := conn.QueryContext(ctx,
		`SELECT type, sql FROM sqlite_master
		 WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL
		 ORDER BY CASE type WHEN 'index' THEN 0 ELSE 1 END, name`, table)
	if err != nil {
		return nil, fmt.Errorf("sqlite: 读取表 %s 附属对象失败: %w", table, mapErr(err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var typ, stmt string
		if err := rows.Scan(&typ, &stmt); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, stmt)
	}
	return out, rows.Err()
}

// rebuildTable 以当前 DDL 重建表并复制全部既有列数据（外键须已关闭）。
//
// 旧库兼容：期望列之外的自定义列（如用户加的 custom_col）连同数据
// 一并保留——在新表上按原类型/默认值补列后复制；自定义列的
// NOT NULL/UNIQUE/主键等约束不复刻（ADD COLUMN 限制），数据不丢。
// 挂在表上的索引/触发器（含自定义）按原 DDL 在改名后恢复。
func rebuildTable(ctx context.Context, conn *sql.Conn, table string) error {
	phys, err := physicalColumns(ctx, conn, table)
	if err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, c := range expectedColumns[table] {
		expected[c.name] = true
	}
	dependents, err := dependentObjects(ctx, conn, table)
	if err != nil {
		return err
	}
	tmp := "__repair_" + table
	if _, err := conn.ExecContext(ctx, "DROP TABLE IF EXISTS "+quoteIdent(tmp)); err != nil {
		return fmt.Errorf("sqlite: 重建表 %s 准备失败: %w", table, mapErr(err))
	}
	stmt := strings.Replace(tableDDL()[table], "%TABLE%", quoteIdent(tmp), 1)
	if _, err := conn.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("sqlite: 重建表 %s 失败: %w", table, mapErr(err))
	}
	// 自定义列补到新表（类型/默认值按旧表原文）。
	for _, c := range phys {
		if expected[strings.ToLower(c.name)] {
			continue
		}
		add := "ALTER TABLE " + quoteIdent(tmp) + " ADD COLUMN " + quoteIdent(c.name)
		if strings.TrimSpace(c.typ) != "" {
			add += " " + c.typ
		}
		if c.dflt.Valid {
			add += " DEFAULT " + c.dflt.String
		}
		if _, err := conn.ExecContext(ctx, add); err != nil {
			return fmt.Errorf("sqlite: 重建表 %s 保留自定义列 %s 失败: %w", table, c.name, mapErr(err))
		}
	}
	colList := make([]string, len(phys))
	for i, c := range phys {
		colList[i] = quoteIdent(c.name)
	}
	joined := strings.Join(colList, ",")
	copyStmt := "INSERT INTO " + quoteIdent(tmp) + "(" + joined + ") SELECT " + joined + " FROM " + quoteIdent(table)
	if _, err := conn.ExecContext(ctx, copyStmt); err != nil {
		return fmt.Errorf("sqlite: 重建表 %s 复制数据失败（既有数据可能违反新约束）: %w", table, mapErr(err))
	}
	if _, err := conn.ExecContext(ctx, "DROP TABLE "+quoteIdent(table)); err != nil {
		return fmt.Errorf("sqlite: 重建表 %s 删除旧表失败: %w", table, mapErr(err))
	}
	if _, err := conn.ExecContext(ctx, "ALTER TABLE "+quoteIdent(tmp)+" RENAME TO "+quoteIdent(table)); err != nil {
		return fmt.Errorf("sqlite: 重建表 %s 改名失败: %w", table, mapErr(err))
	}
	// 恢复索引/触发器（DDL 中的表名在改名后重新指向新表）。
	for _, dep := range dependents {
		if _, err := conn.ExecContext(ctx, dep); err != nil {
			return fmt.Errorf("sqlite: 重建表 %s 恢复附属对象失败: %w", table, mapErr(err))
		}
	}
	return nil
}

// schemaVersionOf 读取当前已应用的 schema 版本（测试用）。
func schemaVersionOf(ctx context.Context, conn *sql.Conn) (int, error) {
	var v int
	err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&v)
	return v, mapErr(err)
}
