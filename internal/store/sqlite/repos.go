package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"cormorant/internal/domain"
)

// ---- TaskRepository ----

type taskRepo struct{ u *unit }

var (
	_ domain.TaskRepository         = taskRepo{}
	_ domain.ScanInputRepository    = inputRepo{}
	_ domain.FindingRepository      = findingRepo{}
	_ domain.EvidenceRepository     = evidenceRepo{}
	_ domain.FingerprintRepository  = fingerprintRepo{}
	_ domain.AssetRepository        = assetRepo{}
	_ domain.RelationshipRepository = relRepo{}
	_ domain.AuditEventRepository   = auditRepo{}
	_ domain.RegistryRepository     = registryRepo{}
	_ domain.TargetRepository       = targetRepo{}
)

// maxListRows 列表查询硬上限（C-19）：无 Limit 或 Limit 超上限时最多
// 载入 maxListRows 行，超过明确报错而非静默截断/无界载入明文。
const maxListRows = 1_000_000

// maxFilterItems IN 过滤列表上限（防超 SQLite 变量上限且双后端一致）。
const maxFilterItems = 1000

func listQueryLimit(limit int) (queryLimit int, capped bool) {
	if limit <= 0 || limit > maxListRows {
		return maxListRows + 1, true
	}
	return limit, false
}

func checkCapped(capped bool, n int) error {
	if capped && n > maxListRows {
		return fmt.Errorf("%w（上限 %d 行）", ErrTooManyRows, maxListRows)
	}
	return nil
}

func checkFilterLen(name string, n int) error {
	if n > maxFilterItems {
		return fmt.Errorf("%w: %s 过滤项 %d 超过上限 %d", domain.ErrInvalidArgument, name, n, maxFilterItems)
	}
	return nil
}

func validateUTF8Strings(ss []string) error {
	for _, v := range ss {
		if !utf8.ValidString(v) {
			return fmt.Errorf("%w: 字符串含无效 UTF-8", domain.ErrInvalidArgument)
		}
	}
	return nil
}

func validateUTF8Map(m map[string]string) error {
	for k, v := range m {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("%w: 字符串含无效 UTF-8", domain.ErrInvalidArgument)
		}
	}
	return nil
}

func encodeWarnings(ws []string) (string, error) {
	if len(ws) == 0 {
		return "", nil
	}
	if err := validateUTF8Strings(ws); err != nil {
		return "", err
	}
	b, err := json.Marshal(ws)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// decodeWarnings 损坏 JSON 明确报错，不静默丢弃后被 Save 覆盖（C-13）。
func decodeWarnings(raw sql.NullString) ([]string, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw.String), &out); err != nil {
		return nil, fmt.Errorf("sqlite: warnings_json 损坏: %w", err)
	}
	return out, nil
}

func (r taskRepo) Create(ctx context.Context, t *domain.ScanTask) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if t == nil {
		return fmt.Errorf("%w: task 必填", domain.ErrInvalidArgument)
	}
	rec := t.Record()
	if _, err := domain.ScanTaskFromRecord(rec); err != nil {
		return err
	}
	warningsJSON, err := encodeWarnings(rec.Warnings)
	if err != nil {
		return err
	}
	target := rec.Target
	if target == "" {
		target = "unassigned"
	}
	return r.u.exec(`
		INSERT INTO scan_tasks(
			id,name,status,input_type,input_path,created_at,started_at,finished_at,
			total_files,scanned_files,total_raw_hits,total_findings,
			engine_version,rule_set_version,config_snapshot,fail_reason,warnings_json,schema_version,
			target,session_id
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		string(rec.ID), nullStr(rec.Name), string(rec.Status), string(rec.InputType), nullStr(rec.InputPath),
		formatTime(rec.CreatedAt), formatTimePtr(rec.StartedAt), formatTimePtr(rec.FinishedAt),
		rec.TotalFiles, rec.ScannedFiles, rec.TotalRawHits, rec.TotalFindings,
		rec.EngineVersion, rec.RuleSetVersion, nullStr(rec.ConfigSnapshot), nullStr(rec.FailReason),
		nullStr(warningsJSON), rec.SchemaVersion, target, nullStr(rec.SessionID),
	)
}

func (r taskRepo) Get(ctx context.Context, id domain.TaskID) (*domain.ScanTask, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return r.get(id)
}

func (r taskRepo) get(id domain.TaskID) (*domain.ScanTask, error) {
	row := r.u.queryRow(`
		SELECT id,name,status,input_type,input_path,created_at,started_at,finished_at,
		       total_files,scanned_files,total_raw_hits,total_findings,
		       engine_version,rule_set_version,config_snapshot,fail_reason,warnings_json,schema_version,
		       COALESCE(target,'unassigned'),COALESCE(session_id,'')
		FROM scan_tasks WHERE id=?`, string(id))
	rec, err := scanTask(row)
	if err != nil {
		return nil, err
	}
	return domain.ScanTaskFromLegacyRecord(rec)
}

func scanTask(row *sql.Row) (domain.ScanTaskRecord, error) {
	var (
		rec                                               domain.ScanTaskRecord
		id, status, inputType, engineVer, ruleVer         string
		name, inputPath, configSnap, failReason, warnsRaw sql.NullString
		created, started, finished                        sql.NullString
		totalFiles, scanned, rawHits, findings, schemaVer int
		target, sessionID                                 string
	)
	err := row.Scan(&id, &name, &status, &inputType, &inputPath, &created, &started, &finished,
		&totalFiles, &scanned, &rawHits, &findings,
		&engineVer, &ruleVer, &configSnap, &failReason, &warnsRaw, &schemaVer, &target, &sessionID)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	ct, err := parseTime(created.String)
	if err != nil {
		return rec, err
	}
	st, err := scanTimePtr(started)
	if err != nil {
		return rec, err
	}
	ft, err := scanTimePtr(finished)
	if err != nil {
		return rec, err
	}
	warnings, err := decodeWarnings(warnsRaw)
	if err != nil {
		return rec, err
	}
	rec = domain.ScanTaskRecord{
		ID: domain.TaskID(id), Name: strOrEmpty(name), Status: domain.TaskStatus(status),
		InputType: domain.InputType(inputType), InputPath: strOrEmpty(inputPath),
		CreatedAt: ct, StartedAt: st, FinishedAt: ft,
		TotalFiles: totalFiles, ScannedFiles: scanned, TotalRawHits: rawHits, TotalFindings: findings,
		EngineVersion: engineVer, RuleSetVersion: ruleVer,
		ConfigSnapshot: strOrEmpty(configSnap), FailReason: strOrEmpty(failReason),
		Warnings:      warnings,
		SchemaVersion: schemaVer,
		Target:        target, SessionID: sessionID,
	}
	return rec, nil
}

func (r taskRepo) List(ctx context.Context, f domain.TaskFilter) ([]*domain.ScanTask, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("statuses", len(f.Statuses)); err != nil {
		return nil, err
	}
	q := `SELECT id,name,status,input_type,input_path,created_at,started_at,finished_at,
	       total_files,scanned_files,total_raw_hits,total_findings,
	       engine_version,rule_set_version,config_snapshot,fail_reason,warnings_json,schema_version,
	       COALESCE(target,'unassigned'),COALESCE(session_id,'')
	       FROM scan_tasks`
	var args []any
	var conds []string
	if len(f.Statuses) > 0 {
		ph := make([]string, len(f.Statuses))
		for i, s := range f.Statuses {
			ph[i] = "?"
			args = append(args, string(s))
		}
		conds = append(conds, `status IN (`+strings.Join(ph, ",")+`)`)
	}
	if f.Target != "" {
		conds = append(conds, `COALESCE(target,'unassigned')=?`)
		args = append(args, f.Target)
	}
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY created_at DESC, id DESC`
	queryLimit, capped := listQueryLimit(f.Limit)
	q += fmt.Sprintf(` LIMIT %d`, queryLimit)
	rows, err := r.u.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.ScanTask
	for rows.Next() {
		rec, err := scanTaskRows(rows)
		if err != nil {
			return nil, err
		}
		t, err := domain.ScanTaskFromLegacyRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(capped, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

func scanTaskRows(rows *sql.Rows) (domain.ScanTaskRecord, error) {
	var (
		rec                                               domain.ScanTaskRecord
		id, status, inputType, engineVer, ruleVer         string
		name, inputPath, configSnap, failReason, warnsRaw sql.NullString
		created, started, finished                        sql.NullString
		totalFiles, scanned, rawHits, findings, schemaVer int
		target, sessionID                                 string
	)
	err := rows.Scan(&id, &name, &status, &inputType, &inputPath, &created, &started, &finished,
		&totalFiles, &scanned, &rawHits, &findings,
		&engineVer, &ruleVer, &configSnap, &failReason, &warnsRaw, &schemaVer, &target, &sessionID)
	if err != nil {
		return rec, mapErr(err)
	}
	ct, err := parseTime(created.String)
	if err != nil {
		return rec, err
	}
	st, err := scanTimePtr(started)
	if err != nil {
		return rec, err
	}
	ft, err := scanTimePtr(finished)
	if err != nil {
		return rec, err
	}
	warnings, err := decodeWarnings(warnsRaw)
	if err != nil {
		return domain.ScanTaskRecord{}, err
	}
	return domain.ScanTaskRecord{
		ID: domain.TaskID(id), Name: strOrEmpty(name), Status: domain.TaskStatus(status),
		InputType: domain.InputType(inputType), InputPath: strOrEmpty(inputPath),
		CreatedAt: ct, StartedAt: st, FinishedAt: ft,
		TotalFiles: totalFiles, ScannedFiles: scanned, TotalRawHits: rawHits, TotalFindings: findings,
		EngineVersion: engineVer, RuleSetVersion: ruleVer,
		ConfigSnapshot: strOrEmpty(configSnap), FailReason: strOrEmpty(failReason),
		Warnings:      warnings,
		SchemaVersion: schemaVer,
		Target:        target, SessionID: sessionID,
	}, nil
}

func (r taskRepo) Save(ctx context.Context, t *domain.ScanTask) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if t == nil {
		return fmt.Errorf("%w: task 必填", domain.ErrInvalidArgument)
	}
	rec := t.Record()
	if _, err := domain.ScanTaskFromRecord(rec); err != nil {
		return err
	}
	warningsJSON, err := encodeWarnings(rec.Warnings)
	if err != nil {
		return err
	}
	res, err := r.u.conn.ExecContext(r.u.effectiveCtx(), `
		UPDATE scan_tasks SET
			name=?,status=?,input_type=?,input_path=?,created_at=?,started_at=?,finished_at=?,
			total_files=?,scanned_files=?,total_raw_hits=?,total_findings=?,
			engine_version=?,rule_set_version=?,config_snapshot=?,fail_reason=?,warnings_json=?,schema_version=?
		WHERE id=?`,
		nullStr(rec.Name), string(rec.Status), string(rec.InputType), nullStr(rec.InputPath),
		formatTime(rec.CreatedAt), formatTimePtr(rec.StartedAt), formatTimePtr(rec.FinishedAt),
		rec.TotalFiles, rec.ScannedFiles, rec.TotalRawHits, rec.TotalFindings,
		rec.EngineVersion, rec.RuleSetVersion, nullStr(rec.ConfigSnapshot), nullStr(rec.FailReason),
		nullStr(warningsJSON), rec.SchemaVersion, string(rec.ID),
	)
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r taskRepo) Delete(ctx context.Context, id domain.TaskID) error {
	return deleteTask(r.u, ctx, id)
}

// RetargetUnassigned 认领暂存任务：只动 unassigned 行，已归属任务不动。
func (r taskRepo) RetargetUnassigned(ctx context.Context, target string) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if target == "" || target == "unassigned" {
		return 0, fmt.Errorf("%w: target 必填且不能为 unassigned", domain.ErrInvalidArgument)
	}
	res, err := r.u.conn.ExecContext(r.u.effectiveCtx(),
		`UPDATE scan_tasks SET target=? WHERE COALESCE(target,'unassigned')='unassigned'`, target)
	if err != nil {
		return 0, mapErr(err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ---- TargetRepository ----

type targetRepo struct{ u *unit }

func (r targetRepo) Upsert(ctx context.Context, rec domain.TargetRecord) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if rec.Name == "" {
		return fmt.Errorf("%w: target name 必填", domain.ErrInvalidArgument)
	}
	at := rec.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	return r.u.exec(`INSERT INTO targets(name,note,updated_at) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET note=excluded.note, updated_at=excluded.updated_at`,
		rec.Name, nullStr(rec.Note), formatTime(at))
}

func (r targetRepo) Get(ctx context.Context, name string) (*domain.TargetRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var note sql.NullString
	var updated string
	err = r.u.queryRow(`SELECT note,updated_at FROM targets WHERE name=?`, name).Scan(&note, &updated)
	if err == sql.ErrNoRows {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, mapErr(err)
	}
	at, _ := parseTime(updated)
	return &domain.TargetRecord{Name: name, Note: strOrEmpty(note), UpdatedAt: at}, nil
}

func (r targetRepo) List(ctx context.Context) ([]domain.TargetRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rows, err := r.u.query(`SELECT name,note,updated_at FROM targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.TargetRecord
	for rows.Next() {
		var name, updated string
		var note sql.NullString
		if err := rows.Scan(&name, &note, &updated); err != nil {
			return nil, mapErr(err)
		}
		at, _ := parseTime(updated)
		out = append(out, domain.TargetRecord{Name: name, Note: strOrEmpty(note), UpdatedAt: at})
	}
	return out, rows.Err()
}

// ---- ScanInputRepository ----

type inputRepo struct{ u *unit }

func (r inputRepo) Create(ctx context.Context, in *domain.ScanInput) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if in == nil {
		return fmt.Errorf("%w: input 必填", domain.ErrInvalidArgument)
	}
	rec := in.Record()
	if _, err := domain.ScanInputFromRecord(rec); err != nil {
		return err
	}
	// 归属校验（FK 也会拦，这里给出与 memory 一致的错误语义）。
	if err := r.u.mustTask(rec.TaskID); err != nil {
		return err
	}
	return r.u.exec(`
		INSERT INTO scan_inputs(id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index)
		VALUES(?,?,?,?,?,?,?,?)`,
		string(rec.ID), string(rec.TaskID), rec.Path, rec.SHA256,
		int64PtrOrNil(rec.SizeBytes), nullStr(string(rec.Encoding)), nullStr(string(rec.ChunkKind)),
		intPtrOrNil(rec.EntryIndex),
	)
}

func (r inputRepo) Get(ctx context.Context, id domain.InputID) (*domain.ScanInput, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(id)
	if err != nil {
		return nil, err
	}
	return domain.ScanInputFromLegacyRecord(rec)
}

func (r inputRepo) get(id domain.InputID) (domain.ScanInputRecord, error) {
	var (
		rec         domain.ScanInputRecord
		iid, tid    string
		path, sha   string
		size, entry sql.NullInt64
		encoding    sql.NullString
		chunk       sql.NullString
	)
	err := r.u.queryRow(`
		SELECT id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index
		FROM scan_inputs WHERE id=?`, string(id)).
		Scan(&iid, &tid, &path, &sha, &size, &encoding, &chunk, &entry)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	return domain.ScanInputRecord{
		ID: domain.InputID(iid), TaskID: domain.TaskID(tid), Path: path, SHA256: sha,
		SizeBytes: toInt64Ptr(size), Encoding: domain.InputEncoding(strOrEmpty(encoding)),
		ChunkKind: domain.ChunkKind(strOrEmpty(chunk)), EntryIndex: toIntPtr(entry),
	}, nil
}

func (r inputRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.ScanInput, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rows, err := r.u.query(`
		SELECT id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index
		FROM scan_inputs WHERE task_id=? ORDER BY id LIMIT `+strconv.Itoa(maxListRows+1), string(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.ScanInput
	for rows.Next() {
		var (
			rec         domain.ScanInputRecord
			iid, tid    string
			path, sha   string
			size, entry sql.NullInt64
			encoding    sql.NullString
			chunk       sql.NullString
		)
		if err := rows.Scan(&iid, &tid, &path, &sha, &size, &encoding, &chunk, &entry); err != nil {
			return nil, mapErr(err)
		}
		rec = domain.ScanInputRecord{
			ID: domain.InputID(iid), TaskID: domain.TaskID(tid), Path: path, SHA256: sha,
			SizeBytes: toInt64Ptr(size), Encoding: domain.InputEncoding(strOrEmpty(encoding)),
			ChunkKind: domain.ChunkKind(strOrEmpty(chunk)), EntryIndex: toIntPtr(entry),
		}
		e, err := domain.ScanInputFromLegacyRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(true, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- FindingRepository ----

type findingRepo struct{ u *unit }

func (r findingRepo) Create(ctx context.Context, f *domain.Finding) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if f == nil {
		return fmt.Errorf("%w: finding 必填", domain.ErrInvalidArgument)
	}
	rec := f.Record()
	if _, err := domain.FindingFromRecord(rec); err != nil {
		return err
	}
	// Raw-First：rec.Value 原样写入兼容物理列 value_masked，不做任何脱敏。
	// F1 对齐：task + fingerprint 存在性（FK 兜底，语义与 memory 一致）。
	if err := r.u.mustTask(rec.TaskID); err != nil {
		return err
	}
	if err := r.u.mustFingerprint(rec.FingerprintID); err != nil {
		return err
	}
	metaJSON, err := marshalMeta(rec.Meta)
	if err != nil {
		return err
	}
	return r.u.exec(`
		INSERT INTO findings(
			id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,
			validation_status,exposure_context,status,value_masked,value_enc,meta_json,
			placeholder,tentative,hit_count,locations_truncated,found_at,created_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		string(rec.ID), string(rec.TaskID), string(rec.FingerprintID), rec.RuleID,
		nullStr(rec.Category), string(rec.Tier), rec.MatchConfidence, string(rec.Severity),
		string(rec.ValidationStatus), nullStr(string(rec.ExposureContext)), string(rec.Status),
		rec.Value, rec.ValueEnc, metaJSON,
		boolToInt(rec.Placeholder), boolToInt(rec.Tentative),
		rec.HitCount, boolToInt(rec.LocationsTruncated),
		formatTime(rec.FoundAt), formatTime(rec.CreatedAt),
	)
}

func (r findingRepo) Get(ctx context.Context, id domain.FindingID) (*domain.Finding, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(id)
	if err != nil {
		return nil, err
	}
	return domain.FindingFromLegacyRecord(rec)
}

const findingCols = `id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,
	validation_status,exposure_context,status,value_masked,value_enc,meta_json,
	placeholder,tentative,hit_count,locations_truncated,found_at,created_at`

func (r findingRepo) get(id domain.FindingID) (domain.FindingRecord, error) {
	row := r.u.queryRow(`SELECT `+findingCols+` FROM findings WHERE id=?`, string(id))
	return scanFinding(row)
}

func scanFinding(row *sql.Row) (domain.FindingRecord, error) {
	var (
		rec                                                domain.FindingRecord
		id, taskID, fpID, ruleID, tier, sev, vstat, status string
		category, exposure                                 sql.NullString
		conf                                               int
		value                                              string
		valueEnc                                           []byte
		metaJSON                                           sql.NullString
		placeholder, tentative                             int
		foundAt, createdAt                                 string
	)
	var hitCount, locTrunc int
	err := row.Scan(&id, &taskID, &fpID, &ruleID, &category, &tier, &conf, &sev,
		&vstat, &exposure, &status, &value, &valueEnc, &metaJSON,
		&placeholder, &tentative, &hitCount, &locTrunc, &foundAt, &createdAt)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	return buildFindingRecord(id, taskID, fpID, ruleID, category, tier, conf, sev,
		vstat, exposure, status, value, valueEnc, metaJSON, placeholder, tentative, hitCount, locTrunc, foundAt, createdAt)
}

func buildFindingRecord(id, taskID, fpID, ruleID string, category sql.NullString, tier string, conf int,
	sev, vstat string, exposure sql.NullString, status, value string, valueEnc []byte,
	metaJSON sql.NullString, placeholder, tentative, hitCount, locTrunc int, foundAt, createdAt string) (domain.FindingRecord, error) {
	fa, err := parseTime(foundAt)
	if err != nil {
		return domain.FindingRecord{}, err
	}
	ca, err := parseTime(createdAt)
	if err != nil {
		return domain.FindingRecord{}, err
	}
	meta, err := unmarshalMeta(metaJSON)
	if err != nil {
		return domain.FindingRecord{}, err
	}
	return domain.FindingRecord{
		ID: domain.FindingID(id), TaskID: domain.TaskID(taskID),
		FingerprintID: domain.FingerprintValue(fpID), RuleID: ruleID,
		Category: strOrEmpty(category), Tier: domain.Tier(tier), MatchConfidence: conf,
		Severity: domain.Severity(sev), ValidationStatus: domain.ValidationStatus(vstat),
		ExposureContext: domain.ExposureContext(strOrEmpty(exposure)),
		Status:          domain.FindingStatus(status),
		Value:           value, ValueEnc: valueEnc, Meta: meta,
		Placeholder: intToBool(placeholder), Tentative: intToBool(tentative),
		HitCount: hitCount, LocationsTruncated: intToBool(locTrunc),
		FoundAt: fa, CreatedAt: ca,
	}, nil
}

func (r findingRepo) List(ctx context.Context, f domain.FindingFilter) ([]*domain.Finding, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for name, n := range map[string]int{
		"rule_ids": len(f.RuleIDs), "tiers": len(f.Tiers),
		"severities": len(f.Severities), "statuses": len(f.Statuses),
		"verdicts": len(f.Verdicts), "report_statuses": len(f.ReportStatuses),
	} {
		if err := checkFilterLen(name, n); err != nil {
			return nil, err
		}
	}
	if len(f.Verdicts) > 0 || len(f.ReportStatuses) > 0 {
		// 只读旧库无注册表：双状态过滤无命中，不报错。
		ok, err := registryRepo{r.u}.registryTableExists()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
	}
	q := `SELECT ` + findingCols + ` FROM findings WHERE 1=1`
	var args []any
	if f.TaskID != "" {
		q += ` AND task_id=?`
		args = append(args, string(f.TaskID))
	}
	if f.Target != "" {
		q += ` AND EXISTS (SELECT 1 FROM scan_tasks st WHERE st.id=findings.task_id AND COALESCE(st.target,'unassigned')=?)`
		args = append(args, f.Target)
	}
	if len(f.RuleIDs) > 0 {
		ph := make([]string, len(f.RuleIDs))
		for i, s := range f.RuleIDs {
			ph[i] = "?"
			args = append(args, s)
		}
		q += ` AND rule_id IN (` + strings.Join(ph, ",") + `)`
	}
	if len(f.Tiers) > 0 {
		ph := make([]string, len(f.Tiers))
		for i, s := range f.Tiers {
			ph[i] = "?"
			args = append(args, string(s))
		}
		q += ` AND tier IN (` + strings.Join(ph, ",") + `)`
	}
	if len(f.Severities) > 0 {
		ph := make([]string, len(f.Severities))
		for i, s := range f.Severities {
			ph[i] = "?"
			args = append(args, string(s))
		}
		q += ` AND severity IN (` + strings.Join(ph, ",") + `)`
	}
	if len(f.Statuses) > 0 {
		ph := make([]string, len(f.Statuses))
		for i, s := range f.Statuses {
			ph[i] = "?"
			args = append(args, string(s))
		}
		q += ` AND status IN (` + strings.Join(ph, ",") + `)`
	}
	if f.MinConfidence > 0 {
		q += ` AND match_confidence >= ?`
		args = append(args, f.MinConfidence)
	}
	if len(f.Verdicts) > 0 || len(f.ReportStatuses) > 0 {
		// 双状态在注册表：任一关联键命中即保留（生效真实性人优先）。
		sub := ` AND EXISTS (SELECT 1 FROM finding_dedup_links l
			JOIN finding_registry g ON g.dedup_key=l.dedup_key
			WHERE l.finding_id=findings.id`
		if len(f.Verdicts) > 0 {
			ph := make([]string, len(f.Verdicts))
			for i, v := range f.Verdicts {
				ph[i] = "?"
				args = append(args, string(v))
			}
			sub += ` AND COALESCE(NULLIF(g.human_verdict,''), g.ai_verdict) IN (` + strings.Join(ph, ",") + `)`
		}
		if len(f.ReportStatuses) > 0 {
			ph := make([]string, len(f.ReportStatuses))
			for i, s := range f.ReportStatuses {
				ph[i] = "?"
				args = append(args, string(s))
			}
			sub += ` AND g.report_status IN (` + strings.Join(ph, ",") + `)`
		}
		q += sub + `)`
	}
	q += ` ORDER BY found_at ASC, id ASC`
	queryLimit, capped := listQueryLimit(f.Limit)
	q += fmt.Sprintf(` LIMIT %d`, queryLimit)
	rows, err := r.u.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Finding
	for rows.Next() {
		rec, err := scanFindingRow(rows)
		if err != nil {
			return nil, err
		}
		e, err := domain.FindingFromLegacyRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(capped, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

func scanFindingRow(rows *sql.Rows) (domain.FindingRecord, error) {
	var (
		id, taskID, fpID, ruleID, tier, sev, vstat, status string
		category, exposure                                 sql.NullString
		conf                                               int
		value                                              string
		valueEnc                                           []byte
		metaJSON                                           sql.NullString
		placeholder, tentative                             int
		foundAt, createdAt                                 string
	)
	var hitCount, locTrunc int
	err := rows.Scan(&id, &taskID, &fpID, &ruleID, &category, &tier, &conf, &sev,
		&vstat, &exposure, &status, &value, &valueEnc, &metaJSON,
		&placeholder, &tentative, &hitCount, &locTrunc, &foundAt, &createdAt)
	if err != nil {
		return domain.FindingRecord{}, mapErr(err)
	}
	return buildFindingRecord(id, taskID, fpID, ruleID, category, tier, conf, sev,
		vstat, exposure, status, value, valueEnc, metaJSON, placeholder, tentative, hitCount, locTrunc, foundAt, createdAt)
}

func (r findingRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.Finding, error) {
	return r.List(ctx, domain.FindingFilter{TaskID: taskID})
}

func (r findingRepo) UpdateStatus(ctx context.Context, id domain.FindingID, status domain.FindingStatus) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// 唯一允许的更新：人工处置状态。检测字段冻结。
	f, err := r.get(id)
	if err != nil {
		return err
	}
	// 经领域对象做合法流转校验（同态空转拒绝等）。
	entity, err := domain.FindingFromLegacyRecord(f)
	if err != nil {
		return err
	}
	if err := entity.SetStatus(status); err != nil {
		return err
	}
	res, err := r.u.conn.ExecContext(r.u.effectiveCtx(), `UPDATE findings SET status=? WHERE id=?`, string(status), string(id))
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ---- EvidenceRepository ----

type evidenceRepo struct{ u *unit }

func (r evidenceRepo) Create(ctx context.Context, e *domain.Evidence) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if e == nil {
		return fmt.Errorf("%w: evidence 必填", domain.ErrInvalidArgument)
	}
	rec := e.Record()
	if _, err := domain.EvidenceFromRecord(rec); err != nil {
		return err
	}
	// Raw-First：ReqURL 与 Context 原样写入，不做二次脱敏。
	// 归属：finding 存在且 task 一致（与 memory 一致）。
	var fid, ftid string
	err = r.u.queryRow(`SELECT id, task_id FROM findings WHERE id=?`, string(rec.FindingID)).Scan(&fid, &ftid)
	if err == sql.ErrNoRows {
		return fmt.Errorf("%w: 所属 finding %s 不存在", domain.ErrOwnershipMismatch, rec.FindingID)
	}
	if err != nil {
		return mapErr(err)
	}
	if domain.TaskID(ftid) != rec.TaskID {
		return fmt.Errorf("%w: evidence.task_id 与 finding.task_id 不一致", domain.ErrOwnershipMismatch)
	}
	// input_id 非空时必须存在且属于同一任务（C-12 双后端一致）。
	if rec.InputID != "" {
		var itid string
		err = r.u.queryRow(`SELECT task_id FROM scan_inputs WHERE id=?`, string(rec.InputID)).Scan(&itid)
		if err == sql.ErrNoRows {
			return fmt.Errorf("%w: 所属 input %s 不存在", domain.ErrOwnershipMismatch, rec.InputID)
		}
		if err != nil {
			return mapErr(err)
		}
		if domain.TaskID(itid) != rec.TaskID {
			return fmt.Errorf("%w: evidence.input_id 属于其他任务", domain.ErrOwnershipMismatch)
		}
	}
	return r.u.exec(`
		INSERT INTO evidence(
			id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,
			resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		string(rec.ID), string(rec.FindingID), string(rec.TaskID), nullStr(string(rec.InputID)),
		nullStr(rec.SourceSHA256), intPtrOrNil(rec.EntryIndex), nullStr(rec.ReqMethod), nullStr(rec.ReqURL),
		rec.RespStatus, nullStr(rec.MimeType), nullStr(string(rec.Part)), nullStr(rec.JSONPath),
		rec.Line, rec.Column, int64PtrOrNil(rec.ByteOffset), nullStr(rec.Context),
		nullStr(rec.RuleID), formatTime(rec.FoundAt),
	)
}

func (r evidenceRepo) Get(ctx context.Context, id domain.EvidenceID) (*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(id)
	if err != nil {
		return nil, err
	}
	return domain.EvidenceFromRecord(rec)
}

const evidenceCols = `id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,
	resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at`

func (r evidenceRepo) get(id domain.EvidenceID) (domain.EvidenceRecord, error) {
	row := r.u.queryRow(`SELECT `+evidenceCols+` FROM evidence WHERE id=?`, string(id))
	return scanEvidence(row)
}

func scanEvidence(row *sql.Row) (domain.EvidenceRecord, error) {
	var (
		id, findingID, taskID, foundAt                                               string
		inputID, sourceSHA, reqMethod, reqURL, mime, part, jsonPath, ctxText, ruleID sql.NullString
		entry, respStatus, line, col                                                 sql.NullInt64
		byteOff                                                                      sql.NullInt64
	)
	err := row.Scan(&id, &findingID, &taskID, &inputID, &sourceSHA, &entry, &reqMethod, &reqURL,
		&respStatus, &mime, &part, &jsonPath, &line, &col, &byteOff, &ctxText, &ruleID, &foundAt)
	if err == sql.ErrNoRows {
		return domain.EvidenceRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.EvidenceRecord{}, mapErr(err)
	}
	return buildEvidence(id, findingID, taskID, inputID, sourceSHA, reqMethod, reqURL, mime, part, jsonPath, ctxText, ruleID,
		entry, respStatus, line, col, byteOff, foundAt)
}

func buildEvidence(id, findingID, taskID string, inputID, sourceSHA, reqMethod, reqURL, mime, part, jsonPath, ctxText, ruleID sql.NullString,
	entry, respStatus, line, col, byteOff sql.NullInt64, foundAt string) (domain.EvidenceRecord, error) {
	fa, err := parseTime(foundAt)
	if err != nil {
		return domain.EvidenceRecord{}, err
	}
	return domain.EvidenceRecord{
		ID: domain.EvidenceID(id), FindingID: domain.FindingID(findingID), TaskID: domain.TaskID(taskID),
		InputID: domain.InputID(strOrEmpty(inputID)), SourceSHA256: strOrEmpty(sourceSHA),
		EntryIndex: toIntPtr(entry), ReqMethod: strOrEmpty(reqMethod), ReqURL: strOrEmpty(reqURL),
		RespStatus: int(respStatus.Int64), MimeType: strOrEmpty(mime),
		Part: domain.EvidencePart(strOrEmpty(part)), JSONPath: strOrEmpty(jsonPath),
		Line: int(line.Int64), Column: int(col.Int64), ByteOffset: toInt64Ptr(byteOff),
		Context: strOrEmpty(ctxText), RuleID: strOrEmpty(ruleID), FoundAt: fa,
	}, nil
}

func (r evidenceRepo) ListByFinding(ctx context.Context, findingID domain.FindingID) ([]*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return r.listByFinding(findingID)
}

func (r evidenceRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return r.listByTask(taskID)
}

func (r evidenceRepo) listByFinding(findingID domain.FindingID) ([]*domain.Evidence, error) {
	return r.listByQuery(`SELECT `+evidenceCols+` FROM evidence WHERE finding_id=? ORDER BY id LIMIT `+strconv.Itoa(maxListRows+1), string(findingID))
}

func (r evidenceRepo) listByTask(taskID domain.TaskID) ([]*domain.Evidence, error) {
	return r.listByQuery(`SELECT `+evidenceCols+` FROM evidence WHERE task_id=? ORDER BY id LIMIT `+strconv.Itoa(maxListRows+1), string(taskID))
}

func (r evidenceRepo) listByQuery(query string, arg string) ([]*domain.Evidence, error) {
	rows, err := r.u.query(query, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Evidence
	for rows.Next() {
		var (
			id, findingID, taskID, foundAt                                               string
			inputID, sourceSHA, reqMethod, reqURL, mime, part, jsonPath, ctxText, ruleID sql.NullString
			entry, respStatus, line, col, byteOff                                        sql.NullInt64
		)
		if err := rows.Scan(&id, &findingID, &taskID, &inputID, &sourceSHA, &entry, &reqMethod, &reqURL,
			&respStatus, &mime, &part, &jsonPath, &line, &col, &byteOff, &ctxText, &ruleID, &foundAt); err != nil {
			return nil, mapErr(err)
		}
		rec, err := buildEvidence(id, findingID, taskID, inputID, sourceSHA, reqMethod, reqURL, mime, part, jsonPath, ctxText, ruleID,
			entry, respStatus, line, col, byteOff, foundAt)
		if err != nil {
			return nil, err
		}
		e, err := domain.EvidenceFromRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(true, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- FingerprintRepository ----

type fingerprintRepo struct{ u *unit }

func (r fingerprintRepo) Get(ctx context.Context, value domain.FingerprintValue) (*domain.Fingerprint, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(value)
	if err != nil {
		return nil, err
	}
	return domain.FingerprintFromRecord(rec)
}

func (r fingerprintRepo) get(value domain.FingerprintValue) (domain.FingerprintRecord, error) {
	var (
		rec                 domain.FingerprintRecord
		fp, ruleID          string
		norm, hits          int
		firstSeen, lastSeen string
		firstTask, lastTask sql.NullString
	)
	err := r.u.queryRow(`
		SELECT fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id
		FROM fingerprints WHERE fingerprint=?`, string(value)).
		Scan(&fp, &ruleID, &norm, &firstSeen, &lastSeen, &hits, &firstTask, &lastTask)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	fs, err := parseTime(firstSeen)
	if err != nil {
		return rec, err
	}
	ls, err := parseTime(lastSeen)
	if err != nil {
		return rec, err
	}
	return domain.FingerprintRecord{
		Value: domain.FingerprintValue(fp), RuleID: ruleID, NormVersion: norm,
		FirstSeen: fs, LastSeen: ls, TotalHits: hits,
		FirstTaskID: domain.TaskID(strOrEmpty(firstTask)), LastTaskID: domain.TaskID(strOrEmpty(lastTask)),
	}, nil
}

func (r fingerprintRepo) Upsert(ctx context.Context, f *domain.Fingerprint) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if f == nil {
		return fmt.Errorf("%w: fingerprint 必填", domain.ErrInvalidArgument)
	}
	rec := f.Record()
	if _, err := domain.FingerprintFromRecord(rec); err != nil {
		return err
	}
	bound, err := r.u.metaGet(metaFingerprintKeyID)
	if err != nil {
		return err
	}
	existing, err := r.get(rec.Value)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return r.u.exec(`
			INSERT INTO fingerprints(fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id,key_id)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			string(rec.Value), rec.RuleID, rec.NormVersion,
			formatTime(rec.FirstSeen), formatTime(rec.LastSeen), rec.TotalHits,
			nullStr(string(rec.FirstTaskID)), nullStr(string(rec.LastTaskID)), nullStr(bound),
		)
	case err != nil:
		return err
	}
	// 碰撞保护：同指纹值不同 rule_id 拒绝覆盖合并（C-15）。
	if existing.RuleID != rec.RuleID {
		return fmt.Errorf("%w: %s 已属 rule %s，拒绝以 rule %s 覆盖",
			ErrFingerprintCollision, rec.Value, existing.RuleID, rec.RuleID)
	}
	// 单调合并（C-23）：first_seen 取早、last_seen 取晚、total_hits 取大
	// （service 流程为 Get+RecordHit+Upsert，传入值已含累计，不得相加双计；
	// 也不得回退历史统计）。key_id 保留既有，空时补当前绑定。
	merged := existing
	if rec.FirstSeen.Before(existing.FirstSeen) {
		merged.FirstSeen = rec.FirstSeen
		merged.FirstTaskID = rec.FirstTaskID
	}
	if rec.LastSeen.After(existing.LastSeen) {
		merged.LastSeen = rec.LastSeen
		merged.LastTaskID = rec.LastTaskID
	}
	if rec.TotalHits > existing.TotalHits {
		merged.TotalHits = rec.TotalHits
	}
	if rec.NormVersion > existing.NormVersion {
		merged.NormVersion = rec.NormVersion
	}
	return r.u.exec(`
		UPDATE fingerprints SET norm_version=?, first_seen=?, last_seen=?, total_hits=?,
			first_task_id=?, last_task_id=?,
			key_id=CASE WHEN key_id IS NULL OR key_id='' THEN ? ELSE key_id END
		WHERE fingerprint=?`,
		merged.NormVersion, formatTime(merged.FirstSeen), formatTime(merged.LastSeen),
		merged.TotalHits, nullStr(string(merged.FirstTaskID)),
		nullStr(string(merged.LastTaskID)), nullStr(bound), string(rec.Value),
	)
}

func (r fingerprintRepo) ClearTaskPointers(ctx context.Context, taskID domain.TaskID) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := r.u.exec(`UPDATE fingerprints SET first_task_id=NULL WHERE first_task_id=?`, string(taskID)); err != nil {
		return err
	}
	return r.u.exec(`UPDATE fingerprints SET last_task_id=NULL WHERE last_task_id=?`, string(taskID))
}

// ---- AssetRepository ----

type assetRepo struct{ u *unit }

func (r assetRepo) Create(ctx context.Context, a *domain.Asset) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if a == nil {
		return fmt.Errorf("%w: asset 必填", domain.ErrInvalidArgument)
	}
	rec := a.Record()
	if _, err := domain.AssetFromRecord(rec); err != nil {
		return err
	}
	// fingerprint_id 可空；非空时必须存在（C-12 双后端一致，防悬空引用）。
	if rec.FingerprintID != "" {
		if err := r.u.mustFingerprint(rec.FingerprintID); err != nil {
			return err
		}
	}
	return r.u.exec(`
		INSERT INTO assets(id,asset_type,normalized_identifier,fingerprint_id,first_seen,last_seen,confidence)
		VALUES(?,?,?,?,?,?,?)`,
		string(rec.ID), string(rec.Type), rec.NormalizedIdentifier,
		nullStr(string(rec.FingerprintID)),
		formatTime(rec.FirstSeen), formatTime(rec.LastSeen), intPtrOrNil(rec.Confidence),
	)
}

func (r assetRepo) Get(ctx context.Context, id domain.AssetID) (*domain.Asset, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(id)
	if err != nil {
		return nil, err
	}
	return domain.AssetFromRecord(rec)
}

func (r assetRepo) get(id domain.AssetID) (domain.AssetRecord, error) {
	var (
		rec         domain.AssetRecord
		aid, atype  string
		ident       string
		fpID        sql.NullString
		first, last sql.NullString
		confidence  sql.NullInt64
	)
	err := r.u.queryRow(`
		SELECT id,asset_type,normalized_identifier,fingerprint_id,first_seen,last_seen,confidence
		FROM assets WHERE id=?`, string(id)).
		Scan(&aid, &atype, &ident, &fpID, &first, &last, &confidence)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	fs, err := scanTimePtr(first)
	if err != nil {
		return rec, err
	}
	ls, err := scanTimePtr(last)
	if err != nil {
		return rec, err
	}
	// Asset.FromRecord 要求 first/last 非零时才校验；此处从 DB 重建。
	// 用零值时间表示未设置会被 FromRecord 拒绝——构造时已保证 FirstSeen 必有。
	if fs == nil {
		zero := time.Time{}
		fs = &zero
	}
	if ls == nil {
		zero := time.Time{}
		ls = &zero
	}
	return domain.AssetRecord{
		ID: domain.AssetID(aid), Type: domain.AssetType(atype),
		NormalizedIdentifier: ident, FingerprintID: domain.FingerprintValue(strOrEmpty(fpID)),
		FirstSeen: *fs, LastSeen: *ls, Confidence: toIntPtr(confidence),
	}, nil
}

func (r assetRepo) List(ctx context.Context, f domain.AssetFilter) ([]*domain.Asset, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("types", len(f.Types)); err != nil {
		return nil, err
	}
	q := `SELECT id,asset_type,normalized_identifier,fingerprint_id,first_seen,last_seen,confidence FROM assets WHERE 1=1`
	var args []any
	if len(f.Types) > 0 {
		ph := make([]string, len(f.Types))
		for i, t := range f.Types {
			ph[i] = "?"
			args = append(args, string(t))
		}
		q += ` AND asset_type IN (` + strings.Join(ph, ",") + `)`
	}
	if f.FingerprintID != "" {
		q += ` AND fingerprint_id=?`
		args = append(args, string(f.FingerprintID))
	}
	q += ` ORDER BY id`
	queryLimit, capped := listQueryLimit(f.Limit)
	q += fmt.Sprintf(` LIMIT %d`, queryLimit)
	rows, err := r.u.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Asset
	for rows.Next() {
		var (
			aid, atype, ident string
			fpID              sql.NullString
			first, last       sql.NullString
			confidence        sql.NullInt64
		)
		if err := rows.Scan(&aid, &atype, &ident, &fpID, &first, &last, &confidence); err != nil {
			return nil, mapErr(err)
		}
		fs, err := scanTimePtr(first)
		if err != nil {
			return nil, err
		}
		ls, err := scanTimePtr(last)
		if err != nil {
			return nil, err
		}
		if fs == nil {
			zero := time.Time{}
			fs = &zero
		}
		if ls == nil {
			zero := time.Time{}
			ls = &zero
		}
		rec := domain.AssetRecord{
			ID: domain.AssetID(aid), Type: domain.AssetType(atype),
			NormalizedIdentifier: ident, FingerprintID: domain.FingerprintValue(strOrEmpty(fpID)),
			FirstSeen: *fs, LastSeen: *ls, Confidence: toIntPtr(confidence),
		}
		e, err := domain.AssetFromRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(capped, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- RelationshipRepository ----

type relRepo struct{ u *unit }

func (r relRepo) Create(ctx context.Context, rel *domain.Relationship) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if rel == nil {
		return fmt.Errorf("%w: relationship 必填", domain.ErrInvalidArgument)
	}
	rec := rel.Record()
	if _, err := domain.RelationshipFromRecord(rec); err != nil {
		return err
	}
	if rec.FromKind == rec.ToKind && rec.FromID == rec.ToID {
		return fmt.Errorf("%w: relationship 不得自环", domain.ErrInvalidArgument)
	}
	// 端点与 evidence 存在性（多态外键由应用层保证，B4）。
	if err := r.u.checkEndpoint(rec.FromKind, rec.FromID); err != nil {
		return err
	}
	if err := r.u.checkEndpoint(rec.ToKind, rec.ToID); err != nil {
		return err
	}
	var ev string
	err = r.u.queryRow(`SELECT id FROM evidence WHERE id=?`, string(rec.EvidenceRef)).Scan(&ev)
	if err == sql.ErrNoRows {
		return fmt.Errorf("%w: evidence_ref %s 不存在（无证据不建关系）", domain.ErrOwnershipMismatch, rec.EvidenceRef)
	}
	if err != nil {
		return mapErr(err)
	}
	return r.u.exec(`
		INSERT INTO relationships(id,from_kind,from_id,to_kind,to_id,rel,evidence_ref,confidence)
		VALUES(?,?,?,?,?,?,?,?)`,
		string(rec.ID), string(rec.FromKind), rec.FromID, string(rec.ToKind), rec.ToID,
		string(rec.Rel), string(rec.EvidenceRef), rec.Confidence,
	)
}

func (u *unit) checkEndpoint(kind domain.EntityKind, id string) error {
	switch kind {
	case domain.EntityTask:
		return u.mustTask(domain.TaskID(id))
	case domain.EntityFinding:
		var x string
		err := u.queryRow(`SELECT id FROM findings WHERE id=?`, id).Scan(&x)
		if err == sql.ErrNoRows {
			return fmt.Errorf("%w: 端点 finding %s 不存在", domain.ErrOwnershipMismatch, id)
		}
		return mapErr(err)
	case domain.EntityAsset:
		var x string
		err := u.queryRow(`SELECT id FROM assets WHERE id=?`, id).Scan(&x)
		if err == sql.ErrNoRows {
			return fmt.Errorf("%w: 端点 asset %s 不存在", domain.ErrOwnershipMismatch, id)
		}
		return mapErr(err)
	case domain.EntityFingerprint:
		return u.mustFingerprint(domain.FingerprintValue(id))
	default:
		return fmt.Errorf("%w: 未知端点种类 %q", domain.ErrInvalidArgument, kind)
	}
}

func (u *unit) mustTask(id domain.TaskID) error {
	var x string
	err := u.queryRow(`SELECT id FROM scan_tasks WHERE id=?`, string(id)).Scan(&x)
	if err == sql.ErrNoRows {
		return fmt.Errorf("%w: 所属任务 %s 不存在", domain.ErrOwnershipMismatch, id)
	}
	return mapErr(err)
}

func (u *unit) mustFingerprint(v domain.FingerprintValue) error {
	var x string
	err := u.queryRow(`SELECT fingerprint FROM fingerprints WHERE fingerprint=?`, string(v)).Scan(&x)
	if err == sql.ErrNoRows {
		return fmt.Errorf("%w: fingerprint %s 不存在", domain.ErrOwnershipMismatch, v)
	}
	return mapErr(err)
}

func (r relRepo) Get(ctx context.Context, id domain.RelationshipID) (*domain.Relationship, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := r.get(id)
	if err != nil {
		return nil, err
	}
	return domain.RelationshipFromRecord(rec)
}

func (r relRepo) get(id domain.RelationshipID) (domain.RelationshipRecord, error) {
	var (
		rec                                  domain.RelationshipRecord
		rid                                  string
		fromK, fromID, toK, toID, rel, evRef string
		conf                                 int
	)
	err := r.u.queryRow(`
		SELECT id,from_kind,from_id,to_kind,to_id,rel,evidence_ref,confidence
		FROM relationships WHERE id=?`, string(id)).
		Scan(&rid, &fromK, &fromID, &toK, &toID, &rel, &evRef, &conf)
	if err == sql.ErrNoRows {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	return domain.RelationshipRecord{
		ID:       domain.RelationshipID(rid),
		FromKind: domain.EntityKind(fromK), FromID: fromID,
		ToKind: domain.EntityKind(toK), ToID: toID,
		Rel: domain.RelType(rel), EvidenceRef: domain.EvidenceID(evRef), Confidence: conf,
	}, nil
}

func (r relRepo) ListByEntity(ctx context.Context, kind domain.EntityKind, id string) ([]*domain.Relationship, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rows, err := r.u.query(`
		SELECT id,from_kind,from_id,to_kind,to_id,rel,evidence_ref,confidence
		FROM relationships
		WHERE (from_kind=? AND from_id=?) OR (to_kind=? AND to_id=?)
		ORDER BY id LIMIT `+strconv.Itoa(maxListRows+1), string(kind), id, string(kind), id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Relationship
	for rows.Next() {
		var (
			rid, fromK, fromID, toK, toID, rel, evRef string
			conf                                      int
		)
		if err := rows.Scan(&rid, &fromK, &fromID, &toK, &toID, &rel, &evRef, &conf); err != nil {
			return nil, mapErr(err)
		}
		rec := domain.RelationshipRecord{
			ID:       domain.RelationshipID(rid),
			FromKind: domain.EntityKind(fromK), FromID: fromID,
			ToKind: domain.EntityKind(toK), ToID: toID,
			Rel: domain.RelType(rel), EvidenceRef: domain.EvidenceID(evRef), Confidence: conf,
		}
		e, err := domain.RelationshipFromRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(true, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// PurgeForTask 只清理不写审计（B3：审计由 Delete 统一写）。
func (r relRepo) PurgeForTask(ctx context.Context, taskID domain.TaskID) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return purgeRelationshipsSQL(r.u, taskID)
}

// ---- AuditEventRepository ----

type auditRepo struct{ u *unit }

func (r auditRepo) Create(ctx context.Context, e *domain.AuditEvent) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if e == nil {
		return fmt.Errorf("%w: audit 必填", domain.ErrInvalidArgument)
	}
	rec := e.Record()
	if _, err := domain.AuditEventFromRecord(rec); err != nil {
		return err
	}
	detailJSON, err := marshalMeta(rec.Detail)
	if err != nil {
		return err
	}
	return r.u.exec(`
		INSERT INTO audit_events(id,at,actor,action,target_kind,target_id,detail_json)
		VALUES(?,?,?,?,?,?,?)`,
		string(rec.ID), formatTime(rec.At), string(rec.Actor), string(rec.Action),
		nullStr(rec.TargetKind), nullStr(rec.TargetID), detailJSON,
	)
}

func (r auditRepo) List(ctx context.Context, f domain.AuditFilter) ([]*domain.AuditEvent, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("actions", len(f.Actions)); err != nil {
		return nil, err
	}
	q := `SELECT id,at,actor,action,target_kind,target_id,detail_json FROM audit_events WHERE 1=1`
	var args []any
	if len(f.Actions) > 0 {
		ph := make([]string, len(f.Actions))
		for i, a := range f.Actions {
			ph[i] = "?"
			args = append(args, string(a))
		}
		q += ` AND action IN (` + strings.Join(ph, ",") + `)`
	}
	if f.TargetKind != "" {
		q += ` AND target_kind=?`
		args = append(args, f.TargetKind)
	}
	if f.TargetID != "" {
		q += ` AND target_id=?`
		args = append(args, f.TargetID)
	}
	if f.After != nil {
		q += ` AND at >= ?`
		args = append(args, formatTime(*f.After))
	}
	if f.Before != nil {
		q += ` AND at < ?`
		args = append(args, formatTime(*f.Before))
	}
	q += ` ORDER BY at ASC, id ASC`
	queryLimit, capped := listQueryLimit(f.Limit)
	q += fmt.Sprintf(` LIMIT %d`, queryLimit)
	rows, err := r.u.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.AuditEvent
	for rows.Next() {
		var (
			id, at, actor, action string
			targetKind, targetID  sql.NullString
			detailJSON            sql.NullString
		)
		if err := rows.Scan(&id, &at, &actor, &action, &targetKind, &targetID, &detailJSON); err != nil {
			return nil, mapErr(err)
		}
		t, err := parseTime(at)
		if err != nil {
			return nil, err
		}
		detail, err := unmarshalMeta(detailJSON)
		if err != nil {
			return nil, err
		}
		rec := domain.AuditEventRecord{
			ID: domain.AuditEventID(id), At: t,
			Actor: domain.Actor(actor), Action: domain.AuditAction(action),
			TargetKind: strOrEmpty(targetKind), TargetID: strOrEmpty(targetID),
			Detail: detail,
		}
		e, err := domain.AuditEventFromRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(capped, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

func (r auditRepo) Prune(ctx context.Context, before time.Time) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if before.IsZero() {
		return 0, fmt.Errorf("%w: before 必填", domain.ErrInvalidArgument)
	}
	res, err := r.u.conn.ExecContext(r.u.effectiveCtx(), `DELETE FROM audit_events WHERE at < ?`, formatTime(before))
	if err != nil {
		return 0, mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, mapErr(err)
	}
	if n > 0 {
		// 审计 detail 可能含敏感信息：删除后安全擦除（C-03）。
		if err := r.u.markSecureErasePending(); err != nil {
			return 0, err
		}
	}
	return int(n), nil
}

// ---- meta json helpers ----

func marshalMeta(m map[string]string) (any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	if err := validateUTF8Map(m); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func unmarshalMeta(ns sql.NullString) (map[string]string, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(ns.String), &m); err != nil {
		return nil, err
	}
	return m, nil
}
