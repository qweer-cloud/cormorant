package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"cormorant/internal/domain"
)

// ---- RegistryRepository（v6 跨任务注册表）----

type registryRepo struct{ u *unit }

const registryCols = `dedup_key, rule_id, source_id, value, category, severity,
	first_seen, last_seen, seen_count, first_task_id, last_task_id, last_finding_id,
	ai_verdict, ai_verdict_at, ai_note, human_verdict, human_verdict_at, human_note,
	report_status, report_status_at, evidence_ref, last_entry_index, last_byte_offset`

// registryTableExists 只读打开旧库时不迁移、注册表可能不存在：
// 读路径按空注册表处理，不让旧库历史查询整体失败。
func (r registryRepo) registryTableExists() (bool, error) {
	var n int
	err := r.u.queryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='finding_registry'`).Scan(&n)
	if err != nil {
		return false, mapErr(err)
	}
	return n > 0, nil
}

func (r registryRepo) Observe(ctx context.Context, obs domain.RegistryObservation) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if !obs.Key.Valid() || obs.RuleID == "" {
		return fmt.Errorf("%w: registry observe 需要合法 dedup_key 与 rule_id", domain.ErrInvalidArgument)
	}
	seenAt := obs.SeenAt
	if seenAt.IsZero() {
		seenAt = time.Now()
	}

	linked := false
	if obs.FindingID != "" {
		var n int
		err := r.u.queryRow(`SELECT COUNT(*) FROM finding_dedup_links WHERE finding_id=? AND dedup_key=?`,
			string(obs.FindingID), string(obs.Key)).Scan(&n)
		if err != nil {
			return mapErr(err)
		}
		linked = n > 0
	}

	existing, err := r.get(obs.Key)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		if err := r.u.exec(`INSERT INTO finding_registry(`+registryCols+`)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			string(obs.Key), obs.RuleID, obs.SourceID, obs.Value,
			nullStr(obs.Category), nullStr(string(obs.Severity)),
			formatTime(seenAt), formatTime(seenAt), 1,
			nullStr(string(obs.TaskID)), nullStr(string(obs.TaskID)), nullStr(string(obs.FindingID)),
			string(domain.VerdictPending), nil, nil, nil, nil, nil,
			string(domain.ReportNone), nil, nullStr(obs.EvidenceRef),
			intPtrOrNil(obs.EntryIndex), int64PtrOrNil(obs.ByteOffset)); err != nil {
			return mapErr(err)
		}
	case err != nil:
		return err
	case obs.Backfill || linked:
		// 回填/重复观察不计数、不动 last_seen；只补 task rm 后被清空的展示字段。
		if err := r.u.exec(`UPDATE finding_registry SET
			source_id=CASE WHEN source_id='' THEN ? ELSE source_id END,
			value=CASE WHEN value='' THEN ? ELSE value END,
			evidence_ref=CASE WHEN COALESCE(evidence_ref,'')='' THEN ? ELSE evidence_ref END,
			last_task_id=COALESCE(last_task_id, ?),
			last_finding_id=COALESCE(last_finding_id, ?)
			WHERE dedup_key=?`,
			obs.SourceID, obs.Value, nullStr(obs.EvidenceRef),
			nullStr(string(obs.TaskID)), nullStr(string(obs.FindingID)), string(obs.Key)); err != nil {
			return mapErr(err)
		}
		_ = existing
	default:
		lastSeen := existing.LastSeen
		if seenAt.After(lastSeen) {
			lastSeen = seenAt
		}
		if err := r.u.exec(`UPDATE finding_registry SET
			source_id=?, value=?, category=?, severity=?,
			last_seen=?, seen_count=seen_count+1,
			last_task_id=?, last_finding_id=?,
			evidence_ref=CASE WHEN ? IS NOT NULL THEN ? ELSE evidence_ref END,
			last_entry_index=COALESCE(?, last_entry_index),
			last_byte_offset=COALESCE(?, last_byte_offset)
			WHERE dedup_key=?`,
			obs.SourceID, obs.Value, nullStr(obs.Category), nullStr(string(obs.Severity)),
			formatTime(lastSeen), nullStr(string(obs.TaskID)), nullStr(string(obs.FindingID)),
			nullStr(obs.EvidenceRef), nullStr(obs.EvidenceRef),
			intPtrOrNil(obs.EntryIndex), int64PtrOrNil(obs.ByteOffset), string(obs.Key)); err != nil {
			return mapErr(err)
		}
	}

	if obs.FindingID != "" {
		if err := r.u.exec(`INSERT OR IGNORE INTO finding_dedup_links(finding_id, dedup_key, task_id)
			VALUES(?,?,?)`, string(obs.FindingID), string(obs.Key), string(obs.TaskID)); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

func (r registryRepo) Get(ctx context.Context, key domain.DedupKey) (*domain.RegistryRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ok, err := r.registryTableExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrNotFound
	}
	rec, err := r.get(key)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (r registryRepo) get(key domain.DedupKey) (domain.RegistryRecord, error) {
	row := r.u.queryRow(`SELECT `+registryCols+` FROM finding_registry WHERE dedup_key=?`, string(key))
	return scanRegistryRow(row)
}

type rowScanner interface{ Scan(dest ...any) error }

func scanRegistryRow(row rowScanner) (domain.RegistryRecord, error) {
	var (
		rec                              domain.RegistryRecord
		key, ruleID, sourceID, value     string
		category, severity               sql.NullString
		firstSeen, lastSeen              string
		firstTask, lastTask, lastFinding sql.NullString
		aiVerdict, reportStatus          string
		aiAt, aiNote                     sql.NullString
		humanVerdict, humanAt, humanNote sql.NullString
		reportAt, evidenceRef            sql.NullString
		entryIndex, byteOffset           sql.NullInt64
	)
	err := row.Scan(&key, &ruleID, &sourceID, &value, &category, &severity,
		&firstSeen, &lastSeen, &rec.SeenCount, &firstTask, &lastTask, &lastFinding,
		&aiVerdict, &aiAt, &aiNote, &humanVerdict, &humanAt, &humanNote,
		&reportStatus, &reportAt, &evidenceRef, &entryIndex, &byteOffset)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, domain.ErrNotFound
	}
	if err != nil {
		return rec, mapErr(err)
	}
	rec.Key = domain.DedupKey(key)
	rec.RuleID = ruleID
	rec.SourceID = sourceID
	rec.Value = value
	rec.Category = strOrEmpty(category)
	rec.Severity = domain.Severity(strOrEmpty(severity))
	if rec.FirstSeen, err = parseTime(firstSeen); err != nil {
		return rec, err
	}
	if rec.LastSeen, err = parseTime(lastSeen); err != nil {
		return rec, err
	}
	rec.FirstTaskID = domain.TaskID(strOrEmpty(firstTask))
	rec.LastTaskID = domain.TaskID(strOrEmpty(lastTask))
	rec.LastFindingID = domain.FindingID(strOrEmpty(lastFinding))
	rec.AIVerdict = domain.Verdict(aiVerdict)
	rec.HumanVerdict = domain.Verdict(strOrEmpty(humanVerdict))
	rec.AINote = strOrEmpty(aiNote)
	rec.HumanNote = strOrEmpty(humanNote)
	rec.ReportStatus = domain.ReportStatus(reportStatus)
	rec.EvidenceRef = strOrEmpty(evidenceRef)
	rec.LastEntryIndex = toIntPtr(entryIndex)
	rec.LastByteOffset = toInt64Ptr(byteOffset)
	if rec.AIVerdictAt, err = scanTimePtr(aiAt); err != nil {
		return rec, err
	}
	if rec.HumanVerdictAt, err = scanTimePtr(humanAt); err != nil {
		return rec, err
	}
	if rec.ReportStatusAt, err = scanTimePtr(reportAt); err != nil {
		return rec, err
	}
	return rec, nil
}

func (r registryRepo) List(ctx context.Context, f domain.RegistryFilter) ([]domain.RegistryRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for name, n := range map[string]int{
		"verdicts": len(f.Verdicts), "report_statuses": len(f.ReportStatuses), "rule_ids": len(f.RuleIDs),
	} {
		if err := checkFilterLen(name, n); err != nil {
			return nil, err
		}
	}
	ok, err := r.registryTableExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	q := `SELECT ` + registryCols + ` FROM finding_registry WHERE 1=1`
	var args []any
	if len(f.Verdicts) > 0 {
		ph := make([]string, len(f.Verdicts))
		for i, v := range f.Verdicts {
			ph[i] = "?"
			args = append(args, string(v))
		}
		// 生效真实性：人的裁决优先于 AI 标记。
		q += ` AND COALESCE(NULLIF(human_verdict,''), ai_verdict) IN (` + strings.Join(ph, ",") + `)`
	}
	if len(f.ReportStatuses) > 0 {
		ph := make([]string, len(f.ReportStatuses))
		for i, s := range f.ReportStatuses {
			ph[i] = "?"
			args = append(args, string(s))
		}
		q += ` AND report_status IN (` + strings.Join(ph, ",") + `)`
	}
	if len(f.RuleIDs) > 0 {
		ph := make([]string, len(f.RuleIDs))
		for i, s := range f.RuleIDs {
			ph[i] = "?"
			args = append(args, s)
		}
		q += ` AND rule_id IN (` + strings.Join(ph, ",") + `)`
	}
	if f.TaskID != "" {
		q += ` AND EXISTS (SELECT 1 FROM finding_dedup_links l
			WHERE l.dedup_key=finding_registry.dedup_key AND l.task_id=?)`
		args = append(args, string(f.TaskID))
	}
	if f.Target != "" {
		q += ` AND EXISTS (SELECT 1 FROM finding_dedup_links l
			JOIN scan_tasks st ON st.id=l.task_id
			WHERE l.dedup_key=finding_registry.dedup_key AND COALESCE(st.target,'unassigned')=?)`
		args = append(args, f.Target)
	}
	q += ` ORDER BY last_seen DESC, dedup_key ASC`
	queryLimit, capped := listQueryLimit(f.Limit)
	q += fmt.Sprintf(` LIMIT %d`, queryLimit)
	rows, err := r.u.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RegistryRecord
	for rows.Next() {
		rec, err := scanRegistryRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	if err := checkCapped(capped, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

func (r registryRepo) Save(ctx context.Context, rec domain.RegistryRecord) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := rec.Validate(); err != nil {
		return err
	}
	res, err := r.u.conn.ExecContext(r.u.effectiveCtx(), `UPDATE finding_registry SET
		ai_verdict=?, ai_verdict_at=?, ai_note=?,
		human_verdict=?, human_verdict_at=?, human_note=?,
		report_status=?, report_status_at=?
		WHERE dedup_key=?`,
		string(rec.AIVerdict), formatTimePtr(rec.AIVerdictAt), nullStr(rec.AINote),
		nullStr(string(rec.HumanVerdict)), formatTimePtr(rec.HumanVerdictAt), nullStr(rec.HumanNote),
		string(rec.ReportStatus), formatTimePtr(rec.ReportStatusAt), string(rec.Key))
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

func (r registryRepo) KeysByFinding(ctx context.Context, findingID domain.FindingID) ([]domain.DedupKey, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ok, err := r.registryTableExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	rows, err := r.u.query(`SELECT dedup_key FROM finding_dedup_links
		WHERE finding_id=? ORDER BY dedup_key ASC`, string(findingID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.DedupKey
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, domain.DedupKey(k))
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}

// FindingsByKey 列出某去重键关联的全部 Finding（等价类展开）。
func (r registryRepo) FindingsByKey(ctx context.Context, key domain.DedupKey) ([]domain.FindingID, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ok, err := r.registryTableExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	rows, err := r.u.query(`SELECT finding_id FROM finding_dedup_links
		WHERE dedup_key=? ORDER BY finding_id ASC`, string(key))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, domain.FindingID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}
