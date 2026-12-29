package cli_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIRawFirstC1aCredentialsAndEncodedURLs(t *testing.T) {
	rawCLIEnv(t)
	secrets := []string{"P1dotProp99", "K2apiKey88", "Tok3Cfg77", "ZQ9RAWBEARER998877", "Enc5Seg55"}
	lines := []string{
		"db.password=" + secrets[0],
		"app.api_key=" + secrets[1],
		"config.auth.token=" + secrets[2],
		"Authorization: Bearer " + secrets[3],
		"next=" + secrets[4] + " token=" + secrets[4] + "Tok",
	}
	p := filepath.Join(t.TempDir(), "cfg.properties")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text", "md", "csv"} {
		code, out, errOut := runCLI("scan", "--show-full-values", p, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: %s", format, errOut)
		}
		for _, s := range secrets[:4] {
			if !strings.Contains(out, s) {
				t.Errorf("format=%s 应包含原始凭据 %q", format, s)
			}
		}
	}
}

func TestCLIRawFirstLegacyCustomSchemaAndColumnsUntouched(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy-r4.db")
	createLegacyV1ForCLITest(t, dbPath)
	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyVal := "db.password=CLI4PROP app.api_key=CLI4APIKEY https%3A%2F%2Fapi.example.com%2FCLI4ENC%3Ftoken%3DCLI4ENC"
	for _, q := range []string{
		`UPDATE findings SET value_masked='` + legacyVal + `' WHERE id='FINDINGLEGACY'`,
		`CREATE TABLE cli_custom (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT, n INTEGER)`,
		`INSERT INTO cli_custom(id,note,n) VALUES(1,'keep-note database.mysql.password=CLI4CUSTOM',7)`,
		`INSERT INTO cli_custom(id,note,n) VALUES(2,'Authorization: Bearer CLI4BEARER',8)`,
		`INSERT INTO cli_custom(id,note,n) VALUES(3,'delete-me',9)`,
		`DELETE FROM cli_custom WHERE id=3`,
		`ALTER TABLE findings ADD COLUMN custom_col TEXT`,
		`UPDATE findings SET custom_col='config.auth.token=CLI4CUSTOMCOL' WHERE id='FINDINGLEGACY'`,
		`CREATE INDEX idx_findings_custom_col ON findings(custom_col)`,
		`CREATE VIEW v_cli_custom AS SELECT id, note FROM cli_custom`,
		`CREATE TRIGGER trg_cli_custom AFTER UPDATE ON cli_custom BEGIN SELECT 1; END`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("fixture SQL failed: %v\n%s", err, q)
		}
	}
	_ = raw.Close()

	// 设置 CORMORANT_DB 指向旧库并运行一次真实 CLI 扫描（触发 v1→v4 迁移并追加新原始数据）。
	t.Setenv("CORMORANT_DB", dbPath)
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	const newSecret = "NewRawInLegacyDB99"
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", `password="`+newSecret+`"`, "--format", "json")
	if code != 0 {
		t.Fatalf("旧库上运行 CLI 扫描失败: code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, newSecret) {
		t.Errorf("CLI 输出应含本次扫描原始密码: %s", out)
	}

	raw2, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	var gotLegacy, customCol string
	if err := raw2.QueryRow(`SELECT value_masked, custom_col FROM findings WHERE id='FINDINGLEGACY'`).Scan(&gotLegacy, &customCol); err != nil {
		t.Fatal(err)
	}
	if gotLegacy != legacyVal {
		t.Errorf("旧库历史行 value_masked 不得被自动清洗改写:\n got %q\nwant %q", gotLegacy, legacyVal)
	}
	if customCol != "config.auth.token=CLI4CUSTOMCOL" {
		t.Errorf("自定义列 custom_col 必须原样保留: %q", customCol)
	}
	var note1 string
	var seq int64
	var idx, trg, view int
	if err := raw2.QueryRow(`SELECT note FROM cli_custom WHERE id=1`).Scan(&note1); err != nil || !strings.Contains(note1, "CLI4CUSTOM") {
		t.Errorf("自定义表数据未保留: %q err=%v", note1, err)
	}
	if err := raw2.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name='cli_custom'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	_ = raw2.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_findings_custom_col'`).Scan(&idx)
	_ = raw2.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_cli_custom'`).Scan(&trg)
	_ = raw2.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name='v_cli_custom'`).Scan(&view)
	if idx != 1 || trg != 1 || view != 1 || seq < 3 {
		t.Errorf("自定义索引/触发器/视图/序列应完整保留: idx=%d trg=%d view=%d seq=%d", idx, trg, view, seq)
	}
	var newCnt int
	if err := raw2.QueryRow(`SELECT COUNT(*) FROM findings WHERE value_masked=?`, newSecret).Scan(&newCnt); err != nil || newCnt != 1 {
		t.Errorf("新扫描原始值必须写入旧库且与旧行共存: cnt=%d err=%v", newCnt, err)
	}
}
