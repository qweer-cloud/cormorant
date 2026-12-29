//go:build windows

package gui

import (
	"context"
	"database/sql"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/store/sqlite"
)

// assertF1CellTextClean 断言经 cellText 语义处理的单行展示文本不含任何 C0（除 \t）/DEL/C1/bidi 控制字符。
func assertF1CellTextClean(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Errorf("%s 含未中和控制字符 U+%04X: %q", label, r, s)
			return
		}
		switch r {
		case 0x00ad, 0x061c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
			0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
			0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff:
			t.Errorf("%s 含未中和 bidi/格式控制字符 U+%04X: %q", label, r, s)
			return
		}
	}
}

// createF1TaskRow 通过正式 SQLite 仓储写入一个合法状态机流转的任务（返回生成的正常 TaskID）。
func createF1TaskRow(t *testing.T, ctx context.Context, uow domain.UnitOfWork, inputPath, failReason string) domain.TaskID {
	t.Helper()
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "f1-regression", InputType: domain.InputTypeFile, InputPath: inputPath,
		EngineVersion: "test", RuleSetVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := uow.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if failReason != "" {
		if err := task.Fail(failReason); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := task.Complete(); err != nil {
			t.Fatal(err)
		}
	}
	if err := uow.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	return task.ID()
}

// TestF1PathAHistoryListRealSQLiteChain 测试 A：
// 真实 SQLite → Repository → Service → HistoryView → historyListItems 链路。
func TestF1PathAHistoryListRealSQLiteChain(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "f1-a.db")
	t.Setenv("CORMORANT_DB", dbPath)
	ctx := context.Background()

	// 1) 先用真实仓储写入两条任务（一条将改写为含危险字符的原始 TaskID，一条保留正常 TaskID）。
	rawFailReason := "读取失败 密码=F1RawPass7766手机13912345678 \x1b[31mESC\u202eBIDI"
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	uow, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	origID1 := createF1TaskRow(t, ctx, uow, `C:\路径\恶意TaskID样本.har`, rawFailReason)
	origID2 := createF1TaskRow(t, ctx, uow, `C:\路径\正常样本.har`, rawFailReason)
	if err := uow.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 2) 在 SQLite 中写入含 ESC/CSI/OSC/C1/bidi/CR/LF 的原始 TaskID（直接 UPDATE 主键 id）。
	rawID := "DBTASK-\x1b[31mCSI\x1b[0m-\x1b]0;histTitle\x07OSC-\x1b]8;;https://evil\x07L\x1b]8;;\x1b\\-" +
		"\u009b31mC1CSI-\u009dC1OSC\u009cST-\u202eRLO\u202dLRO\u2066LRI\u2069PDI\u200fRLM-\rCR-LF\n换行拼接-13912345678"
	sdb, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	resUpd, err := sdb.Exec(`UPDATE scan_tasks SET id=? WHERE id=?`, rawID, string(origID1))
	if err != nil {
		sdb.Close()
		t.Fatalf("UPDATE 原始 TaskID 失败: %v", err)
	}
	if n, _ := resUpd.RowsAffected(); n != 1 {
		sdb.Close()
		t.Fatalf("UPDATE 应影响 1 行，实际 %d", n)
	}
	sdb.Close()

	// 3) Repository 层直读确认原始 TaskID 未被仓储改写。
	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	uow2, err := st2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repoTask, err := uow2.Tasks().Get(ctx, domain.TaskID(rawID))
	if err != nil {
		uow2.Rollback()
		st2.Close()
		t.Fatalf("Repository Get 原始 TaskID 失败: %v", err)
	}
	if string(repoTask.Record().ID) != rawID || repoTask.Record().Status != domain.TaskStatusFailed {
		uow2.Rollback()
		st2.Close()
		t.Fatalf("Repository 层返回的原始 TaskID/Status 不符: %q / %q", repoTask.Record().ID, repoTask.Record().Status)
	}
	uow2.Rollback()
	st2.Close()

	// 4) 与 onHistory 完全相同的调用：rt.HistoryView（内部走 Service.ListTasks → present.TaskSummaries）。
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	list, err := rt.HistoryView(ctx, 20)
	if err != nil {
		t.Fatalf("rt.HistoryView: %v", err)
	}
	idxRaw, idxNormal := -1, -1
	for i, it := range list {
		if string(it.ID) == rawID {
			idxRaw = i
		}
		if it.ID == origID2 {
			idxNormal = i
		}
	}
	if idxRaw < 0 || idxNormal < 0 {
		t.Fatalf("HistoryView DTO 未找到预期任务（raw idx=%d, normal idx=%d, len=%d）", idxRaw, idxNormal, len(list))
	}

	// 调用前记录 DTO 原始字段，供事后比对未被修改。
	beforeRaw := list[idxRaw]
	beforeNormal := list[idxNormal]

	// 5) 调用生产 historyListItems（onHistory 赋给 ListBox.Model 的同一函数）。
	items := historyListItems(list)
	if len(items) != len(list) {
		t.Fatalf("items 长度应等于 DTO 列表长度: %d vs %d", len(items), len(list))
	}
	for i, it := range items {
		assertF1CellTextClean(t, fmt.Sprintf("ListBox行[%d]", i), it)
	}

	rawRow := items[idxRaw]
	normalRow := items[idxNormal]
	// 1) 输出不含未中和危险控制字符（上方循环断言），同时包含经 cellText 中和后的完整 TaskID。
	if !strings.Contains(rawRow, cellText(rawID)) {
		t.Errorf("列表行应包含经 cellText 中和的完整 TaskID:\ngot  %q\nwant 包含 %q", rawRow, cellText(rawID))
	}
	if strings.Contains(rawRow, "\n换行拼接") || strings.Contains(rawRow, "\rCR") {
		t.Errorf("TaskID 中的 CR/LF 未折叠为空格: %q", rawRow)
	}
	// 正常 TaskID 与正常 Status 仍然可读（行首精确保持原有排版格式）。
	if !strings.HasPrefix(normalRow, string(origID2)+"  failed（") {
		t.Errorf("正常 TaskID 和正常 Status 展示不符合原有可读格式: %q", normalRow)
	}
	// 秘密值不被掩码。
	if !strings.Contains(rawRow, "13912345678") || !strings.Contains(rawRow, "F1RawPass7766") ||
		strings.Contains(rawRow, "139****5678") || strings.Contains(rawRow, "***") {
		t.Errorf("历史列表行不得掩码秘密值: %q", rawRow)
	}

	// 3) DTO 原始 TaskID、Status 及其他字段不变。
	if !reflect.DeepEqual(list[idxRaw], beforeRaw) || !reflect.DeepEqual(list[idxNormal], beforeNormal) {
		t.Errorf("historyListItems 修改了 DTO 原始字段")
	}
	if string(list[idxRaw].ID) != rawID || list[idxRaw].Status != domain.TaskStatusFailed {
		t.Errorf("DTO 中的原始 TaskID/Status 被改动: %q / %q", list[idxRaw].ID, list[idxRaw].Status)
	}

	// 4) SQLite 原始 TaskID、Status 不变。
	sdb2, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var dbIDAfter, dbStatusAfter string
	if err := sdb2.QueryRow(`SELECT id, status FROM scan_tasks WHERE id=?`, rawID).Scan(&dbIDAfter, &dbStatusAfter); err != nil {
		sdb2.Close()
		t.Fatalf("渲染后回读 SQLite 失败: %v", err)
	}
	sdb2.Close()
	if dbIDAfter != rawID || dbStatusAfter != "failed" {
		t.Errorf("SQLite 中的原始 TaskID/Status 被修改:\ngot id=%q status=%q\nwant id=%q status=failed", dbIDAfter, dbStatusAfter, rawID)
	}
}

// TestF1PathAStatusRenderLayerVsDBConstraint 测试 A（Status 专项）：
// 明确区分【GUI 渲染层 Status 中和测试】（构造 DTO）与【数据库 CHECK 约束测试】。
func TestF1PathAStatusRenderLayerVsDBConstraint(t *testing.T) {
	t.Run("GUI渲染层测试_构造DTO异常Status与全部正常Status", func(t *testing.T) {
		badStatus := domain.TaskStatus("failed\x1b[31mESC\x1b]0;stTitle\x07OSC\u009b31mC1\u202eRLO\u2066LRI\r\nCRLF换行-13912345678")
		inputs := []present.SafeTaskSummaryDTO{
			{ID: "01JABCDEF0123456789ABCDEFG", Status: domain.TaskStatusPending},
			{ID: "01JABCDEF0123456789ABCDEGH", Status: domain.TaskStatusRunning},
			{ID: "01JABCDEF0123456789ABCDEGI", Status: domain.TaskStatusCompleted},
			{ID: "01JABCDEF0123456789ABCDEGJ", Status: domain.TaskStatusFailed},
			{ID: "01JABCDEF0123456789ABCDEGK", Status: domain.TaskStatusCancelled},
			{ID: "DTO-STATUS-CASE", Status: badStatus, FailReason: "原因含\x1b[32m绿字\u202e-7788"},
		}
		origBadStatus := inputs[len(inputs)-1].Status
		items := historyListItems(inputs)
		for i, st := range []domain.TaskStatus{domain.TaskStatusPending, domain.TaskStatusRunning, domain.TaskStatusCompleted, domain.TaskStatusFailed, domain.TaskStatusCancelled} {
			if !strings.HasPrefix(items[i], string(inputs[i].ID)+"  "+string(st)) {
				t.Errorf("正常 Status %q 应原样可读展示: %q", st, items[i])
			}
		}
		row := items[len(items)-1]
		assertF1CellTextClean(t, "DTO 异常 Status 行", row)
		if !strings.Contains(row, cellText(string(badStatus))) {
			t.Errorf("渲染层应对 DTO 的 Status 经 cellText 中和:\ngot  %q\nwant 包含 %q", row, cellText(string(badStatus)))
		}
		if strings.Contains(row, "\n伪造") || strings.Contains(row, "\r\n") {
			t.Errorf("Status 中换行未折叠: %q", row)
		}
		if !strings.Contains(row, "13912345678") || !strings.Contains(row, "7788") || strings.Contains(row, "***") {
			t.Errorf("Status/FailReason 中秘密数字不应被掩码: %q", row)
		}
		if inputs[len(inputs)-1].Status != origBadStatus {
			t.Errorf("渲染层不应修改 DTO 中的原始 Status")
		}
	})

	t.Run("数据库约束测试_SQLite_CHECK拒绝非法Status", func(t *testing.T) {
		// 注意：本用例验证的是 SQLite 表级 CHECK 约束，不用于替代上方 GUI 展示层的 Status 测试。
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "status-check.db")
		st, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		uow, err := st.Begin(ctx)
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		id := createF1TaskRow(t, ctx, uow, `C:\status-check.har`, "原因")
		if err := uow.Commit(); err != nil {
			st.Close()
			t.Fatal(err)
		}
		st.Close()

		sdb, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, updErr := sdb.Exec(`UPDATE scan_tasks SET status=? WHERE id=?`, "failed\x1b[31m", string(id))
		var statusNow string
		qErr := sdb.QueryRow(`SELECT status FROM scan_tasks WHERE id=?`, string(id)).Scan(&statusNow)
		sdb.Close()

		if updErr == nil {
			t.Fatal("数据库 CHECK 约束测试失败：非法 status 未被 SQLite 拒绝（非 GUI 渲染层问题）")
		}
		if qErr != nil || statusNow != "failed" {
			t.Fatalf("非法 UPDATE 被拒后原 status 应保持 failed，实际 %q err=%v", statusNow, qErr)
		}
		t.Logf("数据库 CHECK 约束按预期拒绝非法 status（与 GUI 展示中和职责分离）: %v", updErr)
	})
}

// TestF1PathBMainStatusBarProductionText 测试 B：
// 执行生产状态栏文本构造路径（applyFilter 实际调用的 statusLineText），验证输出安全且 s.taskID 不变。
func TestF1PathBMainStatusBarProductionText(t *testing.T) {
	cases := []struct {
		name   string
		taskID domain.TaskID
	}{
		{"含ESC_CSI的TaskID", "HIST-\x1b[31mCSI-\x1b[0m-13912345678"},
		{"含OSC_C1的TaskID", "HIST-\x1b]0;statusTitle\x07OSC-\u009b31mC1"},
		{"含bidi的TaskID", "HIST-\u202eRLO-\u2066LRI\u2069PDI"},
		{"含CR_LF的TaskID", "HIST-\rCR-LF\n伪造状态栏行\r\n第二行"},
		{"正常TaskID", "01JABCDEF0123456789ABCDEFG"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := &report.Report{
				Version: "f1-test",
				Stats:   report.Stats{Sources: 1, Chunks: 2, RawHits: 5, EffectiveHits: 3, Findings: 1, ByType: map[string]int{"手机号": 1}},
				Findings: []*engine.Finding{{
					Type: "手机号", RuleID: "cn_mobile", Value: "13912345678", Tier: "A", Confidence: 90, Count: 1,
					Locations: []engine.Location{{Context: "联系 13912345678 密码F1StatusSecret99"}},
				}},
			}
			origTaskID := tc.taskID
			s := &appState{rep: rep, model: &resultModel{}, taskID: tc.taskID, history: true}

			// 1) 执行生产 applyFilter（计算 current/model；在测试无 HWND 下不跳过任何原始数据断言），
			//    再取生产 applyFilter 赋给 s.status 的同一纯函数 statusLineText() 的输出。
			s.applyFilter()
			line := s.statusLineText()

			// 断言 1：最终传给状态栏的文本经过安全处理（无 ESC/CR/LF/C1/bidi 等危险字符）。
			assertF1CellTextClean(t, "状态栏最终文本", line)
			if strings.Contains(line, "***") || strings.Contains(line, "139****5678") {
				t.Errorf("状态栏文本不得掩码秘密值: %q", line)
			}
			if tc.name != "正常TaskID" && !strings.Contains(line, cellText(string(tc.taskID))) {
				t.Errorf("状态栏应包含经 cellText 中和的完整 TaskID:\ngot  %q\nwant 包含 %q", line, cellText(string(tc.taskID)))
			}

			// 断言 2：s.taskID 原始值未被修改（清洗只在最终显示边界）。
			if s.taskID != origTaskID {
				t.Errorf("s.taskID 被提前清洗或修改:\ngot  %q\nwant %q", s.taskID, origTaskID)
			}
			if rep.Findings[0].Value != "13912345678" || rep.Findings[0].Locations[0].Context != "联系 13912345678 密码F1StatusSecret99" {
				t.Errorf("底层报告原始数据被改动")
			}

			// 断言 3：正常历史任务状态栏文本不发生语义变化（与修改前格式逐字节一致）。
			if tc.name == "正常TaskID" {
				want := fmt.Sprintf("历史任务 %s（落库原始数据）：发现 %d 条 / 原始命中 %d 处 · 有效命中 %d 处；当前显示 %d 条（共 %d 类）",
					string(origTaskID), len(s.current), rep.Stats.RawHits, rep.Stats.EffectiveHits, len(s.current), distinctTypes(s.current))
				if line != want {
					t.Errorf("正常历史状态栏文本与原有格式不一致:\ngot  %q\nwant %q", line, want)
				}
			}
		})
	}
}

// TestF1ProductionWiring 确认生产 applyFilter 确实经 statusLineText 调 SetText，
// 且 onHistory 对 s.taskID 的赋值保留原始 task.ID（未在赋值处提前清洗）。
func TestF1ProductionWiring(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "app.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	setTextCallsStatusLine := false
	statusLineHasCellTaskID := false
	onHistoryRawAssign := false

	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		switch fd.Name.Name {
		case "applyFilter":
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, lhs := range as.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "status" || i >= len(as.Rhs) {
						continue
					}
					inner, ok := as.Rhs[i].(*ast.CallExpr)
					if !ok {
						continue
					}
					isel, ok := inner.Fun.(*ast.SelectorExpr)
					if ok && isel.Sel.Name == "statusLineText" {
						setTextCallsStatusLine = true
					}
				}
				return true
			})
		case "statusLineText":
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := ce.Fun.(*ast.Ident)
				if !ok || id.Name != "cellText" {
					return true
				}
				for _, a := range ce.Args {
					ast.Inspect(a, func(n ast.Node) bool {
						if sel, ok := n.(*ast.SelectorExpr); ok {
							if x, ok := sel.X.(*ast.Ident); ok && x.Name == "s" && sel.Sel.Name == "taskID" {
								statusLineHasCellTaskID = true
							}
						}
						return true
					})
				}
				return true
			})
		case "onHistory":
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, lhs := range as.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "taskID" || i >= len(as.Rhs) {
						continue
					}
					// RHS 必须是直接的字段选择器 task.ID，不能是函数调用包裹（禁止提前清洗 s.taskID）。
					if _, isCall := as.Rhs[i].(*ast.CallExpr); !isCall {
						onHistoryRawAssign = true
					}
				}
				return true
			})
		}
	}
	if !setTextCallsStatusLine || !statusLineHasCellTaskID || !onHistoryRawAssign {
		t.Fatalf("生产路径接线不符合要求: applyFilter->s.status=statusLineText()=%v, statusLineText含cellText(s.taskID)=%v, onHistory原样赋值s.taskID=%v",
			setTextCallsStatusLine, statusLineHasCellTaskID, onHistoryRawAssign)
	}
}
