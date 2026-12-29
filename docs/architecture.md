# 架构设计（Raw-First 修订版）

> **阅读说明：** §0 描述**当前仓库真实代码架构与 Raw-First 数据生命周期（现行有效，以此为准）**。§1–§11 保留了项目早期的概念草图与选型讨论（其中 `internal/flow`、`internal/har`、`spf13/cobra`、`go-mitmproxy` 代理、Vue Web UI 等为早期设想未按那些包名落地；早期草图中的 MCP 现已以独立 `cmd/cormorant-mcp` + `internal/mcp`（stdio、8 工具）落地，真实架构见 §0.3），已对其中涉及脱敏的伪代码与 ADR 结论做 Raw-First 修正，避免任何与新行为矛盾的承诺残留。

## 0. 现行代码架构与 Raw-First 数据流（以此为准）

### 0.1 真实模块职责与依赖方向

```
cmd/cormorant (CLI) ─┐
                     ├─→ internal/app (Runtime 集成层)
cmd/cormorant-gui ───┘        │
(internal/gui, walk)          ▼
                      internal/service (任务状态机 / Session 快照 / DTO / 事务编排)
                              │ 使用
              ┌───────────────┼────────────────────┐
              ▼               ▼                    ▼
       internal/input    internal/engine     internal/fingerprint / secretstore
       (文件/HAR/转码     (正则规则校验、        (HMAC 指纹与本地密钥)
        原始 HTTPMeta)     区间消歧、去重)
                              │ 内嵌调用
                              ▼
                     internal/jsanalyzer (纯 AST JS 端点静态分析 + internal/jsgrammar)

domain 实体与仓储接口 internal/domain ←── 实现于 internal/store/sqlite 与 internal/store/memory
展示/导出/CLI/GUI 消费：internal/report（渲染）、internal/present（History 元数据 DTO）、internal/cli、internal/gui
```

- 依赖边界保持 `App → Service → Repository(domain 接口) → store/sqlite|memory`，不存在绕过 Service 直接读写 SQLite 的业务链路；展示层只消费 Service DTO、Session 快照或 App 组装的 `report.Report`。MCP 链路为 `cmd/cormorant-mcp → internal/mcp.Backend → app.Runtime.Service()/Service → store/sqlite`，MCP 侧仅持有独立数据库文件与审计/锁文件的打开和 DACL 职责，不改 `internal/app`、`internal/store/sqlite`、`internal/service/task_api.go` 既有逻辑。
- 生产代码无网络监听、无自动外发；`go.mod` 无 `replace`；Windows CLI 与 GUI 均可用 `CGO_ENABLED=0` 构建。

### 0.2 最终 Raw-First 数据流（Engine → Finding/Evidence → Service → SQLite → App → CLI/GUI/History/Export）

1. **Input（`internal/input`）**：流式解析 HAR / 读取文件文本 / stdin，GB18030 转 UTF-8、base64/gzip 解码，产出 `Chunk` 与 `HTTPMeta`（`ReqURL` 直接为原始请求 URL，不再调用 `redact.URL`/`SanitizeURL`），附带 `ByteBase`/`Part`/`JSONPath` 所需来源信息。
2. **Engine / JS Analyzer（`internal/engine`、`internal/jsanalyzer`）**：
   - 规则候选经 `Validate` 校验、`MinConfidence`/`HideTentative` 过滤与 `Priority` 区间消歧；HMAC 指纹按 `RuleID + Normalized` 计算并聚合 `Count`，位置上限 20。
   - `engine.Finding` 只有**单一值字段 `Value`**（完整原始匹配文本），不再有 `RawValue` 或 `ShowSecret`；`Normalized` 仅作为 `json:"-"` 内部规范化中间量供指纹计算。
   - `engine.Location` 只有 `Context`（原始行上下文 `rawSnippet`；`PartReqURL` 为 `METHOD + 原始 URL`；JS 端点为原始 `ep.Source`）和 `ReqURL`（原始请求 URL），不再有 `RawContext`/`RawReqURL`。不做被过滤候选挖空、不做 `PreserveLength` 等长掩码、不做跨区间二次脱敏。
   - JS Analyzer 的 `Endpoint` 只有原始 `URL` 与原始 `Source`（已删除 `SafeSource`、`safeSourceFor`、`MaskEndpointURL`）；动态表达式仍用 `EXPR` 占位符，`Position`/`URLPosition` 精确字节/行列保留。
3. **Service 与 Domain（`internal/service`、`internal/domain`）**：
   - `buildFindingBundle` 直接把 `ef.Value` 写入 `domain.NewFinding` 的 `Value`，把 `loc.Context`/`loc.ReqURL` 写入 `domain.NewEvidence` 的 `Context`/`ReqURL`；构造器只校验必填与值域、拷贝 Meta/指针切片，**不调用任何 `Sanitize*` 函数**。
   - `FindingDTO`（JSON `"value"`）与 `EvidenceDTO`（JSON `"context"`）直接复制原始值。
   - `SessionFinding`（JSON `"value"`）与 `SessionLocation` 保存同一份原始 `Value`/`Context`/`ReqURL`；`SessionFindings(ctx, taskID, id, SessionFindingsOption{})` 返回独立深拷贝，不做按开关清空，快照容量截断仍如实返回 `Truncated`/`Dropped*` 统计（不再有 ShowSecret 专属截断报错）。
4. **SQLite（`internal/store/sqlite`）**：
   - 写入：`FindingRepository.Create` 将 `rec.Value` 直接写入物理列 `value_masked`；`EvidenceRepository.Create` 将 `rec.Context`/`rec.ReqURL` 直接写入 `context_masked`/`req_url`。
   - 读取：`Get`/`List`/`ListByTask`/`ListByFinding` 从物理列读出后交给 `FindingFromRecord`/`EvidenceFromRecord`，**原样返回数据库中实际保存的字符串，不二次掩码**。
   - 物理列名保留原因：旧库 `findings.value_masked TEXT NOT NULL`、`evidence.context_masked` 与外部查询可能依赖这些列；按“不得直接删除仍被旧数据库读取所依赖的列”要求不 DROP COLUMN，仅改变 v4 新记录的写入内容语义并在注释/文档中明确。
   - 初始化与迁移：`schemaVersion = 4`，复用现有 `migrate()`（`inspectSchema` → `needsUpgrade` → `BEGIN IMMEDIATE` → 事务内复查 → `applySchemaUpgrade` 幂等建表/补 `requiredColumns`/建索引与触发器/`INSERT OR IGNORE` 写 `schema_migrations` → `COMMIT`）。v1/v2/v3 旧库打开时在同一事务内补齐缺失列（`hit_count`、`locations_truncated`、`warnings_json`）与 v4 版本行；不重建业务表、不删除旧行、不清洗历史单元格；旧库历史已掩码行保留原掩码文本，不伪造恢复。Evidence 不可变触发器 `evidence_no_update` 继续保留。
5. **App / Present（`internal/app`、`internal/present`）**：
   - `Open` 与 `runner` 不再强制 `ShowSecret=false`（该选项已不存在）；`Run.Result(ctx)`、`Runtime.RunScan(ctx, req)`、`Runtime.TaskReport(ctx, taskID)` 均无 `showSecret`/`ReportRedactionConfig` 参数，也不再调用 `report.RedactReport` 或 `domain.SanitizeFindingValue`。
   - 会话报告 `buildReport` 用 `sf.Value`/`l.Context`/`l.ReqURL` 组装；历史报告 `TaskReport` 用数据库 `FindingDTO.Value`/`EvidenceDTO.Context`/`ReqURL` 组装（保留 `CountUnknown`/`LocationsTruncatedUnknown` 对旧库 `hit_count=0` 的诚实标记）。
   - `HistoryView` 返回 `present.SafeTaskSummaryDTO`：该类型只是精简的 Task 元数据 DTO（字段与 JSON 名保持不变），字段原样拷贝，不承担掩码职责。
6. **CLI（`internal/cli`）**：
   - 命令保留 `scan`、`rules`、`history`、`version`；默认（无开关）即以原始数据输出 text/table/json/csv/md/html。
   - `--show-secret`、`--report-redaction`（含 `=bool` 和分离 bool）、`--no-report-redaction`、`--report-types`、`--report-keep-types`、`--report-keep-*` 均从参数定义与 help 中移除，落入未知选项分支返回 **退出码 2** 与 stderr 错误，不产生扫描任务或报告输出。
   - `db sanitize` 与 `sanitize` 子命令随 `sqlite.SanitizeSensitiveData` 一并删除，调用按未知命令返回 **退出码 2**。
   - 渲染调用 `report.RenderJSON/RenderCSV/RenderMarkdown/RenderHTML` 与 `RenderText/RenderTable`（均无 `WithConfig` 版本）；`-o` 仍通过 `atomicfile` 原子替换写入。
7. **GUI（`internal/gui`，Windows 原生 walk）**：
   - 已删除 `showSecret` 复选框、`onToggleShowSecret`、12 个报告脱敏复选框与 `redact*` 控件状态、`appState.masked`/`displayWarnings` 等字段。
   - 默认预览 `applyFilter()` 只做级别/置信度/待确认/占位过滤，`resultModel` 第 5 列与 `detailTextFor` 直接显示原始 `Value`、`Context`、`ReqURL`。
   - 历史记录通过 `TaskReport` 载入同一原始模型；导出通过 `writeReportFile` 写出 CSV/JSON/MD/HTML 原始数据（保留各自转义/CSP/防公式注入与原子写入）。
8. **Report / Export（`internal/report`）**：
   - `redaction.go`、`redact_spans.go` 已删除；CSV 渲染与 `csvCell`/`reportLocationText` 非脱敏逻辑迁移到独立的 `internal/report/csv.go`。
   - 所有 `Render*` 函数直接消费传入 `*Report`，不克隆做掩码、不失败改写占位（writer 错误按各渲染器原契约返回）；保留：
     - HTML：`json.Marshal` `<>&` 转义 + `escapeJSONUnsafe` bidi/控制符 `\uXXXX` + `textContent` 渲染 + 每次随机 CSP nonce + 无 `href`/`src`；
     - JSON：`json.Encoder` 标准编码（`SetEscapeHTML(false)`）；
     - CSV：UTF-8 BOM + `encoding/csv` + `csvCell` 公式前缀 `'` 防护（属防注入，不掩码秘密内容）；
     - Markdown/Text/Table：`escapeMD`/`escapeCodeSpan` 转义与 `SanitizeDisplay`/`sanitizeTerminal` 控制字符和双向文本中和（属 SEC-5 展示安全，非脱敏）；Table 的 `truncateCell` 仅为终端 28 列宽排版截断。

### 0.3 MCP 阶段一模块架构（现行有效，Windows 本地 stdio）

```
cormorant-mcp.exe（cmd/cormorant-mcp/main.go 薄入口 → mcp.RunMain）
   │  §7.4.2 六步启动门禁（internal/mcp/run.go）：
   │  ① 词法规范化 → ② 拒绝 CLI/GUI 默认库与显式已存在非 mcp.db 文件
   │  → ③ MkdirAll + 父目录/已有 DB 的 D:P DACL → ④ .instance.lock LockFileEx 非阻塞排他锁
   │  → ⑤ 审计目录/独立 .audit.lock/审计器启动锁内 DACL 复核与尾部半行恢复
   │  → ⑥ app.Open（唯一一次 Runtime，Actor=domain.ActorMCP）+ -wal/-shm DACL 补加固
   ▼
mcp.NewServer（internal/mcp/server.go，官方 go-sdk v1.9.1）
   │  泛型 mcpgo.AddTool 固定顺序注册 11 个工具（--read-only 只注册 8 个查询工具）
   │  显式内嵌 §4/§5 JSON Schema（json.RawMessage）；Logger=nil（不污染 stdout）；
   │  MaxLineLength = 32 MiB（stdio JSON-RPC 帧）
   ▼
Backend 业务门面（internal/mcp/backend.go）
   ├── 参数指针归一化 normalize.go（nil 与显式默认等价、区分显式 0 与省略）
   ├── Scope 权限与字段投影 scopes.go（meta:read / task:ops / raw:findings / raw:evidence）
   │     · include_values=false → value/meta=null；默认 fail_reason=null
   │     · warnings_map.go 默认把原始告警映射为 12 种 [code] 固定短语（n 项）摘要
   ├── 游标与预算 pagination.go + backend.go：接口层内存 keyset（非 SQL Keyset），
   │     所有 SQL 子查询显式传 Limit = rem + 1 递减预算；超限 RESULT_SET_TOO_LARGE 不出部分页；
   │     游标绑定 filter_hash（排序去重后过滤参数），queryCtx 统一超时 QUERY_TIMEOUT
   ├── 内联预检 input_prep.go：原始单条/合计 ≤4 MiB → input.ParseSourceBudgetWarn →
   │     映射 InputSpec（ChunkText，保留 SubPath/HTTP/ByteBase）→ 单条 ≤4 MiB / 累计 ≤32 MiB，
   │     全部在 CreateTask 之前完成；提交失败用 Cancel 收敛残留 Pending 任务
   ├── 路径安全 paths.go（纯词法 L1–L5 与白名单预判优先）+ acl_windows.go（平台元数据/DACL）：
   │     预判在 lstat/attrs 前 0 触盘拦截白名单外路径；紧邻 StartScan 前 RecheckFinalPaths
   ├── 只读 Service 调用：复用既有 Service 方法 + read_api.go 新增 GetFinding/GetEvidence/ListEvidenceByFinding
   │     薄封装（均走 withTx 与既有仓储接口，Domain/SQLite schema/runner 零改动）
   └── 明文读取审计 authz.go（fileAuditSink，模型 B）：
         接口 auditSink{ AppendAndSync(line []byte) error }；Backend 仅在审计返回 nil 后返回明文。
         独立长驻 lockF 锁住 <auditDir>/.audit.lock（LockFileEx），每次临界区短暂以 O_RDWR（无 O_APPEND）
         打开活跃数据文件，锁内 Seek(0, SeekEnd)→Write→（部分写回滚 Truncate+Sync）→Sync→Close→unlockFn。
         超容时 AppendAndSync 直接 return s.rotateLocked(f, line) 移交全部所有权（lock/句柄唯一收尾出口）。
         11 个函数值注入字段仅用于同包测试故障注入；归档 MoveFileEx 无替换标志 + 序号锁内分配防覆盖。

平台文件拆分（跨平台编译、Windows 专属安全能力）：
- acl_windows.go / acl_other.go：DACL 施加与回读（Owner 白名单、GetAce 内核 ACE 类型 + SDDL 片段交叉核对）、
  MoveFileEx 防覆盖移动与 isTargetExistsErr（80/183）、GetFileAttributes/GetLongPathName 平台属性与长路径辅助；
  _other.go 同名返回“不支持的平台安全能力”错误。
- instance_lock_windows.go / instance_lock_other.go：acquireInstanceLock（LockFileEx FAIL_IMMEDIATELY 不重试）、
  lockAuditHandle/unlockAuditHandle（unlockFn 委托）/lockAuditStartupHandle（启动 2s 有界重试窗口）。
- run.go 在 runtime.GOOS != "windows" 时直接 stderr 报错并非零退出（v1 仅支持 Windows 运行）。
```

---

## 1. 早期设计原则（历史草案保留，标注现行适用性）

1. 一切输入归一化为统一片段/来源语义后进入规则引擎（现行实现为 `input.Chunk` + `HTTPMeta`，非早期 `Flow` 结构名）。
2. 规则与输入解耦；只在边界做 I/O；核心规则校验可纯内存测试。
3. 默认只读：不发攻击包、不做利用、不主动扫描目标；无动态执行。
4. 单文件交付：`CGO_ENABLED=0` 纯 Go 可编译（SQLite 驱动与 JS 解析均为纯 Go）。

## 2. 早期总体架构示意（历史草图）

> 下列图中的 `internal/har`、`internal/source`、`internal/proxy`、`Web UI`、`MCP Server` 为早期规划模块名；当前真实模块对应见 §0.1（`internal/input`、`internal/engine`、`internal/service`、`internal/store/sqlite`，GUI 为原生 walk；MCP 为 `cmd/cormorant-mcp` + `internal/mcp`，见 §0.3；Web/HTTP 代理未实现）。

```
HAR 文件 / 文件目录 ──→ 输入解析层 ──→ 引擎（规则候选 → 校验 → 原始上下文 → 归一化/去重）──→ Service/Store ──→ CLI / 原生 GUI / Report
```

## 3–6. 早期模块与接口伪代码修正（脱敏字段已清理）

早期伪代码中的 `Finding` 现在按 Raw-First 统一语义理解（真实定义见 `internal/engine/engine.go` 与 `internal/domain/finding.go`）：

```go
// 现行 engine.Finding（简化展示核心字段；Normalized 与 RawCount 为内部统计/指纹字段，json:"-"）
type Finding struct {
    Fingerprint string     `json:"fingerprint"`
    RuleID      string     `json:"rule_id"`
    Type        string     `json:"type"`
    Value       string     `json:"value"` // 原始提取值（Raw-First，唯一值字段；无 ValueMasked/RawValue 双字段）
    Confidence  int        `json:"confidence"`
    Count       int        `json:"count"`
    Locations   []Location `json:"locations"`
}

// 现行 engine.Location（Context/ReqURL 直接为原始内容）
type Location struct {
    Source     string `json:"source"`
    Path       string `json:"path,omitempty"`
    JSONPath   string `json:"json_path,omitempty"`
    Line       int    `json:"line,omitempty"`
    Column     int    `json:"column,omitempty"`
    Context    string `json:"context,omitempty"`
    Part       string `json:"part,omitempty"`
    ReqMethod  string `json:"req_method,omitempty"`
    ReqURL     string `json:"req_url,omitempty"`
    ByteOffset *int64 `json:"byte_offset,omitempty"`
}
```

去重与并发原则保留：HMAC 指纹用于聚合，不按任务跨库合并（`Finding` 按 `TaskID` 独立归属）；区间消歧优先级高者胜出；规则对象只读复用。

## 7. 数据流细节（早期草案步骤与现行对应）

1. 输入层解析为片段并附来源元数据（HAR `PartReqURL/PartReqHeaders/...`、文件文本 `PartText`）。
2. 编码转换与解压（GB18030 → UTF-8、base64/gzip/br 等受预算限制）。
3. 规则调度与 `Validate`/`ValidateAll` 校验；JS 文件额外经 `jsanalyzer` AST 分析产出 `js_api_endpoint`。
4. `MinConfidence`/`HideTentative` 过滤与区间消歧（仅影响哪些候选成为 Finding，不再用于在上下文里挖星号）。
5. 生成 HMAC 指纹并按指纹聚合 `Count`/`Locations`/`Meta`。
6. Service 将原始 `Value`/`Context`/`ReqURL` 组装为不可变 `domain.Finding` 与 `domain.Evidence`，短事务批量持久化到 SQLite，并发布原始 Session 快照。
7. CLI/GUI/History/Export 直接消费上述原始数据，不再存在“持久化掩码视图 vs 会话原始视图”两套数据。

## 8. 目录结构（现行真实结构摘要）

```
cormorant/
├── cmd/cormorant/  cmd/cormorant-gui/  cmd/cormorant-mcp/
├── internal/
│   ├── app/  cli/  gui/  present/
│   ├── mcp/  (backend.go, server.go, run.go, authz.go, paths.go, acl_*.go, instance_lock_*.go, ...)
│   ├── service/ (含 read_api.go 只读门面)  domain/  fingerprint/  secretstore/
│   ├── engine/  jsanalyzer/  jsgrammar/  rule/  input/
│   ├── report/  atomicfile/  security/
│   └── store/  (memory/  sqlite/)
├── testdata/  docs/  go.mod  README.md
```

（`internal/web`、HTTP 代理目录当前均不存在；MCP 已落地于 `cmd/cormorant-mcp` 与 `internal/mcp`，不改动 `internal/cli` 命令分发。）

## 9–10. 部署形态与扩展点（现行可用 vs 规划）

| 形态 | 状态 | 命令 / 说明 |
|---|---|---|
| 一次性扫描 CLI | **已实现** | `cormorant scan <路径...>` / `--text` / `-`；支持 `--format`、`-o`、`--json` |
| 历史查询 CLI | **已实现** | `cormorant history [--json] [-n N]` |
| 规则列表 / 版本 | **已实现** | `cormorant rules [--json]`、`cormorant version` |
| Windows 原生 GUI | **已实现** | `cormorant-gui.exe`（无浏览器、无本地 HTTP 服务） |
| 本地数据库与历史回溯 | **已实现** | SQLite（schema v4），位置由 `CORMORANT_DB` / `CORMORANT_SECRET_DIR` 或平台数据目录决定 |
| MCP stdio Server（阶段一） | **已实现（仅 Windows 运行）** | `cormorant-mcp.exe`（构建 `CGO_ENABLED=0 go build -trimpath -o cormorant-mcp.exe ./cmd/cormorant-mcp`）；11 个工具（`--read-only` 下 8 个），默认独立 `mcp.db` + Scope 最小披露 + 审计先于明文 + L1–L5 白名单（§0.3 与 `README.md`） |
| HTTP 代理 / Web UI | **未实现（规划）** | 不在当前阶段范围内 |

扩展原则：

- **加规则**：在 `internal/rule/` 增加规则与 `Validate`，注册进 `registry.go`（不设置 `Mask` 字段——该字段已删除）；补正反例测试。
- **加输入源**：在 `internal/input/` 解析为 `Chunk`/`HTTPMeta`，提供原始 `ReqURL` 与来源定位，不在输入层做掩码。
- **加输出格式**：在 `internal/report/` 直接基于 `report.Report` 渲染原始数据，并保留该格式的编码/转义/防注入措施（HTML 转义与 CSP、JSON 编码、CSV 公式防护属于必须保留的安全措施）。

## 11. 关键取舍记录（ADR 摘要，Raw-First 更新）

| 决策 | 结论（Raw-First 现行） | 原因 |
| --- | --- | --- |
| 是否做 Burp 插件 | 不做 | 独立程序 + 离线 HAR 导入已覆盖 |
| 是否存完整原始响应体到 DB | 不整存完整响应体 | 体积大；只持久化提取的原始 `Finding.Value` 与 `Evidence.Context`/`ReqURL` 及元数据 |
| 是否默认写入原始值到 DB | **是（Raw-First）** | 安全测试复核与历史证据需要原始凭据与上下文；本地数据库与导出文件由用户负责保护，不自动外发 |
| 是否默认对外输出原始值 | **是（CLI/GUI/History/Report 全部默认原始）** | 取消双视图与脱敏开关后语义唯一，杜绝多套处理路径不一致 |
| 旧库脱敏列是否直接 DROP | **否** | `value_masked`/`context_masked` 物理列保留以兼容旧库 `NOT NULL` 与既有读取，新数据直接写入这些列，读取不做二次掩码 |
| 是否用 CGO SQLite / CGO 解析 | 否 | 纯 Go 驱动与纯 Go `jsgrammar`，支持 `CGO_ENABLED=0` 单文件构建 |
