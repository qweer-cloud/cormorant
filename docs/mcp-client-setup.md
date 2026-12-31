# Cormorant MCP 客户端连接指南（Windows stdio）

> 适用对象：Cormorant MCP 阶段一（已通过独立代码验收并封板，11 个工具）。
> 本文所有路径、参数范围、自检脚本、退出码与报错文本均依据当前仓库真实源码（`internal/mcp/run.go`、`internal/mcp/server.go`、`paths.go`）并在本机 Windows 环境用真实 `cormorant.exe mcp` 运行验证。
> 下文示例中的仓库绝对路径为 `C:\Users\<你的用户名>\Desktop\cormorant`。在你自己的机器或客户端配置里使用时，请将其替换为实际安装目录。

---

## 1. 二进制、启动命令与工作目录

| 项目 | 实际值 / 规则 |
|---|---|
| 可执行文件当前位置 | `C:\Users\<你的用户名>\Desktop\cormorant\cormorant.exe`（纯 Go、`CGO_ENABLED=0` 单文件二进制） |
| 如需重新构建（不修改源码） | 在仓库根目录执行：`$env:CGO_ENABLED=0; go build -trimpath -ldflags="-H windowsgui" -o cormorant.exe ./cmd/cormorant` |
| 启动命令格式 | `cormorant.exe mcp [参数...]`（`mcp` 子命令后所有参数均为 `--flag` 形式，支持 `--flag value` 与 `--flag=value` 两种写法，配置数组中推荐 `--flag`, `value` 分开写） |
| 传输方式 | **本地 stdio**：stdin/stdout 走换行分隔的 JSON-RPC 帧（单行最大 32 MiB）。**不监听任何 TCP/HTTP 端口**，不建立网络服务。 |
| stdout 纯净性 | stdout **只输出 JSON-RPC 帧**。成功启动后**不会打印任何启动横幅**，没有请求时会安静地等待 stdin。所有启动诊断、知情提示、错误详情和退出统计只写 **stderr**。 |
| 工作目录（`cwd`） | 服务端启动时读取进程当前工作目录 `os.Getwd()` 作为 `startCWD`。① `--allow-read-root` **不支持相对路径**（必须是盘符绝对路径）；② `analyze` 的 `paths` 允许相对路径，但相对于服务端进程的 `startCWD` 解析；③ `--db` 传相对路径时也相对于 `startCWD` 解析（随后做词法检查）。**强烈建议 `--db` 与 `--allow-read-root` 一律使用盘符绝对路径**，不要依赖客户端工作目录。 |
| 支持的协议版本 | 官方 `github.com/modelcontextprotocol/go-sdk@v1.9.1`，支持 SDK 覆盖的版本（已实测 `2025-11-25` 握手与 `2026-07-28` 默认协议均正常，工具 Schema 在默认与 `2025-11-25` 协议下均校验通过）。 |
| 支持运行平台 | **v1 仅支持 Windows 运行**（依赖 Windows `LockFileEx` 与 NTFS DACL 安全机制）。非 Windows 虽能交叉编译通过，但启动会立即报错并以非零退出码拒绝运行。 |

### 关于工作目录的特别提醒

很多 MCP 客户端**不支持或不保证**在配置里设置 `cwd`，默认工作目录可能是客户端安装目录、用户主目录或系统目录。因此：

- 不要假设 `analyze` 传 `"paths": ["cases\\01_plain_url"]` 能在任意客户端下自动指向仓库的 `testdata`；
- 在 Prompt 中让 Agent 调用 `analyze` 时，优先要求 Agent **传绝对路径**（本指南与验收文档中的示例均使用绝对路径）；
- 如果确实要给客户端配 `cwd`，该字段是否生效取决于客户端自身实现（见第 4 节字段适配说明）。

---

## 2. 数据库、密钥与审计文件位置

### 2.1 默认数据库位置（不传 `--db`）

MCP **不会读取 `CORMORANT_DB` 作为默认目标库**（`CORMORANT_DB` 只被加入启动拒绝名单，防止 GUI/CLI 环境变量把 MCP 引到共享库上）：

- 设置了 `CORMORANT_SECRET_DIR`（去首尾空白后非空）时：
  **默认 DB = `<CORMORANT_SECRET_DIR>\mcp\mcp.db`**（放在独立 `mcp` 子目录，不会覆盖 `<CORMORANT_SECRET_DIR>\cormorant.db`）。
- 未设置 `CORMORANT_SECRET_DIR` 时：
  默认 DB = **`%LOCALAPPDATA%\Cormorant\mcp\mcp.db`**（即环境变量 `LOCALAPPDATA` 指向目录下的 `Cormorant\mcp\mcp.db`，通常是 `C:\Users\<你的用户名>\AppData\Local\Cormorant\mcp\mcp.db`）。
- 若 `CORMORANT_SECRET_DIR` 与 `LOCALAPPDATA` 都为空：启动失败退出（退出码 1），提示必须显式传 `--db`。

> 建议：客户端 `env` 的环境继承行为不统一（有的客户端只传递白名单变量）。**在客户端配置的 `env` 中显式写 `CORMORANT_SECRET_DIR`，或显式传 `--db`**，可以保证数据库位置可预期。

### 2.2 HMAC 密钥目录（影响 `fingerprint_id` 跨库可比性）

MCP 通过 `app.Open` → `secretstore.LoadFingerprintService()` 读取 HMAC 密钥：

- 密钥目录取 `CORMORANT_SECRET_DIR`（未设置时为 `%LOCALAPPDATA%\Cormorant`）。
- 若想让 MCP 与 CLI/GUI 计算出的同一规则 `fingerprint_id` 数值一致：让 MCP 与 CLI/GUI 使用同一个 `CORMORANT_SECRET_DIR`（或都不设，共用 `%LOCALAPPDATA%\Cormorant`）。此时指纹值相同，但**指纹聚合统计仍各自按库累计、互不相等**，历史任务也互不可见。
- 若给 MCP 设置独立的 `CORMORANT_SECRET_DIR`（例如验收专用目录）：密钥与 DB 都完全隔离，互不干扰；但同一秘密在该库与 CLI/GUI 库中的 `fingerprint_id` 数值会不同。首次使用新密钥目录时，`secretstore` 会自动生成初始密钥文件。

### 2.3 如何指定独立数据库 `--db`

示例：`--db`, `D:\mcp-data\mcp.db`。

启动硬规则（任一不满足立即非零退出，不打开 SQLite）：

1. **拒绝命中以下 3 个受保护路径集合**（大小写不敏感、规范化比较）：
   - `a)` 环境变量 `CORMORANT_DB` 非空时指向的规范化路径；
   - `b)` `<CORMORANT_SECRET_DIR>\cormorant.db`（未设 `CORMORANT_SECRET_DIR` 时即默认数据目录下的 `cormorant.db`）；
   - `c)` `%LOCALAPPDATA%\Cormorant\cormorant.db`。
2. **拒绝 `--db` 显式指向的已存在非 `mcp.db` 文件名文件**：首版只允许打开“尚不存在的新目标 DB”或“文件名恰为 `mcp.db` 的既有文件”。例如已存在的 `backup.db`、`gui-copy.db`、外部改名库都会被直接拒绝。
   - 注意文件名规则简单确定：如果把外部库改名为 `mcp.db` 再放入，规则不拦文件名但启动恢复会把其中残留 `running` 行改为 `failed(interrupted)`，**请勿把非 MCP 专用库改名喂给 MCP**。
3. 数据库父目录不得含 reparse point（junction 等）分量；启动时显式 `os.MkdirAll` 建目录并施加 `D:P` 受保护目录 DACL（仅 `SYSTEM` 与当前用户）。请确保父目录路径本身位于你预期收紧权限的专用目录（默认 `...\mcp` 子目录天然满足）。
4. 父目录下会生成永久保留的实例锁文件 **`<mcp.db 完整路径>.instance.lock`**：
   - 该文件**运行期永不删除/替换**，进程退出后文件本身仍然留在磁盘上属正常现象——**文件存在 ≠ 仍被锁定**，请勿手动删除它（删除重建会破坏多实例锁语义）。

### 2.4 审计文件位置

- 默认审计目录：`<DB 所在目录>\audit\`，默认活跃文件 `<DB 所在目录>\audit\mcp-audit.jsonl`，跨进程锁文件 `<DB 所在目录>\audit\.audit.lock`。
- `--audit-log <path>` 可指定自定义活跃审计文件路径（`.audit.lock` 固定放在其所在目录）。
- **自定义已存在父目录边界**：若 `--audit-log` 指向一个**已存在的**目录，MCP **绝不修改该目录的 DACL/Owner**，只读回读要求非 NULL/非空 DACL 且无 Deny ACE 且全部 Allow ACE（含继承 ACE）的 SID ⊆ `{SYSTEM, 当前用户}`，不满足则拒绝启动。因此日常使用建议直接用默认 `<dbDir>\audit\` 专用目录，或让 MCP 新建尚不存在的目录。

---

## 3. 权限参数与常用启动参数

### 3.1 `--read-only`、`--allow-raw` 与 Scope

| 参数组合 | `tools/list` 工具数 | 行为与说明 |
|---|---|---|
| 默认（都不传） | **11** | 注册全部 11 个工具。`raw:findings`（L1）与 `raw:evidence`（L2）默认关闭：默认响应里 Finding `value`/`meta` 为 `null`，`get_evidence` 返回 `PERMISSION_DENIED`，`fail_reason` 为 `null`，`warnings` 为受控 `[CODE]` 摘要。`analyze`/`cancel_task` 可调用本地任务创建与取消（受 `task:ops` 与路径白名单约束）。 |
| `--read-only` | **8**（无 `analyze`、`cancel_task`、`mark_finding_status`） | **仅工具注册层**不注册写工具。`tools/list` 排序后为：`check_report_gate`、`get_evidence`、`get_finding`、`get_task_status`、`list_finding_status`、`list_findings`、`list_rules`、`list_tasks`。若客户端仍强行调用未注册的 `analyze`，服务端返回 **JSON-RPC 协议错误 `-32602`（`unknown tool "analyze"`）**，不是 `isError=true` 业务错误信封。**注意：这不表示数据库只读**——进程仍正常打开 SQLite（读写模式、执行迁移/恢复/写锁文件与审计文件），且仍受单实例锁约束（同一 `mcp.db` 不能被第二个 `--read-only` 或普通实例同时打开）。 |
| `--allow-raw` | 默认 11（与 `--read-only` 同用则为 8） | 组合别名，等价于**同时**开启 `--allow-raw-values` 与 `--allow-raw-evidence`。开启后 `include_values=true`、`get_evidence` 及授权 `include_fail_reason=true` 仍须工具参数**显式传 `true` 才会返回原文**（不捆绑默认披露）。开启 `--allow-raw-values`（或 `--allow-raw`）时启动会在 stderr 打印知情提示。 |
| `--allow-raw-values`（单开） | 11 | 仅开 `raw:findings`：允许 `include_values=true` 与 `include_fail_reason=true`；`get_evidence` 仍返回 `PERMISSION_DENIED`（`required_scope="raw:evidence"`）。 |
| `--allow-raw-evidence`（单开） | 11 | 仅开 `raw:evidence`：允许 `get_evidence`；`include_values=true` 仍返回 `PERMISSION_DENIED`（`required_scope="raw:findings"`）。 |

工具另有等级划分：`read`（只读查询：`get_task_status`、`list_tasks`、`list_findings`、`get_finding`、`list_rules`、`list_finding_status` 双状态只读、`check_report_gate` 报告门禁只检查）、`write`（改状态：`cancel_task`、`mark_finding_status` 双状态标记/门禁写 ready）、`sensitive`（`analyze` 按指定路径读白名单内本地文件提取秘密落库；`get_evidence` 返回原始证据明文）。等级只决定工具是否暴露，原始值披露仍由上面的 raw scope 决定：如 `list_findings` 虽是 `read`，`include_values=true` 仍须 `--allow-raw-values`，默认只返回元数据。

可选启动参数 `--mcp-profile=readonly|standard|full` 按等级控制暴露范围（非法值启动报错退出）：

启动失败排查：进程非零退出时诊断写入 exe 同目录 `cormorant-mcp.log`（追加、超过 1MiB 截断；`--log <path>` 改位置、`--log=off` 关闭；只含已脱敏诊断行，无秘密值）。客户端报 `Connection closed` 且无 stderr 日志时先看该文件。

| 取值 | `tools/list` 工具数 | 说明 |
|---|---|---|
| `standard`（默认，不传即此） | 11（与 `--read-only` 同用则为 8） | 与既有行为完全一致，全部等级按既有 scope 规则注册。 |
| `readonly` | **7**（仅 `read` 工具） | `analyze`、`cancel_task`、`get_evidence`、`mark_finding_status` 不注册：列表不可见，强行调用返回 `-32602` unknown tool。比 `--read-only` 更严（多去掉 `get_evidence`）；两者同用取更严，仍为 7。注意 `readonly` 本身不授予也不禁止 raw scope：若同时开 `--allow-raw-values`，`list_findings` 显式 `include_values=true` 仍会返回原始值；想要纯元数据查询就不要叠加 `--allow-raw*`。 |
| `full` | 11 | 显式全部等级，当前工具集下与 `standard` 可见性相同。与 `--read-only` 语义冲突（一个要全部、一个移除写任务工具），同用启动报错，请只保留其一。 |

### 3.2 路径白名单与资源参数

| 参数 | 默认值 / 允许范围 | 说明 |
|---|---|---|
| `--allow-read-root` | 默认不配置任何根；可重复传入 | **必须是已存在的盘符绝对路径真实目录**（如 `C:\cases` 或 `C:/cases`；正斜杠与反斜杠经 `lexicalNormalize` 均支持，JSON 字符串里用 `\\` 或 `/` 均可）。相对路径、不存在目录、junction/reparse 目录或祖先含 reparse 会在启动阶段直接拒绝启动。**未配置任何 `--allow-read-root` 时，内联 `inputs` 分析照常可用，`analyze` 传 `paths` 一律返回 `PATH_FORBIDDEN`（`reason="outside_allowed_roots"`）**。 |
| `--max-running` | 默认 `4`，须 `>=1` | 允许同时处于 `pending`+`running` 的任务数上限，达到上限 `analyze` 返回 `TOO_MANY_RUNNING_TASKS`。 |
| `--max-query-rows` | 默认 `2000`，范围 `100..50000` | 单次 `list_tasks`/`list_findings` 内存 keyset 查询行数硬预算（SQL `Limit=rem+1`）。超限返回 `RESULT_SET_TOO_LARGE`，**不返回截断部分页**。 |
| `--query-timeout` | 默认 `5s`，范围 `1s..30s` | 工具数据库查询统一超时（Go duration 格式，如 `5s`、`10s`），超时返回 `QUERY_TIMEOUT`。 |
| `--min-confidence` | 默认 `0`，范围 `0..100` | 引擎最低置信度阈值（**启动全局配置**）。调高会全局丢弃低于该值的候选（影响低置信 `location_reference`/`configured_url`/`bare_url_reference` 等）。验收样本预期默认在 `0` 下测量，若希望保留全部低置信观察项请保持默认 `0`；想只看高置信端点，建议 Agent 在 `list_findings` 参数里传 `min_confidence` 或根据 `match_confidence`/`meta.source_kind` 筛选，而不是改启动全局阈值。端点分档：HAR 实测与真调用（JS fetch、Python requests.post 等）88 起，裸字面量（注释/配置/赋值里的路径）最高 66；阈值建议 ≤60 保留裸字面量线索，70 只筛真调用/HAR 高置信接口。 |
| `--hide-tentative` | 默认 `false` | 启动全局丢弃 `tentative`（待确认）线索。样本中 `location_reference`、`configured_url`、部分 `bare_url_reference` 的 `tentative=true`，开启后这些会被过滤，因此核对完整样本预期时请保持 `false`。 |
| `--no-context` | 默认 `false` | 引擎不生成上下文片段（开启后 `Evidence.context` 可能为空字符串，影响证据复核；**默认应保持 `false`**）。 |
| `--audit-max-bytes` | 默认 `16 MiB`（`16777216`），范围 `65536..1073741824` | 活跃审计文件超容后轮转大小阈值（字节整数）。 |
| `--audit-keep-files` | 默认 `3`，范围 `1..2000` | 归档审计文件保留个数上限，超龄归档由 `removeFn` 删除。 |

---

## 4. 可直接复制的客户端配置示例（不同格式）

不同 AI 客户端的配置格式**并不统一**。下面分别给出通用 JSON（最常见 `mcpServers` 约定）、`servers` + `type` 风格（部分 IDE 的 `mcp.json`）和 TOML 风格示例。

### 4.1 各客户端需要自行适配的字段对照

| 字段 / 项 | 是否通用 | 适配说明 |
|---|---|---|
| 根节点名 | **客户端相关** | 常见为 `"mcpServers"`；部分 IDE 使用 `"servers"`；部分 CLI 工具用 TOML 的 `[mcp_servers.xxx]`。请查客户端官方 MCP 配置文档。 |
| `command` | 基本通用 | `cormorant.exe` 的绝对路径字符串（args 第一项必须是 `"mcp"`）（支持中文/空格路径，JSON 中反斜杠写 `\\` 或用 `/`）。 |
| `args` | 基本通用（**必须是字符串数组**） | 不要写成一整段命令字符串 `"--db xxx --allow-raw"`；必须是 `["--db", "...", "--allow-raw"]` 逐项分开。 |
| `env` | 键值对象通用，**合并行为客户端相关** | 有些客户端把 `env` 与父进程环境合并，有些只传递 `env` 中列出的变量。为避免环境被裁剪导致路径异常，示例中显式给出 `CORMORANT_SECRET_DIR` 并建议显式 `--db`；如果客户端会完全替换环境，请确认保留系统必要变量（如 `SystemRoot`、`LOCALAPPDATA`）。 |
| `cwd` / `workingDirectory` | **客户端相关（可选）** | 有的客户端字段叫 `cwd`，有的叫 `workingDirectory`，有的不支持。不依赖它，全程用绝对路径。 |
| `"type": "stdio"` | **客户端相关** | 在 `mcpServers` 约定中通常省略 `type`；在部分 `servers` 配置里要求显式写 `"type": "stdio"`。 |
| 启动/请求超时字段 | **客户端相关** | 有的叫 `startupTimeoutMs`/`timeout`/`startup_timeout_sec` 等。服务端正常启动在百毫秒级（首次初始化密钥+建库亦在 1 秒量级），如客户端默认超时过短可设为 15–30 秒（单位按客户端要求）。 |
| 直接 argv 启动（无配置文件） | 通用 | 如果客户端通过 UI 表单添加 MCP Server，填写：Transport = `stdio`（或 Standard Input/Output），Command = 二进制绝对路径，Arguments = 逐项参数，Environment = `CORMORANT_SECRET_DIR=...`。 |

### 4.2 配置示例 A：通用 `mcpServers` JSON —— 默认谨慎权限（推荐先用这套连上）

适用于典型支持 `mcpServers` 的桌面客户端。这套配置：默认 L0 最小披露（`value`/`meta` 为 `null`），允许扫描验收样本目录路径，任务可正常创建/取消：

```json
{
  "mcpServers": {
    "cormorant": {
      "command": "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\cormorant.exe",
      "args": [
        "mcp",
        "--db", "D:\\mcp-data\\mcp.db",
        "--allow-read-root", "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\testdata\\mcp-acceptance"
      ],
      "env": {
        "CORMORANT_SECRET_DIR": "C:\\mcp-secret"
      }
    }
  }
}
```

> 上面 `C:\mcp-secret` 与 `D:\mcp-data` 请改成你本地已存在（或允许 MCP 创建）的盘符目录；如果目录父盘符不同导致路径不存在，`--db` 的父目录会自动创建，`CORMORANT_SECRET_DIR` 建议先 `New-Item -ItemType Directory -Force C:\mcp-secret` 建好。
> 为了验收方便，也可以把 `--db` 和 `CORMORANT_SECRET_DIR` 都指到同一个临时验收根目录下，例如 `--db` = `C:\mcp-accept\db\mcp.db`、`CORMORANT_SECRET_DIR` = `C:\mcp-accept\sec`。

### 4.3 配置示例 B：开启 `--allow-raw` 的完整 Raw 读取（验收 Task 4 第二组用）

与示例 A 结构相同，只需在 `args` 中增加 `"--allow-raw"`：

```json
{
  "mcpServers": {
    "cormorant": {
      "command": "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\cormorant.exe",
      "args": [
        "mcp",
        "--db", "C:\\mcp-accept\\raw\\mcp.db",
        "--allow-read-root", "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\testdata\\mcp-acceptance",
        "--allow-raw"
      ],
      "env": {
        "CORMORANT_SECRET_DIR": "C:\\mcp-accept\\sec-raw"
      }
    }
  }
}
```

### 4.4 配置示例 C：`--read-only`（只暴露 8 个查询工具）

完整独立配置如下（如需叠加 `--allow-raw`，在 `args` 数组末尾再加一项 `"--allow-raw"` 即可，两者相互独立）：

```json
{
  "mcpServers": {
    "cormorant": {
      "command": "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\cormorant.exe",
      "args": [
        "mcp",
        "--db", "C:\\mcp-accept\\ro\\mcp.db",
        "--allow-read-root", "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\testdata\\mcp-acceptance",
        "--read-only"
      ],
      "env": {
        "CORMORANT_SECRET_DIR": "C:\\mcp-accept\\sec-ro"
      }
    }
  }
}
```

### 4.5 配置示例 D：`servers` + `"type": "stdio"` 风格（部分 IDE 的 `mcp.json`）

> 根节点 `"servers"` 与 `"type"` 字段为这类客户端的特定约定，请以你所用客户端文档为准：

```json
{
  "servers": {
    "cormorant": {
      "type": "stdio",
      "command": "C:/Users/<你的用户名>/Desktop/cormorant/cormorant.exe",
      "args": [
        "mcp",
        "--db", "C:/mcp-accept/raw/mcp.db",
        "--allow-read-root", "C:/Users/<你的用户名>/Desktop/cormorant/testdata/mcp-acceptance",
        "--allow-raw"
      ],
      "env": {
        "CORMORANT_SECRET_DIR": "C:/mcp-accept/sec-raw"
      }
    }
  }
}
```

注：路径中使用正斜杠 `/` 在 JSON 中无需转义，Windows 下 Go 路径规范化同样接受（本配置风格路径已按同一 `lexicalNormalize` 规则处理）。

### 4.6 配置示例 E：TOML 风格（部分 CLI Agent 客户端）

> 表名与键名随客户端而异（示例采用常见 `[mcp_servers.<name>]` 约定，请按客户端文档核对 `env` 写法是否为内联表）：

```toml
[mcp_servers.cormorant]
command = "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\cormorant.exe"
args = [
  "mcp",
  "--db", "C:\\mcp-accept\\raw\\mcp.db",
  "--allow-read-root", "C:\\Users\\<你的用户名>\\Desktop\\cormorant\\testdata\\mcp-acceptance",
  "--allow-raw"
]
env = { CORMORANT_SECRET_DIR = "C:\\mcp-accept\\sec-raw" }
```

---

## 5. 不依赖任何 AI 客户端的 10 秒自检（已实测）

在配置 AI 客户端之前，先用下面的脚本确认二进制本身、路径权限与 stdio 都能正常工作。该脚本为**纯 ASCII**，可直接粘贴进 Windows PowerShell 窗口执行，也可保存为 `.ps1` 文件运行（纯 ASCII 不受 PowerShell 5.1 无 BOM 编码误解影响）。

```powershell
# Set $BinPath to the actual absolute path of cormorant.exe
$BinPath = "C:\Users\<你的用户名>\Desktop\cormorant\cormorant.exe"
$TmpDir  = Join-Path $env:TEMP ("mcp-smoke-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null
$env:CORMORANT_SECRET_DIR = Join-Path $TmpDir "sec"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $BinPath
$psi.Arguments = 'mcp --db "' + (Join-Path $TmpDir "mcp.db") + '"'
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
$psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
$psi.CreateNoWindow = $true
$p = [System.Diagnostics.Process]::Start($psi)

$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"ps-smoke","version":"1.0"}}}')
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
$p.StandardInput.Flush()
Start-Sleep -Milliseconds 500
$p.StandardInput.Close()
$stdout = $p.StandardOutput.ReadToEnd()
$stderr = $p.StandardError.ReadToEnd()
$p.WaitForExit(10000) | Out-Null

Write-Output ("ExitCode: " + $p.ExitCode)
foreach ($line in ($stdout -split "`r?`n" | Where-Object { $_.Trim() })) {
  $o = $line | ConvertFrom-Json
  if ($o.id -eq 1) { Write-Output ("initialize OK: " + $o.result.serverInfo.name + " " + $o.result.serverInfo.version) }
  if ($o.id -eq 2) { Write-Output ("tools/list OK, count: " + $o.result.tools.Count) }
}
Write-Output ("stderr has audit_stats: " + [bool]($stderr -match "audit_stats lock_first_fail="))
try { Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction Stop } catch { Write-Output ("Temp dir kept for inspection: " + $TmpDir) }
```

**实测预期输出**（原文一致）：

```text
ExitCode: 0
initialize OK: cormorant-mcp 0.3.0
tools/list OK, count: 8
stderr has audit_stats: True
```

说明：脚本写了 3 行 stdin，但中间一行 `notifications/initialized` 是通知（按 JSON-RPC 规范**没有响应**），因此 stdout 只有 **2 行**响应帧（id=1 和 id=2），不是 3 行。关闭 stdin 后服务端正常退出（退出码 0），退出前在 stderr 打印 `audit_stats` 行。

若想自检 `--read-only`：把 `$psi.Arguments` 末尾拼上 `' --read-only'`，则 `tools/list OK, count` 预期变为 `8`。

### 5.1 如何在真实 AI 客户端中确认已实际连接成功

1. 客户端 MCP 面板中 `cormorant` 显示已连接 / Ready，无启动报错。
2. 客户端工具列表里能看到 `cormorant` 提供的 **11 个工具**（`--read-only` 下 **8 个**）：
   - 按名称字典序返回为：`analyze`、`cancel_task`、`check_report_gate`、`get_evidence`、`get_finding`、`get_task_status`、`list_finding_status`、`list_findings`、`list_rules`、`list_tasks`、`mark_finding_status`（SDK 对 `tools/list` 按名称字典序做确定性排序，属设计 §11.3 允许的确定性顺序；`NewServer` 代码内按固定业务顺序注册）。
3. 给 Agent 发一句简单指令验证端到端调用：
   - “请调用 Cormorant 的 `list_rules` 工具，告诉我返回了多少条规则以及 `rule_set_version`。”
   - 正常结果：`isError` 不为 true，`structuredContent.count == 20`，`rule_set_version == "builtin-v1"`。
   - 也可以让 Agent 调 `list_tasks`：空库时 `items` 为 `[]`、`total_matching` 为 `0`、`next_cursor` 为 `null`，仍属正常连接成功。

---

## 6. 启动失败原因怎么查（附实测输出）

### 6.1 排障基本原则

1. **先看 stderr，不要看 stdout**：所有启动拒绝原因都以中文固定前缀写在 stderr，stdout 始终为 **0 字节**（不会输出任何杂散文本）。
2. **退出码**：启动阶段任何门禁/ACL/锁/审计初始化/参数校验失败，进程立即以**退出码 1** 退出（实测在 0.06–0.12 秒内退出，不会挂起等待）。正常 stdio 会话结束（EOF/信号）退出码为 **0**。
3. **客户端里的错误日志位置（客户端相关）**：不同客户端查看 MCP stderr 的位置不同——常见的有“MCP 服务器日志 / Logs 面板”、“输出（Output）→ MCP 日志”、客户端日志目录下的 `mcp*.log`、或在客户端开发者工具/终端中查看。如果客户端只显示笼统的 `connection closed` / `server exited with code 1` / `failed to start MCP server`，请到其 stderr 日志里找 `拒绝启动：` 或 `启动参数解析失败:` 开头的行。
4. **手动运行也会“静默”**：如果直接在终端里运行 `cormorant.exe mcp`，进程启动成功后会**没有任何屏幕输出地等待 stdin**，这是 stdio 服务的正常状态，不是卡死。验证请用第 5 节脚本或客户端连接；手动测试时关闭 stdin（如管道输入后 EOF）即可正常退出。

### 6.2 常见启动拒绝实测对照表（以下 5 行均为本机真实执行实测结果）

| 触发场景 | 退出码 | stdout 字节数 | 耗时 | stderr 实际原文（已核对） |
|---|---:|---:|---:|---|
| `--db` 指向 `<CORMORANT_SECRET_DIR>\cormorant.db`（CLI/GUI 默认库） | 1 | 0 | ~0.12s | `拒绝启动：目标数据库路径命中 CLI/GUI 默认库或受保护 CORMORANT_DB 路径，绝不共享打开` |
| `--db` 传驱动器相对路径 `C:foo\mcp.db` | 1 | 0 | ~0.09s | `拒绝启动：数据库路径词法检查未通过（reason=drive_relative）` |
| `--allow-read-root` 传相对路径 `relative\root` | 1 | 0 | ~0.07s | `拒绝启动：--allow-read-root 白名单根检查失败: 白名单根必须是盘符绝对路径` |
| `--max-query-rows 50`（低于 100） | 1 | 0 | ~0.08s | `启动参数解析失败: --max-query-rows 必须在 100..50000 范围内` |
| `--db` 指向已存在的 `gui-copy.db`（非 `mcp.db` 名） | 1 | 0 | ~0.06s | `拒绝启动：--db 显式指向的已存在文件不是 MCP 专用 mcp.db 文件名` |

### 6.3 其他常见启动失败原因（代码固定格式 / 阶段一进程测试已验证）

- **第二个实例指向同一个 `mcp.db`**：退出码 1，立即退出（实测约 0.06s，<2s 设计要求），stderr 含前缀：
  `拒绝启动：已有另一个 cormorant-mcp 实例持有该数据库的实例锁，或实例锁文件检查/加固失败: ...`
  - 处理：关闭已连接该库的其他 MCP 客户端/残留 `cormorant.exe mcp` 进程后重试；**不要删除 `.instance.lock` 文件**。注意：`.instance.lock` 在进程退出后依然存在于磁盘，不能单凭“看到锁文件”判断被占用。
- **`--allow-read-root` 指向 junction / 不存在目录 / 路径分量含 reparse point**：退出码 1，stderr 以 `拒绝启动：--allow-read-root 白名单根检查失败:` 开头（提示白名单根必须真实非链接目录，请传真实物理目录路径）。
- **`--audit-log` 指向权限不满足要求的已存在自定义目录**：退出码 1，stderr 以 `拒绝启动：审计器初始化/ACL 复核/尾部恢复失败:` 开头（MCP 不擅自修改已有目录 ACL，改用默认 `<dbDir>\audit\` 或由用户预先配置合规 ACL 后重试）。
- **残留运行中任务与恢复**：只有拿到实例锁并进入第 6 步 `app.Open` 后，MCP 自己的库才会执行启动恢复（把上次异常退出遗留的 `running` 行恢复为 `failed` 且 `fail_reason` 含 `interrupted`）。第二实例因为卡在第 ④ 步实例锁，**不会触碰数据库，也不会误改正在运行的任务状态**。

### 6.4 区分三类错误（Agent 排错时也用得上）

连接成功后调用工具时，错误有三种完全不同的载体，不要把它们混为一谈：

| 类型 | 协议层表现 | 内容形态 | 例子 |
|---|---|---|---|
| **1. JSON-RPC 协议/工具名错误** | 返回顶层 `"error"`（**没有 `result`**），客户端 SDK 通常抛 Go/RPC error 或显示 RPC 错误 | `{"jsonrpc":"2.0","id":...,"error":{"code":-32602,"message":"unknown tool \"analyze\""}}` | 在 `--read-only` 下强行调用未注册的 `analyze`（已实测返回 `-32602`） |
| **2. Cormorant 业务错误信封** | `result.isError == true`，无业务 `structuredContent` | `result.content[0].text` 是一段 JSON 文本，解析后为 `{"error":{"code","message","retryable","details"}}` | `PERMISSION_DENIED`、`TASK_NOT_FOUND`、`AUDIT_UNAVAILABLE` 等 22 个固定 code |
| **3. 基础入参 JSON Schema 校验失败** | `result.isError == true`（SDK 包装） | `result.content[0].text` 是英文校验说明，**不是** `{"error":...}` JSON 结构，通常以 `validating "arguments":` 开头 | 传了 Schema 未定义的参数（如 `custom_matcher`）、`limit: 0` 触发 `minimum:1` 等 |

---

## 7. 快速参考：验收样本专用最小配置

后续《真实使用验收步骤与预期结果》（`docs/mcp-usage-acceptance.md`）默认使用两组配置（路径请替换为你机器的实际路径，确保 `--allow-read-root` 与 `--db` 的父目录无 junction）：

- **A 组（默认 L0）**：`args` 为 `["--db", "<验收隔离目录>\\l0\\mcp.db", "--allow-read-root", "<仓库绝对路径>\\testdata\\mcp-acceptance"]`，不配任何 `--allow-raw*`。
- **B 组（`--allow-raw`）**：`args` 为 `["--db", "<验收隔离目录>\\raw\\mcp.db", "--allow-read-root", "<仓库绝对路径>\\testdata\\mcp-acceptance", "--allow-raw"]`。

两组请使用**不同的 `--db` 文件**（或在切换前完全关闭旧客户端/旧服务端进程再切换配置），避免同时运行两个实例争抢同一实例锁。
