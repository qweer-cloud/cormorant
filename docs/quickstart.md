# Cormorant 快速上手（Windows 11）

5 分钟验证工具能跑：装好后扫一遍自带假秘密样本，看到命中列表即成功。

## 前置条件

- Windows 11（唯一支持平台；其他系统/版本未开发）。
- 两种拿到方式二选一：
  - 直接使用已编译的单个 `cormorant.exe`（双击开 GUI、`scan` 等子命令走 CLI、`mcp` 子命令给 AI Agent 调用），无需安装，放在任意目录即可。
  - 从源码编译：安装 Go 后在项目目录执行
    `go build -trimpath -ldflags="-H windowsgui" -o cormorant.exe ./cmd/cormorant`（必须带 `-H windowsgui`，否则双击 GUI 弹控制台黑框）。
- 无需联网、无需管理员权限。首次运行会在用户数据目录创建本地数据库与密钥文件。

## 第一次运行（CLI）

在 PowerShell 里进入 cormorant 所在目录：

```powershell
.\cormorant.exe scan examples\try-me.txt
```

`examples/try-me.txt` 是构造的假秘密样本（不含真实凭据）。预期输出要点：

- 命中约 6 条：邮箱、手机号、Authorization 凭据、硬编码密码、内网 IP，以及一条置信度 32 的「占位示例」。值默认打码展示（如 `Ri****6!`、`138****8000`）；加 `--show-full-values` 才显示完整明文。
- `password = process.env.DB_PASS` 这类表达式赋值**不应**被报成真秘密。
- 加 `--show-full-values` 时 stderr 会出现明文保管警告（见下「明文风险」），这不是报错。

扫自己的文件/目录/HAR：

```powershell
.\cormorant.exe scan D:\cases\capture.har
.\cormorant.exe scan D:\cases\logs -o report.html
.\cormorant.exe history
```

## GUI 入口

双击 `cormorant.exe`（无参数即 GUI，深色无边框界面，系统 WebView2 渲染）：概览页快速扫描或「扫描任务」页选输入 →「开始扫描」→ 结果表格点选一行看详情/出处 →「报告导出」选格式导出。值默认打码，扫描面板「显示完整值」开关打开后才明文；「历史记录」可载入以前的扫描。

## MCP 入口（给 AI Agent）

在 MCP 客户端配置里 command 指向 `cormorant.exe`、args 第一项写 `"mcp"`，默认只返回元数据、不返回秘密明文；`--allow-read-root` 限定可扫目录。完整配置示例见 README「MCP 工具」与 `docs/mcp-client-setup.md`。不要随手加 `--allow-raw`，那会允许 Agent 读取完整原始秘密。

## 两个常用开关

- `--exclude-env`：目录扫描默认纳入 `.env`/`.env.*` 且其中秘密明文落库；不想扫就加这个参数（GUI 里是「排除 .env」勾选框）。排除项会在结果告警中统计可见。
- `--include-hidden`：隐藏文件/目录默认跳过（`.github/`、`.aws/`、`.npmrc`、`.env` 除外）；加此参数全部纳入（含 `.git`，文件数上限仍生效）。

## 报告就绪门禁与改报告轮次

提交报告前先过确定性门禁（纯代码检查，不用 AI 判断）：严重度默认须达到中危（中危以下不进可交集合，调低门槛须显式 `--min-severity`）、真实性须已确认、证据出处（来源/位置/原始值）齐全、低置信（<60）不得以 confirmed 进报告、占位/表达式降级项与宽松线索不得作真实秘密、标题摘要须说清影响（裸规则名打回）、同去重键只留一条、无 TODO/`[not provided]` 等占位符残留。全过才写 `ready`（可提交），任一失败不写；`ready` 不能手工标记。

```powershell
.\cormorant.exe findings list --verdict confirmed   # 拿去重键
.\cormorant.exe report check --title "生产环境云访问密钥泄露在配置文件中" --summary "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。" <去重键>
```

`report check` 输出 JSON（逐项 `checks` 带归属与修复文案），退出码 0 通过、3 打回、2 参数错误；`--dry-run` 只检查不写 ready，多条各自标题摘要用 `--items 文件`（JSON 数组）。GUI 选中一行点「报告就绪检查」填标题摘要同理。MCP 侧：`list_finding_status` 查双状态、`check_report_gate` 只检查、`mark_finding_status` 标记（真实性记 AI 标记不覆盖人的裁决，`ready` 须带标题摘要走门禁）。

AI 改报告轮次协议：默认最多改 3 轮。每轮把上一轮 JSON 的 `failed`/`failed_ids` 以 `--prev-failures`/`--prev-failed`（MCP 为 `prev_failures`/`prev_failed_ids`）回传、`round` 加一；失败项严格减少且剩余含 `text` 归属项时可延长到最多 5 轮。同问题重复、失败不减、或剩余全是 `operator` 归属（得人补证据或复核，改文本解决不了，第一轮即停）时输出 `stop=true`，停下把剩余问题清单交人，不要继续改。人显式要求继续时加 `--override`（解除 stop 并记录在输出，不绕过门禁）。归属 `text`=改文本/集合构成能解决，`operator`=得人补证据或复核。准确性来自门禁检查与原始证据，不是改了几轮；不要编造证据出处凑门禁。

## 明文风险（显示打码、存储明文）

显示层默认打码，但**本地数据库始终明文保存完整原始秘密值**（为保留证据完整性与去重准确性）。后果你要自己承担：

- 数据库文件不要外发、不要传网盘/聊天工具；打码导出可分享，明文导出（`--show-full-values` / GUI 开关）不要外发。
- 扫描目录里有 `.env` 时默认会被读入并明文落库，不想这样就用 `--exclude-env`。
- 删除任务/历史会做安全擦除，但备份、导出文件不在擦除范围内。

## 常见报错与处理

| 现象 | 原因与下一步 |
|---|---|
| 未知命令 / 参数错误（退出码 2） | 参数写错。运行 `.\cormorant.exe --help` 对照用法；旧参数（`--show-secret`、`--report-redaction` 等）继续明确拒绝；显示完整值用 `--show-full-values` |
| 扫描失败：任务没有可扫描的输入 | 路径不存在、目录为空或全部被跳过。确认路径拼写；看告警里的跳过统计；隐藏目录需 `--include-hidden` |
| 密钥不可用，拒绝扫描 | 密钥文件丢失/损坏/轮换未完成。先运行 `.\cormorant.exe secret status` 看状态；轮换未完成按提示二选一收尾。密钥丢失无法恢复旧指纹去重，不要删数据库，先备份 |
| 指纹密钥与数据库绑定校验失败 | 数据库与密钥不配对（换了机器/目录只拷了一半）。把数据库与密钥目录一起迁移，或恢复原配对 |
| 权限不足 / 某个子目录读不了 | 该子目录会被跳过并告警，其余照常出结果；需要全扫就用有权限的账号重跑 |
| 杀毒软件拦截 exe | 未签名自编译程序常见误报。核对文件来源与哈希后在杀软中放行；不要关杀软 |

## 密钥轮换

```powershell
.\cormorant.exe secret status    # 查看当前/退役密钥与轮换状态
.\cormorant.exe secret rotate    # 轮换：新钥启用，旧钥转退役，旧指纹后续扫描自动迁移
```

轮换中途中断时 `secret status` 会提示二选一收尾，不会自动决定，也不会静默换钥。
