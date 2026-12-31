# Cormorant

**离线从 HAR / JS / 响应文件里提取接口端点和敏感信息，带校验、出处与去重；单个 Windows exe，同时是 GUI、CLI 和给 AI Agent 用的本地 MCP Server。**

![Cormorant GUI 概览](assets/overview.png)

![演示：选择样本 → 扫描 → 查看结果](assets/demo.gif)

| 扫描结果 | MCP 配置 |
| --- | --- |
| ![扫描结果](assets/scan.png) | ![MCP 工具页](assets/mcp.png) |

> 图片说明：以上为云端 Chromium 渲染的界面图，渲染的是与实机 WebView2 相同的内嵌前端代码（`internal/gui/ui.html`），数据为 `examples/try-me.txt` 风格的构造示例（假端点、打码假秘密），不是 Windows 实机截图；字体与窗口边框在实机上可能略有差异。

- 平台：**Windows 11**（唯一支持平台；其他系统/版本未开发）
- 版本：v0.3.4
- 联网：默认不联网，无需管理员权限
- 定位：离线提取 + 线索台账，**不是漏洞扫描器**——不发包、不爬取、不做未授权重放；端点只是候选清单，能否调通需人工按授权验证

## 下载与快速开始

1. 在 Releases 下载 `cormorant-v0.3.4-windows-amd64.zip`（发布时以实际附件名为准），核对 SHA256 后解压。里面只有一个 `cormorant.exe`，放任意目录即可，无需安装。
2. **双击 `cormorant.exe`** 打开 GUI；命令行子命令走 CLI；`cormorant.exe mcp` 给 AI Agent 调用。
3. 先扫自带假秘密样本验证能跑（PowerShell，在 exe 所在目录）：

```powershell
.\cormorant.exe scan examples\try-me.txt
```

预期命中约 6 条（邮箱、手机号、Authorization 凭据、硬编码密码、内网 IP 和一条低置信「占位示例」），值默认打码，如 `138****8000`。`password = process.env.DB_PASS` 这类表达式赋值不应被报成真秘密。

### 首次运行的两个提示

- **SmartScreen**：exe 未做代码签名，Windows 可能弹「Windows 已保护你的电脑 / 未知发布者」。核对下载来源和 Release 页公布的 SHA256 一致后，点「更多信息 → 仍要运行」。哈希对不上就不要运行。
- **WebView2**：GUI 用系统 WebView2 Runtime 渲染（Windows 11 自带），界面资源全部本地内嵌、不联网加载。Runtime 缺失时 GUI 会明确报错；CLI 和 MCP 不依赖它。

> 单 exe 以 GUI 子系统编译：双击无控制台黑框，CLI/MCP 自动接回父终端输出。代价是从终端启动时 shell 不等待进程结束，退出码不能立即用 `$LASTEXITCODE` 读；需要等结果时用 `Start-Process -Wait` 或把输出重定向到文件。

## 核心功能

- **输入**：流式 HAR（逐条 entry 解析，拆请求 URL/头/体、响应头/体，base64/gzip 响应体自动解码，坏 entry 跳过并告警）、文件、目录递归、标准输入、内联文本。
- **HAR 端点提取**：每个 entry 的 `request.url` 直接产出端点（方法、query/body 参数名、非标准 header 名；静态资源低置信 tentative 产出，可 `--hide-tentative` 隐藏）；响应 HTML 的内嵌 `<script>` 自动抽取分析。
- **JS 端点提取**：原生纯 Go JS 分析，识别 fetch/XHR/jQuery `$.get`/`$.post`/`$.getJSON`/`$.ajax`（含变量拼接的 url 与 data 对象关联）、`$(sel).load`、表单 action；动态前缀保留 `EXPR/...` 占位并标注 `prefix_source`/`path_suffix`/`prefix_unresolved`，不臆造真实前缀。
- **20 条内置规则**：身份证、统一社会信用代码、银行卡、JWT、私钥块、数据库连接串、邮箱、手机号、内网 IP、对象存储 URL、云 AccessKey、硬编码凭据、会话令牌、Authorization、已知前缀 API Token、内网域名、服务器路径、报错堆栈、JS/HAR 端点等。`cormorant.exe rules` 看完整列表。
- **校验器定真伪**：正则只圈候选；身份证校验位+出生日期、统一社会信用代码 GB 32100 校验位、银行卡 Luhn、JWT 真解码、私钥头尾配对，不过校验直接丢弃。
- **出处与去重**：每条发现带来源、HAR 路径、JSON 路径（如 `$.data.list[0].phone`）、行列与字节偏移、原始上下文；按 HMAC 指纹聚合计数，保留最多 20 个出处。
- **GB18030/GBK 转码**：非 UTF-8 文本与 HAR 响应体自动转 UTF-8，政府/内网 GBK 响应可直接扫。
- **输出**：文本、紧凑表格、JSON、CSV、Markdown、单文件离线 HTML 报告（浏览器内筛选、展开出处）；`-o` 按扩展名自动选格式；`--fail-on-finding` 命中高置信项时退出码 3，可进 CI。
- **持久化**：结果存本地 SQLite，`history` 命令和 GUI 历史页回溯；GUI 只读合并展示 MCP 独立库的任务。
- **报告就绪门禁**：提交报告前确定性检查（严重度、真实性、证据出处、低置信限制、标题摘要等），全过才写 `ready`，不能手工标记。

## 命令速查

```powershell
.\cormorant.exe scan D:\cases\capture.har          # 扫 HAR
.\cormorant.exe scan D:\cases\logs -o report.html  # 扫目录出 HTML 报告
.\cormorant.exe scan testdata\sample.har --format table
.\cormorant.exe scan testdata\pos --json -o result.json
.\cormorant.exe scan testdata\pos --rule cn_idcard,email --skip-rule jwt
.\cormorant.exe scan --text '{"password":"S3cretPass!","mobile":"13800138000"}'
.\cormorant.exe scan ./logs --hide-tentative --min-confidence 90
.\cormorant.exe scan testdata\pos --fail-on-finding   # 高置信命中退出码 3
.\cormorant.exe rules                                # 规则列表（--json 可选）
.\cormorant.exe history --json                       # 历史任务（-n N，默认 20）
.\cormorant.exe version
.\cormorant.exe secret status                        # 指纹密钥状态
```

常用开关：

| 参数 | 说明 |
| --- | --- |
| `--show-full-values` | 显示完整原始值（默认打码；数据库始终明文，见下） |
| `--exclude-env` | 排除 `.env`/`.env.*`（默认纳入且明文落库） |
| `--include-hidden` | 包含全部隐藏文件/目录（含 `.git`；符号链接仍跳过） |
| `--hide-tentative` | 隐藏「待确认」条目 |
| `--min-confidence <N>` | 只保留置信度 ≥ N |
| `--no-context` | 不输出上下文片段 |
| `--format <text\|table\|json\|csv\|md\|html>` | 输出格式，默认 text |
| `-o <文件>` | 写入文件，按扩展名自动选格式 |

旧参数 `--show-secret`、`--report-redaction` 等继续明确拒绝（退出码 2），不静默映射。

从源码编译（需 Go）：

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-H windowsgui" -o cormorant.exe ./cmd/cormorant
```

`-H windowsgui` 必须带，否则双击 GUI 弹控制台黑框。

## MCP 接入（给 AI Agent）

同一 exe 以 `mcp` 子命令提供本地 stdio MCP Server，14 个工具（`set_target`、`list_targets`、`get_context`、`analyze`、`get_task_status`、`cancel_task`、`list_tasks`、`list_findings`、`get_finding`、`get_evidence`、`list_rules`、`list_finding_status`、`check_report_gate`、`mark_finding_status`；`--read-only` 下只注册 8 个查询工具）。本地静态扫描，不发攻击包、不做网络探测。

MCP 客户端配置示例（路径改成你的实际路径）：

```json
{
  "mcpServers": {
    "cormorant": {
      "command": "C:\\Tools\\cormorant\\cormorant.exe",
      "args": [
        "mcp", "--mcp-profile=standard",
        "--allow-read-root", "C:\\cases"
      ]
    }
  }
}
```

- **`--allow-read-root` 必须改成你真实的工作区目录**（盘符绝对路径的真实目录，不接受相对路径或 junction 根；可重复传多个）。GUI「MCP 工具」页复制的配置带的是占位路径，不改的话 `paths` 扫描一律返回 `PATH_FORBIDDEN`。建议只放行实际工作区，不要放行整盘。也可以用环境变量 `CORMORANT_ALLOW_READ_ROOTS` 指定（Windows 多目录以 `;` 分隔）。
- 纯内联 `inputs` 分析不依赖白名单根。
- **默认最小披露**：不返回秘密明文，`include_values=true`/`get_evidence` 返回 `PERMISSION_DENIED`。确需完整原文才在 args 显式加 `--allow-raw-values` / `--allow-raw-evidence`（或组合 `--allow-raw`），加之前确认接收方（包括远端模型）受信。返回原文前会先写审计日志，审计失败则不外发。
- MCP 用独立 `mcp.db`（默认 `%LOCALAPPDATA%\Cormorant\mcp\mcp.db`），与 GUI/CLI 的 `cormorant.db` 物理隔离；GUI 可只读合并查看 MCP 任务。同一时间只允许一个 MCP 实例，第二个会立即退出并在 stderr 报持锁实例信息。
- 客户端只报 `Connection closed` 时，先看 exe 同目录的 `cormorant-mcp.log`（`--log <path>` 改位置，`--log=off` 关闭）。

## 和同类工具的差异（诚实版）

- **HaE**（Burp 插件，仍在维护）：强在响应包实时高亮。Cormorant 是独立程序，做离线 HAR 批量扫 + 本地校验 + 可解释去重，不依赖 Burp、不拖慢宿主；代价是没有实时流量入口。
- **gitleaks / TruffleHog**：面向代码仓库与 git 历史，规则覆盖远比 Cormorant 广（Cormorant 只有 20 条规则，不追全覆盖）。Cormorant 面向抓包流量与响应体，带中国语境校验（身份证、统一社会信用代码、GBK）和端点提取。
- **HAR 清洗类工具**（把 HAR 洗干净再分享）：Cormorant 定位相反，是本地证据提取，数据库保留原始证据、显示层默认打码。

没有做过与同类工具在同一真实数据集上的公开对比基准，不声称准确率优于谁。已知限制：仅 Windows 11；无自定义规则文件（规划中）；packer 混淆 JS 与 source map 静态解包未做；动态前缀只能标 `EXPR` 占位，不能还原真实 basePath。

## 隐私与保管风险（重要）

- **显示打码、存储明文**：GUI/CLI/导出报告默认打码（保留可辨认首尾，8 字符及以下短值全遮），`--show-full-values` 或 GUI「显示完整值」开关才显示完整明文。但**本地 SQLite 数据库始终明文保存完整原始值与证据上下文**（含真实 Token、Cookie、密码、证件号、连接串密码），`-wal`/`-shm`、备份、明文导出文件同样如此。这是为保留证据完整性与去重准确性的设计取舍，保管责任在使用者：数据库和密钥目录不要外发、不要传网盘/聊天工具，限制访问权限。
- 目录扫描默认纳入 `.env` 且明文落库，不想扫加 `--exclude-env`。
- 离线运行，不自动外发任何数据；MCP 只走本地 stdio、无网络监听。MCP 返回给客户端的数据可能被客户端转发给远端模型，开启 raw 权限前确认接收方受信。
- 仅用于已授权的安全测试。

## FAQ

**双击没反应 / 弹 SmartScreen？**
先核对 SHA256，再点「更多信息 → 仍要运行」。GUI 打不开但 CLI 正常，多半是 WebView2 Runtime 缺失，按报错提示安装微软 WebView2 Runtime。

**MCP 连不上，只报 Connection closed？**
看 exe 同目录 `cormorant-mcp.log`。常见原因：command 路径写错、已有另一个 MCP 实例持锁（报错会写持锁 pid/exe 路径）、`--allow-read-root` 还是占位路径。

**MCP analyze 传 paths 报 PATH_FORBIDDEN？**
没配 `--allow-read-root` 或路径不在允许根内。错误 details 会回显当前 `allowed_roots` 和配置方法；把真实工作区目录加进 args 后重启客户端。内联 `inputs` 不受此限。

**扫完结果在哪？**
CLI 输出末尾打印 `results_db:` 落库路径（JSON 为 `results_db` 字段）；GUI 历史页可回溯。注意 CLI/GUI 与 MCP 是两个库。

**杀毒软件拦截？**
未签名程序常见误报。核对来源与哈希后在杀软中放行，不要关杀软。

**支持 macOS/Linux/Win10 吗？**
不支持，目前只做 Windows 11。MCP 在非 Windows 上启动会 fail-closed 拒绝运行。

**能自定义规则吗？**
当前不能，20 条内置规则固定。自定义规则文件在规划中，未实现前不要按有此功能预期使用。

## 许可证

本项目以 [MIT 许可证](LICENSE) 发布。第三方依赖的许可证见 `THIRD_PARTY_NOTICES.md`。

## 致谢与第三方

依赖与归属见 `THIRD_PARTY_NOTICES.md`（含 jsluice 修改后复用的 MIT 归属、gotreesitter 等）。
