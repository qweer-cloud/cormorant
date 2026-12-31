# Cormorant MCP 验收测试样本（人工构造、纯离线、全虚构）

本目录供 `docs/mcp-usage-acceptance.md` 的真实使用验收流程使用。**所有域名均使用 `.invalid` 保留后缀，所有凭据/令牌均为不可用的虚构标记（含 `FIC_` 前缀），严禁用于真实目标。**

## 目录结构

- `cases/01_plain_url/` 至 `cases/10_negative_strings/`：10 类纯样本目录。执行 `analyze` 时请传入**具体的 `cases/<NN>_...` 子目录路径、文件路径或多路径数组**。
- `expected.json`：机器可读的样本预期清单（必现端点、禁现字符串、去重与权限预期等）。
- `README.md`：本说明文件。

> **不要把本目录根 `mcp-acceptance/` 直接作为单个扫描目录**：根目录下的 `expected.json`/`README.md` 是验收元数据而非被测样本。如需一次扫描全部场景，请将 `cases` 目录的绝对路径传给 `analyze` 的 `paths`。

## 已有样本的复用关系（本阶段不复制）

- `testdata/sample.har`：仓库原有通用 HAR 流量样例。
- `testdata/pos/`、`testdata/labeled/pos/`、`testdata/labeled/neg/`：按规则分类的正反例集（规则级认证回归用）。
- `testdata/noise/normal.txt`：原有正常发布说明噪声负例。

详细客户端配置见 `docs/mcp-client-setup.md`，完整调用与权限验收步骤见 `docs/mcp-usage-acceptance.md`。
