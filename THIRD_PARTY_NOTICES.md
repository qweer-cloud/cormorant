# THIRD-PARTY NOTICES（第三方代码来源与许可证清单）

本文件记录 Cormorant 第二阶段原生 JavaScript Analyzer 所借鉴/复用的第三方项目、固定的版本
（完整 Git Commit SHA 或精确模块版本）、各模块的复用/修改/重写策略、上游依赖许可证核查结果，
以及**实际编译进 Cormorant 二进制的全部第三方模块**及其完整许可证声明。

核查方式说明：依赖清单与许可证均通过读取本地 Go module cache 中各版本的 `LICENSE`、
`LICENSE-*`、`licenses/grammars.json` 以及执行
`go list -deps ./cmd/... ./internal/...` 的实际编译包集合核实，未假定“全部依赖都是 MIT”。
Cormorant 整体项目许可证不因引入 MIT/BSD 组件而改变；以下版权声明仅针对对应第三方代码本身。

---

## 1. jsluice 上游项目与固定版本

| 项目 | 上游地址 | 固定 Commit SHA | 许可证 | 版权 |
|---|---|---|---|---|
| BishopFox/jsluice（原始项目） | https://github.com/BishopFox/jsluice | `0ddfab153e060a9eeaded4d8669233f7c071e7e4` | MIT | Copyright (c) 2023 Bishop Fox |
| praetorian-inc/jsluice（纯 Go 分支候选） | https://github.com/praetorian-inc/jsluice | `92b7579cd38ec2fffc0c1da7c4716bd7e5108d8f` | MIT | Copyright (c) 2023 Bishop Fox |

（两个仓库的 `LICENSE` 文件正文完全相同，均为标准 MIT License，版权持有人为 Bishop Fox。）

### 1.1 上游比较结论（源码与 go.mod 实证）

- **BishopFox/jsluice `0ddfab1`**：`go.mod` 依赖 `github.com/smacker/go-tree-sitter v0.0.0-20230720070738-0d0a9f78d8f8`。
  该库是 `tree-sitter` C 核心的 cgo 绑定，不满足 Cormorant `CGO_ENABLED=0`、纯 Go、离线 Windows amd64
  无 C 工具链构建要求，因此**不依赖、不链接** BishopFox 的解析后端与 CLI。
- **praetorian-inc/jsluice `92b7579`**：`go.mod` 改为 `github.com/odvcencio/gotreesitter v0.59.0`（纯 Go），
  并在 `tree.go` 支持 `template_string` 的 `EXPR` 占位与 `strings.go` 字符串反斜杠解码。但其架构与
  Cormorant 需求不匹配，故**不 import jsluice 的任何 Go package，也不引入 jsluice 模块作为 Go 依赖**：
  1. 上游 `url-matchers.go` / `url-match-jquery.go` / `url-match-xhr.go` 基于 S-expression query
     组织 `URLMatcher`，公开结果 `URL` 仅含 URL/Method/QueryParams/BodyParams/Headers 等少数字段，
     **不提供调用 AST 节点级 StartByte/EndByte/起止行列位置**；
  2. 上游默认 `AllURLMatchers()` 只覆盖 `matchXHR()`、`matchJQuery()`、`location` 等赋值与字符串字面量，
     **没有 fetch options/body、Axios（verb/config/request/axios.create baseURL 实例）识别**；
  3. 上游 Headers 提取的是键值对语义而非仅名称；直接照搬会有把 Header 原始值写入上下文的风险；
  4. 上游 `analyzer.go` 同时跑 Secrets Matcher，与 Cormorant 第一阶段已封板 Secrets 规则职责重叠；
  5. 上游外围依赖 `goquery`、`jsbeautifier-go`、`pkg/profile`、`slyrz/warc`、`spf13/pflag`、`x/exp`、
     `andybalholm/cascadia`、`x/net`（BishopFox 另有 `smacker/go-tree-sitter`）用于 HTML 解析、美化、
     WARC 读取、性能采样、CLI flag 等外围功能。**Cormorant 未引入其中任何一个依赖，也未复制
     上游 CLI、WARC、远程下载、HTML 抽取、user-patterns 或 Secrets matcher 代码。**

### 1.2 代码模块复用 / 修改 / 重写对照表

| Cormorant 位置 | 上游来源 | 策略 | 具体说明与修改 |
|---|---|---|---|
| `internal/jsanalyzer/strings.go` | praetorian `strings.go`（`DecodeString`、`Unescape`、`stringLexer` 等）+ `tree.go`（`dequote`） | **修改后复用** | `stringLexer`、`DecodeString`、`Unescape`、`dequote` 执行逻辑逐行保留；改动仅为：包名 `jsluice`→`jsanalyzer`、把 `tree.go` 的 `dequote` 原样内联到本文件以去除对上游 `tree.go`（依赖 gotreesitter Node 封装）的依赖、去除上游英文注释、压缩部分字面量排版、文件头添加 MIT 归属与 commit。 |
| `ExpressionPlaceholder = "EXPR"` 常量与占位约定 | jsluice `tree.go` `ExpressionPlaceholder`（BishopFox/Praetorian 同设计） | **直接沿用接口语义** | 常量值 `"EXPR"` 与“动态表达式统一用 EXPR 标记、静态字面量原样保留”的约定直接沿用；实现代码自行编写。 |
| 模板字符串与拼接中 `${...}` 静态常量求值 | 参考 praetorian `tree.go` `Collapse`/`AsGoType` 思路 | **重写并扩展** | 上游对 `template_substitution` 一律写 `EXPR`；本实现先对 `${...}` 内单个表达式做作用域常量静态求值（含 Unicode 标识符如 `前缀`），不可静态求值才写 `EXPR`，返回 `static bool` 区分完全静态与含动态片段。 |
| AST 节点访问与行列换算 `internal/jsanalyzer/node.go` | 无直接代码复制（上游为 S-expr `Query` + `*sitter.Node` 封装） | **自行实现** | 直接使用 `gotreesitter` API 手工遍历 AST（不用 S-expr 圈候选），字节半开区间 `StartByte/EndByte`，行列按 1-based 行与 1-based Unicode rune 列由预计算换行索引计算；禁止 `strings.Index` 定位。 |
| 作用域/常量预绑定/遮蔽 `matchers.go`（`scope`、`prebind`、块级 walk） | 参考上游 `Collapse`/`MemberExpression` 思路 | **自行实现** | 支持块/函数参数作用域遮蔽、`const BASE` 多轮静态折叠、`OBJ.key` 常量展开、`axios.create({baseURL})` 与 `axios.defaults.baseURL` 绑定。 |
| 请求匹配器 `matchers.go`（fetch、XHR、Axios、jQuery、request/http/got、window.open、location 赋值/assign/replace） | 上游 `url-match-xhr.go`/`url-match-jquery.go` 仅提供思路 | **自行实现** | 未复制上游 S-expr 查询或 matcher 代码。新增：fetch options method/headers/body/params 与多行对象；XHR open + 同作用域 `setRequestHeader`/`send`；Axios verb/config/request/create baseURL；jQuery `$.ajax`/`$.get`/`$.post`/`$.getJSON`（含 jQuery.* 别名）与 GET data 转 query；`request`/`http.request`/`got`（含 `json` body 字段）；统一只保留 Header 名称。 |
| 原始 Source 片段 `Source`（原 `safeSourceFor` / `SafeSource` / `RawContext` 已删除） | 上游无对应机制（原脱敏片段机制为 Cormorant 自行实现，Raw-First 改造已整体移除） | **自行实现（Raw-First）** | 自 2026-12-26 Raw-First 改造起，`safeSourceFor`、`SafeSource`、`RawContext` 及把字面量替换为 `"***"` 的逻辑已彻底删除；`Endpoint.Source` 与 `Location.Context` 直接保存原始 AST 源片段，不再生成或存储任何第二份掩码片段。 |
| 语法错误容错分片恢复与去重 `jsanalyzer.go`（`fallbackErrorSegments`、`dedupeCoveredBareStrings`） | 上游 `analyzeOnce` 无分片恢复机制 | **自行实现** | 主 AST 解析容错遍历；有语法错误时按引号外换行/分号切分（上限 128 段、单段 ≤64KB）对含 JS 调用特征的片段二次 AST 解析并映射回原源码字节与行列；合并时去除被请求调用覆盖的裸字符串重复项。 |
| 端点分类/误报过滤/规范化 `jsanalyzer.go` `classifyEndpoint`、`NormalizedValue`、`JoinBaseURL` | 上游 `maybeurl.go` 思路不同 | **自行实现** | 区分 `api_endpoint` / `location_reference` / `configured_url` / `bare_url_reference`；过滤静态资源、webpack/sourcemap、普通前端路由（`/login` 等）、data/blob/javascript scheme；URL 原始查询参数与凭据完整保留（原 `MaskEndpointURL`、`domain.SanitizeURL` 已删除），仅对动态不可静态求值表达式保留非脱敏语法占位 `EXPR`；规范化指纹含 Method。 |
| 引擎、输入、持久化、报告、CLI、GUI 集成 | Cormorant 自有体系 | **自行实现** | `internal/engine/js_bridge.go`、`internal/rule/builtin_jsapi.go`、`internal/input/input.go`（`OriginPath`）、`internal/service/runner.go`、`internal/report/report.go`、`internal/report/csv.go` 等（原 `internal/report/redaction.go` 已删除）；复用现有 Finding/Evidence/SQLite 表结构，未新增数据表。 |

---

## 2. Tree-sitter JavaScript 语法与 gotreesitter 依赖许可证核查

### 2.1 使用的纯 Go 解析器与语法（实际编译）

| 组件 | 版本 / 固定 ref | 许可证 | 版权与说明 |
|---|---|---|---|
| `github.com/odvcencio/gotreesitter` | **v0.59.0**（`go.mod` 精确 require，`go.sum` 固定哈希） | MIT（核心 `LICENSE`）；`internal/ccore` 亦附带 `LICENSE` 为 MIT | 核心：`Copyright (c) 2026 Oscar Villavicencio`；`internal/ccore/LICENSE`（tree-sitter C 运行时的纯 Go 移植基础）：`Copyright (c) 2018 Max Brunsfeld` |
| `internal/jsgrammar`（Cormorant 主模块内包 `cormorant/internal/jsgrammar`，非独立子模块） | 取自 gotreesitter **v0.59.0** `grammars/runtime` 子集的 **15 个 Go 文件** + 本地编写 `blob.go` + 原样复制 `javascript.bin`（40,559 字节） | MIT（JS grammar blob 同为 MIT） | 保留 gotreesitter `Copyright (c) 2026 Oscar Villavicencio`；JS grammar `Copyright (c) 2014 Max Brunsfeld`；tree-sitter core `Copyright (c) 2018 Max Brunsfeld`。具体文件与逐处修改见本节下方修改记录及第 5 节完整 MIT 文本 |
| JavaScript Tree-sitter Grammar（编译为 `javascript.bin` 与 Go external scanner） | `https://github.com/tree-sitter/tree-sitter-javascript` ref **`58404d8cf191d69f2674a8fd507bd5776f46cb11`** | MIT | `Copyright (c) 2014 Max Brunsfeld`（据 gotreesitter v0.59.0 `licenses/grammars.json` 与 `grammars/languages.lock` 核实） |

### 2.2 重要：为什么不能直接用上游 `grammars/javascript` 聚合包

上游 `grammars/javascript` 默认 import `grammars/grammar_blobs` 与 `grammars/runtime`，其中：

1. `grammars/grammar_blobs` 把全部 **206** 个语法的 `.bin` blob 通过 `//go:embed` 嵌入二进制；
2. 据上游 v0.59.0 自带的 `licenses/grammars.json`（逐条经上游 GitHub License API 审计并固定 ref）统计，
   206 个语法 blob 的许可证分布并非全是 MIT：
   - `MIT`: 178 个；
   - `Apache-2.0`: 13 个；
   - `ISC`: 3 个；
   - **`GPL-3.0`: 3 个**（`caddy`、`disassembly`、`jq`）；
   - `CC0-1.0`: 3 个；
   - `WTFPL`: 2 个（`gitcommit`、`twig`）；
   - `Apache-2.0 WITH LLVM-exception`: 1 个（`wat`）；
   - `Apache-2.0 OR MIT`: 1 个（`ron`）；
   - `Unlicense`: 1 个（`fish`）；
   - **`MPL-2.0`: 1 个**（`nim`）。
3. 默认 `grammars/runtime` 还会链接大量其他语言的外部扫描器。

Cormorant 的规避措施（不是依赖默认 tag，而是在所有构建命令下均生效，且不使用 `replace`）：

- 根 `go.mod` 只新增 `require github.com/odvcencio/gotreesitter v0.59.0`，**无任何 `replace` 指令**
  （第一阶段供应链门禁 `TestStaticSupplyChainPinned` 明确禁止 `go.mod` 出现 `replace`，本方案完整保留该安全不变量）；
- 将 JavaScript 语法运行时精简子集直接作为 Cormorant 主模块内的普通包 `internal/jsgrammar`
  （`cormorant/internal/jsgrammar`）存放，不 import `grammars/grammar_blobs`、`grammars/javascript`、`grammars/runtime`；
- `internal/jsanalyzer` 只 import `github.com/odvcencio/gotreesitter` 与 `cormorant/internal/jsgrammar`；
- 已实测默认无构建 tag、`CGO_ENABLED=0` 下 `go list -deps` 编译依赖中 `grammar_blobs`、`grammars/javascript`、
  `grammars/runtime`、`smacker` 匹配数为 **0**。

### 2.3 `internal/jsgrammar` 文件清单与对第三方代码的修改记录（逐处如实说明）

取自上游 gotreesitter v0.59.0 `grammars/runtime` 在 `go list -tags 'grammar_subset grammar_subset_javascript'`
下列出的 16 个 `GoFiles` 中的 **15 个**（**剔除**了仅做可选精确词法表注册的 `javascript_lex_exact_gen.go`）：

`blob_source.go`、`c_locale.go`、`embedded_loader.go`、`external_scanner_binding.go`、`external_scanner_spec.go`、
`grammargen_blob_override.go`、`javascript_external_lex_states.go`、`javascript_reserved_words_gen.go`、
`javascript_scanner.go`、`language_compact.go`、`lexer_symbol_helpers.go`、`runtime_profiles.go`、
`support_javascript.go`、`token_source_factory_registry.go`、`token_source_factory_subset_init.go`。

另原样复制上游 `javascript.bin`（40,559 字节，即 JavaScript 语法表 blob）。

对上述 15 个文件的全部修改（仅限以下 4 类，其余逻辑/扫描规则/常量原样保留）：

1. **构建标签与包名**：删除全部 `//go:build` / `// +build` 约束行；`package grammarruntime` 改为 `package jsgrammar`。
2. **去除对 `gotreesitter/internal/scanmode` 的依赖**（仅 `javascript_scanner.go`）：
   - 删除 `"github.com/odvcencio/gotreesitter/internal/scanmode"` import；
   - `init()` 中删除 `scanmode.RegisterScanner(...)`（该注册仅供上游 `ccore` 核心包装器快照/配置比对使用），
     **保留** `RegisterExternalScannerSpec(jsExternalScannerSpec)` 与本地符号绑定逻辑。gotreesitter 官方源码
     （`ccore_scanner.go` `ccoreScannerChain` 注释与错误码）明确约定：未在 `scanmode` 注册的扫描器不被 `ccore` 接管，
     自动回退到标准 Go `present` 解析引擎运行 `ExternalScanner` 接口；
   - `Create()` 由返回 `&scanmode.Flag{}` 改为返回本地结构 `&jsScanModeFlag{}`（同样实现 `SetCFaithful(bool)` 与
     `On() bool` 结构接口）；`cf := scanmode.Of(payload)` 改为 `cf := jsScanCFaithful(payload)`（等价读取 `On()`）；
   - 仅在 C-faithful 分支（`jsScanAutoSemicolonC`）中出现的 `scanmode.AtRangeStart(lexer)` 替换为
     `jsAtIncludedRangeStart(lexer)`（非 ccore 引擎下恒为 `false`，不切换 embedded included-range 游标）。
   - 已用自动化测试专门验证外部扫描器依赖项（模板 `${...}`、正则字面量 `/{a}/g`、ASI 自动分号）全部精确解析。
3. **去除对 `gotreesitter/internal/incr` 的依赖**（仅 `runtime_profiles.go`）：
   - 删除 `"github.com/odvcencio/gotreesitter/internal/incr"` import；
   - 删除 `lang.SmallSourceReuseAuthority = incr.NewReuseAuthorityGrant(lang)` 一行赋值（保留
     `SmallSourceReuseShadowArtifact` 赋值与 `changed` 逻辑）。Cormorant 只做全量 AST 解析、不做增量树复用；
     `SmallSourceReuseAuthority` 保持 `nil` 时上游 `ReuseAuthorityGrant.Matches` 对 nil 接收者安全返回 `false`。
4. **未复制的 `javascript_lex_exact_gen.go`**：该文件只是将 `lex_exact/javascript.lexx` 注册到
   `gotreesitter/internal/lexexact` 做精确词法表加速；不注册时解析器按标准 LR 词法表词法分析，token 结果一致。
   因此不复制该文件，也不携带 `javascript.lexx` 与 `internal/lexexact` 导入。

本目录自行新增的 `blob.go`（约 25 行）：`//go:embed javascript.bin` 嵌入 JS 语法表，用 `sync.Once` 依次调用
上游公开导出函数 `RegisterJavascriptSupport()`、`RegisterBlob("javascript", ...)`，再调用上游 `Language("javascript.bin")`
加载并缓存返回 `*gotreesitter.Language`。

---

## 3. 实际编译进 Cormorant 的全部第三方 Go 模块许可证清单

下表来自 Windows 环境下对 `./cmd/... ./internal/...` 执行 `go list -deps -f '{{.Module}}'` 的结果
（按模块去重；不同 GOOS 的纯 Go 平台文件差异不影响许可证类型）。CLI、GUI 与本地 MCP 入口 `cormorant-mcp.exe`
的全部非标准库编译依赖均在下表中（其中标注“仅 MCP 二进制”的模块经 `go list -deps ./cmd/cormorant-mcp`
核实不进入 CLI/GUI 二进制的编译闭包）：

| 模块 | 固定版本 | SPDX 许可证 | 版权 / 声明来源 | 使用性质 |
|---|---|---|---|---|
| `github.com/andybalholm/brotli` | v1.2.7 | MIT | `Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.` | 间接（HAR Content-Encoding br 解压），编译入二进制 |
| `github.com/jchv/go-webview2` | v0.0.0-20260205173254-56598839c808 | MIT | `Copyright (c) 2020 John Chadwick`；`Some portions Copyright (c) 2017 Serge Zaitsev` | 直接（GUI WebView2 绑定），编译入 GUI 二进制 |
| `github.com/jchv/go-winloader` | v0.0.0-20250406163304-c1995be93bd1 | ISC | `Copyright © 2021, John Chadwick` | 间接（go-webview2 依赖，纯 Go Windows 模块加载），编译入 GUI 二进制 |
| `github.com/dustin/go-humanize` | v1.1.0 | MIT | `Copyright (c) 2005-2008  Dustin Sallings <dustin@spy.net>` | 间接（modernc/libc），编译入二进制 |
| `github.com/mattn/go-isatty` | v0.0.24 | MIT (Expat) | `Copyright (c) Yasuhiro MATSUMOTO <mattn.jp@gmail.com>` | 间接，编译入二进制 |
| `github.com/ncruces/go-strftime` | v1.1.0 | MIT | `Copyright (c) 2022 Nuno Cruces` | 间接（modernc/libc），编译入二进制 |
| `github.com/odvcencio/gotreesitter` | v0.59.0 | MIT + `internal/ccore` MIT | `Copyright (c) 2026 Oscar Villavicencio`；`Copyright (c) 2018 Max Brunsfeld` | 直接（JS AST 解析），编译入二进制 |
| `github.com/remyoudompheng/bigfft` | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | `Copyright (c) 2012 The Go Authors. All rights reserved.`（第 3 条含 Google Inc. 表述） | 间接（modernc/libc 等），编译入二进制 |
| `golang.org/x/sys` | v0.49.0 | BSD-3-Clause | `Copyright 2009 The Go Authors.`（第 3 条 Google LLC） | 直接/间接（平台 API 调用），CLI/GUI/MCP 二进制均编译入 |
| `golang.org/x/text` | v0.45.0 | BSD-3-Clause（同 x/sys 文本） | `Copyright 2009 The Go Authors.` | 直接/间接（GB18030 等编码转换），编译入二进制 |
| `modernc.org/libc` | v1.80.1 | BSD-3-Clause + 内嵌 C 转换组件通知（见第 4 节） | `Copyright (c) 2017 The Libc Authors. All rights reserved.` | 间接（modernc/sqlite），编译入二进制 |
| `modernc.org/mathutil` | v1.7.1 | BSD-3-Clause | `Copyright (c) 2014 The mathutil Authors. All rights reserved.` | 间接（modernc/sqlite），编译入二进制 |
| `modernc.org/memory` | v1.12.1 | BSD-3-Clause（另附 `LICENSE-GO` BSD-3 与 `LICENSE-MMAP-GO` BSD-3 版权声明） | `Copyright (c) 2017 The Memory Authors`；Go `Copyright (c) 2009 The Go Authors`；`LICENSE-MMAP-GO` `Copyright (c) 2011, Evan Shaw <edsrzf@gmail.com>` | 间接（modernc/libc），编译入二进制 |
| `modernc.org/sqlite` | v1.64.0 | BSD-3-Clause + SQLite Public Domain + 第三方通知（见第 4 节） | `Copyright (c) 2017 The Sqlite Authors. All rights reserved.` | 直接（SQLite 驱动），编译入二进制 |
| `github.com/modelcontextprotocol/go-sdk` | v1.9.1 | MIT / Apache-2.0 过渡双许可（另含文档 CC-BY-4.0 说明，见第 5.4 节完整原文） | `Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC.`；源码头 `Copyright 2025 The Go MCP SDK Authors. All rights reserved.` | 直接（MCP stdio Server、`AddTool`、Schema 默认值/校验与 SDK transport；仅 MCP 二进制编译入，CLI/GUI 不链接） |
| `github.com/google/jsonschema-go` | v0.4.3 | MIT | `Copyright (c) 2025 JSON Schema Go Project Authors` | 间接（go-sdk 工具 Input/Output JSON Schema 编译与校验），仅 MCP 二进制编译入 |
| `github.com/segmentio/asm` | v1.1.3 | MIT | `Copyright (c) 2021 Segment` | 间接（segmentio/encoding/json 内部编码辅助），仅 MCP 二进制编译入 |
| `github.com/segmentio/encoding` | v0.5.4 | MIT（`json/fuzz` 目录另附 Apache-2.0，未编译入二进制，见 §3.1） | `Copyright (c) 2019 Segment.io, Inc.` | 间接（go-sdk 内部 JSON 编解码使用 `ascii`/`iso8601`/`json`），仅 MCP 二进制编译入 |
| `github.com/yosida95/uritemplate/v3` | v3.0.2 | BSD-3-Clause（Kohei YOSHIDA 版权文本，见第 5.2 B5 节原文） | `Copyright (C) 2016, Kohei YOSHIDA <https://yosida95.com/>. All rights reserved.` | 间接（go-sdk URI 模板），仅 MCP 二进制编译入 |
| `golang.org/x/oauth2` | v0.35.0 | BSD-3-Clause（与 x/sys LICENSE 逐字节一致，见第 5.2 B1 节） | `Copyright 2009 The Go Authors.` | 间接（go-sdk auth/oauthex 传递编译依赖；本地 stdio 不发起 OAuth 网络流程），仅 MCP 二进制编译入 |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause（与 x/sys LICENSE 逐字节一致，见第 5.2 B1 节） | `Copyright 2009 The Go Authors.` | 间接（go-sdk 内部并发原语 errgroup），仅 MCP 二进制编译入 |
| `golang.org/x/time` | v0.15.0 | BSD-3-Clause（与 x/sys LICENSE 逐字节一致，见第 5.2 B1 节） | `Copyright 2009 The Go Authors.` | 间接（go-sdk 内部限速 rate），仅 MCP 二进制编译入 |

### 3.1 在模块图（go.mod / go.sum）但未被上述编译包列表链接的间接模块

- `github.com/google/uuid v1.6.0` —— **BSD-3-Clause**（`Copyright (c) 2009,2014 Google Inc. All rights reserved.`，
  与 modernc/sqlite 上游 `LICENSE-3RD-PARTY.md` 记载一致）。存在于 `go.mod` indirect 块（modernc/libc 声明依赖），
  但 `go list -deps` 未将其包编译进 Cormorant。
- `github.com/google/uuid v1.6.0` 在集成 go-sdk 后仍只位于 `go.mod` 模块图中，经 `go list -deps ./cmd/cormorant-mcp`
  核实同样**未**编译进 MCP 二进制。`go.mod` 中由 `go mod tidy` 维护的其他仅模块图/测试传递条目以实际 `go list -deps` 编译包列表为准。
- `github.com/segmentio/encoding@v0.5.4` 仓库中的 `json/fuzz/LICENSE`（Apache-2.0）属于上游模糊测试辅助目录 `json/fuzz`：
  Cormorant/go-sdk 仅编译 `encoding/ascii`、`encoding/iso8601`、`encoding/json` 三个包，`go list -deps` 中无 `json/fuzz`，
  该文件不对应链接进二进制的代码（Apache-2.0 完整正文亦已收录于第 5.4 节）。
- modernc/sqlite 官方 `LICENSE-3RD-PARTY.md` 所列仅测试使用或仅模块图存在的组件（如 `github.com/google/pprof`、
  `modernc.org/fileutil`、MPL-2.0 的代码生成器工具 `modernc.org/cc` / `modernc.org/ccgo`）**只用于上游自身的测试或代码生成，
  不属于 Cormorant 运行时依赖，也不会被 `go build` 拉取编译进 Cormorant**。
- jsluice 上游 `go.mod` 中的 `goquery`、`cascadia`、`x/net`、`jsbeautifier-go`、`pkg/profile`、`slyrz/warc`、`pflag`、
  `x/exp` 以及 BishopFox 的 `smacker/go-tree-sitter` **均不在 Cormorant `go.mod` 和编译依赖树中**。

---

## 4. modernc.org/sqlite 与 modernc.org/libc 内嵌的第三方代码声明

依据 `modernc.org/sqlite@v1.64.0/LICENSE-3RD-PARTY.md`（其官方明确列出会链接进引用该驱动程序的产品的组件）及
`modernc.org/libc@v1.80.1/LICENSE-3RD-PARTY.md`：

1. **SQLite amalgamation（3.54.1，经 ccgo 转译为 Go `lib/`）**：**Public Domain（公有领域）**。
   上游原文：`SQLite Is Public Domain. All of the code and documentation in SQLite has been dedicated to the
   public domain by the authors.`（完整声明保存在上游 `LICENSE-SQLITE`）。
2. **`sqlite-vec`**（MIT，Copyright (c) 2024 Alex Garcia）：上游注明仅在导入 `modernc.org/sqlite/vec` 时链接。
   Cormorant 只导入 `modernc.org/sqlite`，未导入 `/vec`（`go list -deps` 已确认无 `sqlite/vtab` 之外的 `/vec` 包），
   其声明仍在此如实说明。
3. **`musl libc`**（经 modernc/libc 部分转译使用）：整体为 **MIT** 许可证：
   `Copyright © 2005-2020 Rich Felker, et al.`（完整 MIT 文本见第 5.1 节）。
   musl 内部分组件为 BSD-2-Clause（如 TRE 正则 `Copyright © 2001-2008 Ville Laurikari`、ARM memcpy
   `Copyright © 2008 The Android Open Source Project`、DES crypt `Copyright © 1994 David Burren`）及宽松数学库
   声明（Sun Microsystems、David Schultz、Steven G. Kargl、Bruce D. Evans、Stephen L. Moshier、Arm Limited），
   这些宽松声明完整保存在上游模块缓存 `modernc.org/libc@v1.80.1/LICENSE-3RD-PARTY.md` 中。BSD-2-Clause 的
   通用许可证正文与下方 BSD-3-Clause 相同（仅无第 3 条名称推广限制）。
4. **Go runtime 标准库来源代码**（modernc/libc 中携带的 Go 派生代码）：**BSD-3-Clause**，
   `Copyright (c) 2009 The Go Authors. All rights reserved.`（正文见第 5.2 节）。
5. **`github.com/dustin/go-netdb`**（modernc/libc 中移植片段）：**MIT**。

---

## 5. 完整许可证正文

### 5.1 MIT License 正文

适用于以下版权行（各版权声明与其对应软件一并保留）：

- `Copyright (c) 2023 Bishop Fox`（jsluice `strings.go`/`tree.go` `dequote` 代码）
- `Copyright (c) 2026 Oscar Villavicencio`（gotreesitter v0.59.0 核心与 runtime）
- `Copyright (c) 2018 Max Brunsfeld`（tree-sitter core `internal/ccore`）
- `Copyright (c) 2014 Max Brunsfeld`（tree-sitter-javascript grammar 及派生 scanner/blob）
- `Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.`（andybalholm/brotli）
- `Copyright (c) 2005-2008  Dustin Sallings <dustin@spy.net>`（dustin/go-humanize）
- `Copyright (c) Yasuhiro MATSUMOTO <mattn.jp@gmail.com>`（mattn/go-isatty）
- `Copyright (c) 2022 Nuno Cruces`（ncruces/go-strftime）
- `Copyright © 2005-2020 Rich Felker, et al.`（musl libc）
- `Copyright (c) 2025 JSON Schema Go Project Authors`（google/jsonschema-go v0.4.3）
- `Copyright (c) 2021 Segment`（segmentio/asm v1.1.3）
- `Copyright (c) 2019 Segment.io, Inc.`（segmentio/encoding v0.5.4 编译入的包）
- `Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC.`（go-sdk v1.9.1 `LICENSE` 内 MIT 正文版权行，适用于过渡期内仍保留 MIT 许可的贡献）
- `Copyright 2025 The Go MCP SDK Authors. All rights reserved.`（go-sdk 源文件头部版权声明）
- musl/go-netdb 等所涉的 MIT 正文：

```
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

（go-isatty 的 `MIT License (Expat)` 授权与免责正文同上，仅标题措辞与换行排版略有差异。）

### 5.2 BSD-3-Clause 正文（按上游 LICENSE 原文分组）

#### B1. `golang.org/x/sys`、`golang.org/x/text`、`golang.org/x/oauth2`、`golang.org/x/sync`、`golang.org/x/time`（`Copyright 2009 The Go Authors.`，五者 LICENSE 文件逐字节相同）

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### B2. `modernc.org/libc`（`Copyright (c) 2017 The Libc Authors. All rights reserved.`）、`modernc.org/mathutil`（`Copyright (c) 2014 The mathutil Authors. All rights reserved.`）、`modernc.org/memory`（`Copyright (c) 2017 The Memory Authors. All rights reserved.`）

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the names of the authors nor the names of the
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### B3. `github.com/remyoudompheng/bigfft`（`Copyright (c) 2012 The Go Authors. All rights reserved.`）

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### B4. `modernc.org/memory` 附带的 `LICENSE-MMAP-GO`（`Copyright (c) 2011, Evan Shaw <edsrzf@gmail.com>`）与 `LICENSE-GO`（`Copyright (c) 2009 The Go Authors. All rights reserved.`）

`LICENSE-MMAP-GO` 原文（`LICENSE-GO` 为同模板 Go Authors 版本）：

```
Copyright (c) 2011, Evan Shaw <edsrzf@gmail.com>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the copyright holder nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### C. `modernc.org/sqlite` 模块封装代码（`Copyright (c) 2017 The Sqlite Authors. All rights reserved.`）

```
Copyright (c) 2017 The Sqlite Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### B5. `github.com/yosida95/uritemplate/v3`（`LICENSE` 原文逐字收录）

```
Copyright (C) 2016, Kohei YOSHIDA <https://yosida95.com/>. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the copyright holder nor the names of its
      contributors may be used to endorse or promote products derived from
      this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 5.3 SQLite 公有领域声明（`modernc.org/sqlite@v1.64.0/LICENSE-SQLITE` 原文）

```
SQLite Is Public Domain

All of the code and documentation in SQLite has been dedicated to the public
domain by the authors. All code authors, and representatives of the companies
they work for, have signed affidavits dedicating their contributions to the
public domain and originals of those signed affidavits are stored in a firesafe
at the main offices of Hwaci. Anyone is free to copy, modify, publish, use,
compile, sell, or distribute the original SQLite code, either in source code
form or as a compiled binary, for any purpose, commercial or non-commercial,
and by any means.

The previous paragraph applies to the deliverable code and documentation in
SQLite - those parts of the SQLite library that you actually bundle and ship
with a larger application. Some scripts used as part of the build process (for
example the "configure" scripts generated by autoconf) might fall under other
open-source licenses. Nothing from these build scripts ever reaches the final
deliverable SQLite library, however, and so the licenses associated with those
scripts should not be a factor in assessing your rights to copy and use the
SQLite library.

All of the deliverable code in SQLite has been written from scratch. No code
has been taken from other projects or from the open internet. Every line of
code can be traced back to its original author, and all of those authors have
public domain dedications on file. So the SQLite code base is clean and is
uncontaminated with licensed code from other projects.
```

---

### 5.4 `github.com/modelcontextprotocol/go-sdk` v1.9.1 过渡双许可与完整上游 `LICENSE` 原文

官方 `go-sdk` 正处于从 **MIT License** 向 **Apache License, Version 2.0** 过渡的许可阶段。上游 `LICENSE` 文件原文结构为：

1. **许可过渡说明（代码与规范）**：所有新的代码与规范贡献以 Apache-2.0 授权；已获得作者重新授权同意的贡献以 Apache-2.0 授权；
   最初按 MIT 授权且尚未明确同意转为 Apache-2.0 的作者贡献仍保留 MIT 许可。因此 Cormorant 在使用其 Go 代码时同时遵守 **MIT** 与 **Apache-2.0**
   两套条件（第 5.1 节 MIT 正文 + 本节 Apache-2.0 全文），并完整保留上述过渡说明与版权行。
2. **Apache License, Version 2.0 全文**（含 `END OF TERMS AND CONDITIONS` 与 APPENDIX）。
3. **MIT License 正文**（版权 `Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC.`，已同步列于 §5.1）。
4. **Creative Commons Attribution 4.0（CC-BY-4.0）说明**：上游明确该许可**仅针对文档（不含规范文本）**。Cormorant 只编译链接其 Go 代码包
   （`mcp`、`jsonrpc`、`auth`、`oauthex` 及内部包），未复制或分发上游文档/规范正文，故编译二进制适用其中的代码许可（Apache-2.0 / MIT）。

以下为上游 `github.com/modelcontextprotocol/go-sdk@v1.9.1/LICENSE` 文件**完整原文逐字收录**：

```
The MCP project is undergoing a licensing transition from the MIT License to the Apache License, Version 2.0 ("Apache-2.0"). All new code and specification contributions to the project are licensed under Apache-2.0. Documentation contributions (excluding specifications) are licensed under CC-BY-4.0.

Contributions for which relicensing consent has been obtained are licensed under Apache-2.0. Contributions made by authors who originally licensed their work under the MIT License and who have not yet granted explicit permission to relicense remain licensed under the MIT License.

No rights beyond those granted by the applicable original license are conveyed for such contributions.

---

                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright
      owner or by an individual or Legal Entity authorized to submit on behalf
      of the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

---

MIT License

Copyright (c) 2024-2025 Model Context Protocol a Series of LF Projects, LLC.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---

Creative Commons Attribution 4.0 International (CC-BY-4.0)

Documentation in this project (excluding specifications) is licensed under
CC-BY-4.0. See https://creativecommons.org/licenses/by/4.0/legalcode for
the full license text.


### 5.5 `github.com/jchv/go-webview2`（MIT）与 `github.com/jchv/go-winloader`（ISC）

go-webview2 为 MIT License，版权行：`Copyright (c) 2020 John Chadwick`、`Some portions Copyright (c) 2017 Serge Zaitsev`；MIT 授权与免责正文同第 5.1 节。

go-winloader 为 ISC License，全文如下：

```
Copyright © 2021, John Chadwick <john@jchw.io>

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```
