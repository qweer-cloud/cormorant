// Package service 是 Cormorant 的业务编排门面（P1.3）。
//
// 职责（design-architecture.md §1.3 / §7.3）：
//   - 扫描流水线：任务输入 → 内部 input/engine 扫描 → normalize 组装领域实体 → 短事务落库
//   - 任务状态机编排：Pending → Running → Completed/Failed/Cancelled（含排队取消）
//   - 查询：任务详情 / 列表历史 / 进度 / Finding 列表
//   - 事件与取消：Subscribe / Cancel（用户取消会真正取消扫描 Context）
//
// 依赖边界：只依赖 domain 接口、fingerprint、input、engine、rule。
// 不依赖 store/memory 或 store/sqlite 的具体类型——Store 由调用方以 domain.Store 注入。
//
// 事务约定（统一 fail-stop，消除双后端语义差）：
//   - 任何仓储操作失败后必须 Rollback，不得 Commit；
//   - withTx 在 Commit 前检查 ctx，已取消则 Rollback 并返回 ctx.Err()——
//     Memory 与 SQLite 在 ctx 取消时同为回滚，不允许一个提交一个回滚；
//   - 扫描期间不占用写事务：结果按批次用短事务保存；
//   - 终态落库使用独立 Background+超时上下文（用户取消后仍能写入 Cancelled）。
//
// Raw-First 数据边界：原始发现值与证据上下文在 Engine → Session → domain.Finding /
// domain.Evidence → Repository 全链路保持原文，SQLite 持久化保存完整原始内容，
// 不存在明文/掩码切换开关或隐式掩码；本地数据库、备份与导出文件须由用户妥善保护。
// Cormorant 仍不会自动把数据发送到外部服务。
//
// 设计边界（P1.3 整改核实，如实声明，不代表已支持）：
//   - L1 取消粒度：context 未贯穿 input.LoadPath 与 engine.ScanChunk 内部，
//     单个大 chunk 内不可中断，取消延迟到 chunk/finding 循环边界；
//   - L2 多进程：唯一执行仅由本进程 s.runs 保证；跨进程 Cancel 只写 DB，
//     不会取消对端 runCtx，对端可能继续 flush（终态后写入会被状态检查丢弃）。
//     当前系统只支持单进程任务调度；多进程同库访问不做协调；
//   - L4 读路径：只读 API 也走 BEGIN IMMEDIATE（单写模型延伸的吞吐限制）。
//
// 设计取舍（P1.3 第二轮整改核实，如实声明）：
//   - L-NEW-4 全量扫描后才 flush：scan 先跑完全部 chunk（结果收集到 Collector），
//     再进入 finding 批量落库。本进程取消保留已扫部分结果落库（partial）；
//     单巨型 chunk 的 ScanChunk 内也不可中断（L1）。
//     内存占用：全部 findings 在 Collector 中驻留直到落库完成。
//     进程异常退出：仅已 flush 批次持久化，Collector 中未落库结果丢失。
//   - L-NEW-5 runCtx 不继承调用方 Context：StartScan 的 runCtx 来自
//     context.Background() 的 WithCancel，调用方 ctx 取消不会取消已在跑的
//     扫描（仅影响 StartScan 自己的开启事务）。三种取消/终止方式的区别：
//     ① 用户取消 = Cancel API（写终态 + h.cancel() 停扫描）；
//     ② 调用方 Context 取消 = 仅中断 StartScan 调用本身，不影响已在跑的扫描；
//     ③ Service 关闭 = 无显式 Close；残留 Pending/Running 任务由 Recover 恢复为
//     Failed(interrupted)。
//   - L-NEW-6 输入身份 = ScanInput.ID（Y2-a）：Path 仅作展示与文件清单匹配，
//     Chunk/Location/Evidence 一律以 ScanInput.ID 为关联键。身份由输入适配层
//     resolveInputs 在进入 Engine 之前绑定（chunk Source = string(InputID)），
//     禁止在 Chunk 生成后按 Path 推断/改写。文件输入按实际读取的每个文件匹配
//     全部同路径清单项，同 Path 多输入各自成为独立执行单元、各扫各的，不合并、
//     不用首个胜出；内容相同也分属不同输入。
//   - L-NEW-7 运行资源所有权与终结（X1/Y1）：StartScan 创建运行句柄即拥有
//     texts/runs/runCtx；启动失败立即 cleanupRun 回收并 finishRun(err) 记录真实
//     启动错误后关闭 done；启动成功后清理责任转交 Worker（execute）。cleanupRun
//     只负责资源回收（texts/runs/runCtx，幂等，cur==h 防误删新句柄）；finishRun
//     只负责终结（sync.Once 保证 done 恰好关闭一次、错误先写后关）。两条路径均
//     先 cleanupRun 再 finishRun，故 Wait 返回时资源已释放、错误已可读。
//   - L-NEW-8 实际内容哈希（Y2-b）：Evidence.SourceSHA256 恒为实际被扫描内容字节
//     的 SHA-256——文件由 input.LoadPathSources 在读取原始字节的同一流上实算
//     （无二次读 TOCTOU，HAR 流式解析后 drain 到 EOF），文本取实际送入引擎的
//     载荷字节；不信任清单声明哈希。ScanInput.SHA256 对清单登记项保留声明语义
//     （只做输入登记元数据），对自动发现文件写入实算哈希；两字段语义分离。
//     同一 ScanInput 的多个 Chunk 共享同一个输入级 SourceSHA256。
//   - 文件任务中的文本载荷：AddInputs 登记 Text 的输入在文件/目录/HAR 任务中
//     同样参与扫描（文件+文本混合扫描），其身份与哈希规则与文本任务一致。
//   - 文件清单未匹配到实际读取文件的 ScanInput 条目保持登记但不产生执行单元
//     （不参与扫描/不计数），与既有行为一致。
//   - L-NEW-9 输入形态约束与身份唯一（Z1）：InputSpec 的 Text/ChunkKind 必须自洽——
//     Text 非空仅允许 ChunkText（空默认 ChunkText；显式 ChunkFile/ChunkHAREntry
//     返回 domain.ErrInvalidArgument，不静默改写）；空文本不支持作为 ChunkText
//     载荷（AddInputs 拒绝，不登记永不被扫描的输入）。Text 为空是文件/HAR 清单
//     元数据项（ChunkKind 空默认 ChunkFile；ChunkText 拒绝）。校验先于持久化与
//     texts 登记，非法输入不产生部分副作用。执行单元身份按 ScanInput.ID 唯一：
//     resolveInputs 生成单元后、进入 Engine/索引前校验，同一 InputID 出现多个
//     执行单元返回 ErrInputIdentityConflict 失败关闭（不覆盖）；不同 InputID 相同
//     Path 或相同内容合法，单个单元内多个 Chunk 合法。携带文本载荷的身份不会进入
//     文件 manifest（双保险）。
//
// Wait 边界（B09）：以持久化终态为判据——Completed/Cancelled 返回 nil，
// Failed 返回带原因错误，Pending/Running 返回 ErrTaskNotFinished，不存在
// 返回 ErrNotFound。Close（B03）是关闭屏障：取消全部在跑任务并等待收尾，
// 关闭后拒绝新任务/启动；app.Runtime.Close 应在关 DB 前调用 Service.Close。
package service
