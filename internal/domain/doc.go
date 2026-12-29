// Package domain 定义 Cormorant 的领域模型：实体、生命周期语义与仓储接口。
//
// 依赖方向铁律（docs/design-architecture.md v1.1 §1.3）：
//
//	cli/gui/mcp → service → { normalize → engine → rule , analysis } → domain ← store
//
// domain 是唯一内核，只允许依赖 Go 标准库。禁止依赖：
// store/SQLite/数据库驱动、engine/rule（检测实现）、cli/gui、HTTP 框架、
// x/text 等任何第三方包。store 实现本包仓储接口；normalize 产出本包实体；
// service 编排；analysis 面向本包接口——均不得反向污染 domain。
//
// 可变性总则：
//   - ScanTask：状态仅经状态机方法流转（Pending → Running → Completed/Failed/Cancelled）；
//     元数据创建后不改写；进度字段仅 Running 期间更新。
//   - ScanInput：创建后不可变。
//   - Finding：检测结果字段创建后冻结；仅人工处置状态 status 可经 SetStatus 流转。
//     扫描变化（new/unchanged/changed/disappeared）是 Diff 派生数据，不写回 Finding。
//   - Evidence：创建后完全不可变；仓储层无更新/删除接口（删除仅随 task/input 级联）。
//   - Fingerprint：累计字段（total_hits/last_seen/last_task_id）可经 RecordHit 更新。
//   - Asset：first_seen 创建后不改写，last_seen/confidence 可更新。
//   - Relationship：内容只增不改；生命周期随引用对象清理（task rm 同事务双端点
//     清理，TaskRepository.Delete 为唯一入口并统一写审计）。
//   - AuditEvent：只增不改，独立保留（不随 task rm 删除）。
//
// Raw-First 数据边界：Finding.Value 与 Evidence.Context 保存完整原始内容与上下文
// （含真实 Token、Cookie、密码等敏感信息），不做自动掩码并直接持久化到本地 SQLite；
// Normalized 规范化值用于 HMAC 指纹计算与去重（不是脱敏）。本地数据库、WAL/SHM、
// 备份与导出文件由用户负责保护；Cormorant 不会因此自动向外部服务发送数据。
package domain
