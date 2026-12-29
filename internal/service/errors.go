package service

import "errors"

// 本包哨兵错误。domain 哨兵（ErrNotFound/ErrInvalidTransition/…）原样透传，
// 调用方用 errors.Is 判定。
var (
	// ErrAlreadyRunning 同一任务已在执行，拒绝重复 Start。
	ErrAlreadyRunning = errors.New("service: 任务已在运行")
	// ErrMissingFingerprint 未注入 HMAC 指纹服务。
	ErrMissingFingerprint = errors.New("service: 缺少 fingerprint.Service")
	// ErrMissingStore 未注入 Store。
	ErrMissingStore = errors.New("service: 缺少 domain.Store")
	// ErrUnsupportedInput 该输入类型尚不支持自动扫描（如 stdin）。
	ErrUnsupportedInput = errors.New("service: 不支持的输入类型")
	// ErrNoInputs 任务没有可扫描的输入（目录全空/全跳过、二进制、坏 HAR
	// 等零单元仍以此失败关闭；显式空/纯空白文件与内联不走此路径，
	// 按 completed 0 findings + EmptyInputWarning 处理）。
	ErrNoInputs = errors.New("service: 任务没有可扫描的输入")
	// ErrInputIdentityConflict 同一 ScanInput.ID 被解析为多个执行单元（Z1-B 防御）。
	// 正常 API 不会产生该状态；出现即失败关闭，禁止 map 后写覆盖。
	ErrInputIdentityConflict = errors.New("service: 输入身份对应多个执行单元")

	// ErrSessionNotFound 会话不存在（或已被清理）。
	ErrSessionNotFound = errors.New("service: 会话不存在")
	// ErrSessionNotReady 会话仍处于 Open（扫描尚未发布快照），不得读取明文。
	ErrSessionNotReady = errors.New("service: 会话尚未就绪")
	// ErrSessionReleased 会话已被显式释放。
	ErrSessionReleased = errors.New("service: 会话已释放")
	// ErrSessionExpired 会话已过期（超过保留时间）。
	ErrSessionExpired = errors.New("service: 会话已过期")
	// ErrSessionNoSnapshot 会话处于无快照终态（扫描在创建 Collector 前失败）。
	// 禁止用空切片冒充「零条结果」，必须可区分「空 Filled(0)」与「无快照」。
	ErrSessionNoSnapshot = errors.New("service: 会话无可读快照")
	// ErrSessionClosed 会话已处于终态，拒绝后续快照发布（Set 幂等丢弃）。
	ErrSessionClosed = errors.New("service: 会话已关闭")
	// ErrSessionForbidden 会话与任务不匹配（跨任务访问拒绝）。
	ErrSessionForbidden = errors.New("service: 会话不属于该任务")
	// ErrServiceClosed Service 已关闭（关闭屏障后拒绝新任务/启动）。
	ErrServiceClosed = errors.New("service: 服务已关闭")
	// ErrTaskNotFinished Wait 时任务尚在 Pending/Running（无本进程句柄）。
	ErrTaskNotFinished = errors.New("service: 任务尚未到达终态")
	// ErrTaskTerminalExternal 任务已被外部（跨进程 Recover/Cancel）置为终态，
	// 本进程扫描结果被丢弃，不得发布 Filled 快照。
	ErrTaskTerminalExternal = errors.New("service: 任务已被外部置为终态")
	// ErrFindingDropped 单条 Finding 因无有效规范化值被丢弃（调用方计数+告警）。
	ErrFindingDropped = errors.New("service: finding 无有效规范化值已丢弃")

	// ErrReportReadyGateOnly ready 只能由报告就绪门禁写入，手工设置被拒。
	ErrReportReadyGateOnly = errors.New("service: report_status=ready 只能由报告就绪门禁写入，不能手工设置")
	// ErrConfirmedNeedsEvidence 标 confirmed 必须有关联证据出处。
	ErrConfirmedNeedsEvidence = errors.New("service: 标 confirmed 必须有关联证据出处（evidence_ref 非空）")
)
