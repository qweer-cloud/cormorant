package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 跨任务 finding 注册表（批次 2）：稳定去重键 + 双状态。
//
// 现有 Finding 按 ScanTask 独立归属（历史任务查询语义不变）；注册表是叠加的
// 跨扫描索引：同一（规则 + 规范化来源 + 提取值）在多次扫描中映射到同一
// 去重键，只更新 last_seen / 出现次数，不新增注册表行。真实性与报告进度
// 两个状态存注册表，跨扫描保留；任务内 Finding 仍照旧落库，经
// finding_dedup_links 关联去重键。
//
// Raw-First：注册表保存完整原始值与规范化来源标识，不做脱敏。

// ---- 真实性（verdict）----

// Verdict Finding 的真实性裁决。离线工具无 fixed 概念。
type Verdict string

const (
	// VerdictPending 待裁决（默认）。
	VerdictPending Verdict = "pending"
	// VerdictConfirmed 已确认真实（服务层要求有关联证据出处）。
	VerdictConfirmed Verdict = "confirmed"
	// VerdictFalsePositive 误报。
	VerdictFalsePositive Verdict = "false_positive"
	// VerdictIgnored 忽略（真实但不处理）。
	VerdictIgnored Verdict = "ignored"
)

// Valid 判断是否为合法真实性取值（空不合法；人的「未裁决」用空串单独表达）。
func (v Verdict) Valid() bool {
	switch v {
	case VerdictPending, VerdictConfirmed, VerdictFalsePositive, VerdictIgnored:
		return true
	}
	return false
}

// ---- 报告进度（report status）----

// ReportStatus Finding 的报告进度，与真实性正交。
type ReportStatus string

const (
	// ReportNone 未进入报告流程（默认）。
	ReportNone ReportStatus = "none"
	// ReportReady 已通过报告就绪门禁（只能由门禁写入，禁止手工设置）。
	ReportReady ReportStatus = "ready"
	// ReportSubmitted 已提交。
	ReportSubmitted ReportStatus = "submitted"
	// ReportAccepted 已被接受。
	ReportAccepted ReportStatus = "accepted"
	// ReportRejected 已被拒绝。
	ReportRejected ReportStatus = "rejected"
	// ReportDuplicate 与已有报告重复。
	ReportDuplicate ReportStatus = "duplicate"
)

// Valid 判断是否为合法报告进度取值。
func (s ReportStatus) Valid() bool {
	switch s {
	case ReportNone, ReportReady, ReportSubmitted, ReportAccepted, ReportRejected, ReportDuplicate:
		return true
	}
	return false
}

// reportTransitions 合法报告进度流转（不含同态空转，同态由服务层按幂等处理）。
//
//	none      -> ready（仅门禁）
//	ready     -> submitted / none（撤回）
//	submitted -> accepted / rejected / duplicate
//	rejected  -> none（返工重走门禁）
//	duplicate -> none（误判重复时重置）
//	accepted  -> none（显式重置；否则为终态）
//
// 手工设置 ready 的禁令在服务层执行（MarkReportStatus 拒绝 ready，
// 只有门禁内部方法 MarkReportReady 可写入）；本表只表达流转合法性。
var reportTransitions = map[ReportStatus]map[ReportStatus]bool{
	ReportNone:      {ReportReady: true},
	ReportReady:     {ReportSubmitted: true, ReportNone: true},
	ReportSubmitted: {ReportAccepted: true, ReportRejected: true, ReportDuplicate: true},
	ReportRejected:  {ReportNone: true},
	ReportDuplicate: {ReportNone: true},
	ReportAccepted:  {ReportNone: true},
}

// CanTransitionReport 判断报告进度 from -> to 是否合法（同态返回 false）。
func CanTransitionReport(from, to ReportStatus) bool {
	if !from.Valid() || !to.Valid() || from == to {
		return false
	}
	return reportTransitions[from][to]
}

// ---- 稳定去重键 ----

// DedupKey 跨扫描稳定去重键：SHA-256(规则ID + 规范化来源标识 + 提取值)
// 的十六进制截断（前 32 个 hex 字符 = 128 bit）。
type DedupKey string

// DedupKeyHexLen 去重键存储长度（hex 字符数）。
const DedupKeyHexLen = 32

// Valid 判断去重键格式（32 位小写 hex）。
func (k DedupKey) Valid() bool {
	if len(k) != DedupKeyHexLen {
		return false
	}
	for _, c := range k {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ComputeDedupKey 计算去重键。normalizedSource 须先经 SourceIdentity.Normalized
// 规范化；value 为提取到的完整原始值（Raw-First，不规范化、不脱敏）。
// 偏移（byte_offset/line/column）与 HAR entry 索引不进键，只作辅助字段保存，
// 避免文件版本漂移或 entry 增删导致同一发现换键。
func ComputeDedupKey(ruleID, normalizedSource, value string) DedupKey {
	h := sha256.New()
	h.Write([]byte(ruleID))
	h.Write([]byte{0})
	h.Write([]byte(normalizedSource))
	h.Write([]byte{0})
	h.Write([]byte(value))
	return DedupKey(hex.EncodeToString(h.Sum(nil))[:DedupKeyHexLen])
}

// SourceIdentity 一次命中的来源标识（规范化前）。
//
//   - 普通文件/目录扫描：Path 为输入文件路径，EntryURL 为空；
//   - HAR：Path 为 HAR 文件路径，EntryMethod/EntryURL/Part 标识 entry 事务；
//     EntryIndex 仅作辅助（不进键），URL 缺失时才回退用 entry 索引标识；
//   - 文本/stdin：Path 为展示标签（如 <text>）。
type SourceIdentity struct {
	Path        string
	EntryMethod string
	EntryURL    string
	Part        string // EvidencePart 取值；普通文件为 "text" 或空
	EntryIndex  *int   // 辅助定位，不进键（URL 缺失时回退标识除外）
}

// Normalized 返回规范化来源标识字符串（进键的唯一来源形式）：
//
//   - HAR（EntryURL 非空）：har:<规范化HAR路径>|<METHOD> <规范化URL>|<part>
//   - HAR 且 URL 缺失：har:<规范化HAR路径>|entry#<索引>|<part>
//   - 其他：file:<规范化路径>
func (s SourceIdentity) Normalized() string {
	p := NormalizeWindowsPath(s.Path)
	if strings.TrimSpace(s.EntryURL) != "" {
		method := strings.ToUpper(strings.TrimSpace(s.EntryMethod))
		if method == "" {
			method = "GET"
		}
		return "har:" + p + "|" + method + " " + normalizeEntryURL(s.EntryURL) + "|" + strings.TrimSpace(s.Part)
	}
	if s.EntryIndex != nil && isHARPath(s.Path) {
		return "har:" + p + "|entry#" + strconv.Itoa(*s.EntryIndex) + "|" + strings.TrimSpace(s.Part)
	}
	return "file:" + p
}

func isHARPath(p string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(p)), ".har")
}

// NormalizeWindowsPath 规范化 Windows 路径以便跨扫描稳定比较：
// 分隔符统一为 /、词法消解 . 与 ..、折叠重复分隔符、去尾部分隔符、
// 处理扩展长度前缀（\\?\ 与 \\?\UNC\）、整体小写（Windows 文件系统
// 大小写不敏感；产品定位 Windows 11）。UNC 路径保留 // 前缀。
// 非路径标签（如 <text>）同样小写化，语义不变。
func NormalizeWindowsPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	// 扩展长度前缀：//?/C:/... -> C:/...；//?/UNC/server/share -> //server/share。
	if strings.HasPrefix(p, "//?/") {
		rest := p[len("//?/"):]
		if len(rest) >= 4 && strings.EqualFold(rest[:4], "UNC/") {
			p = "//" + rest[4:]
		} else {
			p = rest
		}
	}
	unc := strings.HasPrefix(p, "//")
	var cleaned string
	switch {
	case unc:
		// path.Clean 会把 // 折叠为 /，UNC 前缀单独保留。
		cleaned = "/" + path.Clean("/"+strings.TrimLeft(p, "/"))
	case isDrivePath(p):
		// C:/a/../b -> C:/b（Clean 不处理盘符冒号，但词法消解正确）。
		cleaned = path.Clean(p)
	case strings.HasPrefix(p, "/"):
		cleaned = path.Clean(p)
	default:
		// 相对路径保持相对形式（不伪造根）。
		cleaned = path.Clean(p)
	}
	if cleaned == "." {
		cleaned = ""
	}
	return strings.ToLower(cleaned)
}

func isDrivePath(p string) bool {
	return len(p) >= 2 && p[1] == ':' &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

// normalizeEntryURL 规范化 HAR entry 的请求 URL 作为 entry 标识：
// scheme/host 小写、去默认端口、去 fragment；路径保留大小写（URL 路径
// 大小写敏感）；query 只保留排序后的参数名（参数值常含签名/令牌会轮换，
// 进键会导致同一 entry 每次换键；同路径同参数名集合视为同一 entry 标识）。
// 解析失败时原样去空白返回（不伪造）。
func normalizeEntryURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" &&
		!((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
		host = host + ":" + port
	}
	out := scheme + "://" + host + u.EscapedPath()
	if keys := sortedQueryKeys(u.RawQuery); len(keys) > 0 {
		out += "?" + strings.Join(keys, "&")
	}
	return out
}

func sortedQueryKeys(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, pair := range strings.Split(rawQuery, "&") {
		k := pair
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			k = pair[:eq]
		}
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- 注册表记录 ----

// RegistryRecord 跨任务 finding 注册表一行（一个去重键）。
//
// AI 标记与人的裁决分开存储：AIVerdict 恒有值（默认 pending），
// HumanVerdict 空串表示人尚未裁决。EffectiveVerdict 规则：
// 人已裁决（HumanVerdict 非空，含显式 pending）以人为准，否则取 AI 标记。
// AI 标记永不覆盖人的裁决。
type RegistryRecord struct {
	Key           DedupKey
	RuleID        string
	SourceID      string // 规范化来源标识（进键形式）；任务删除且无剩余关联时清空
	Value         string // 完整原始值（Raw-First）；同上清空
	Category      string
	Severity      Severity
	FirstSeen     time.Time
	LastSeen      time.Time
	SeenCount     int // 出现次数（每次扫描命中该键 +1，同一 Finding 重复观察不重复计）
	FirstTaskID   TaskID
	LastTaskID    TaskID
	LastFindingID FindingID

	AIVerdict      Verdict
	AIVerdictAt    *time.Time
	AINote         string
	HumanVerdict   Verdict // 空 = 人未裁决
	HumanVerdictAt *time.Time
	HumanNote      string

	ReportStatus   ReportStatus
	ReportStatusAt *time.Time

	// EvidenceRef 最近一次观察的证据出处描述（来源标识 + 部位/entry）。
	// 空表示无关联证据出处，服务层据此拒绝标 confirmed。
	EvidenceRef string
	// LastEntryIndex / LastByteOffset 辅助定位（不进键）。
	LastEntryIndex *int
	LastByteOffset *int64
}

// EffectiveVerdict 生效真实性：人的裁决优先于 AI 标记。
func (r RegistryRecord) EffectiveVerdict() Verdict {
	if r.HumanVerdict != "" {
		return r.HumanVerdict
	}
	if r.AIVerdict != "" {
		return r.AIVerdict
	}
	return VerdictPending
}

// Validate 校验注册表记录字段合法性（仓储写入前调用）。
func (r RegistryRecord) Validate() error {
	if !r.Key.Valid() {
		return fmt.Errorf("%w: dedup_key 格式不合法 %q", ErrInvalidArgument, r.Key)
	}
	if r.RuleID == "" {
		return fmt.Errorf("%w: registry rule_id 必填", ErrInvalidArgument)
	}
	if r.Severity != "" && !r.Severity.Valid() {
		return fmt.Errorf("%w: registry 未知 severity %q", ErrInvalidArgument, r.Severity)
	}
	if r.AIVerdict != "" && !r.AIVerdict.Valid() {
		return fmt.Errorf("%w: registry 未知 ai_verdict %q", ErrInvalidArgument, r.AIVerdict)
	}
	if r.HumanVerdict != "" && !r.HumanVerdict.Valid() {
		return fmt.Errorf("%w: registry 未知 human_verdict %q", ErrInvalidArgument, r.HumanVerdict)
	}
	if r.ReportStatus != "" && !r.ReportStatus.Valid() {
		return fmt.Errorf("%w: registry 未知 report_status %q", ErrInvalidArgument, r.ReportStatus)
	}
	if r.SeenCount < 0 {
		return fmt.Errorf("%w: registry seen_count 不能为负", ErrInvalidArgument)
	}
	return nil
}

// RegistryObservation 一次扫描对某个去重键的观察（落库时 upsert 注册表）。
type RegistryObservation struct {
	Key         DedupKey
	RuleID      string
	SourceID    string // 规范化来源标识
	Value       string // 完整原始值
	Category    string
	Severity    Severity
	EvidenceRef string // 证据出处描述；无证据时为空
	TaskID      TaskID
	FindingID   FindingID
	EntryIndex  *int   // 辅助定位，不进键
	ByteOffset  *int64 // 辅助定位，不进键
	SeenAt      time.Time
	// Backfill 旧库回填观察：行已存在时只补关联、不累加次数不更新
	// last_seen；行不存在时以 SeenAt 为 first/last_seen 建行（次数 1）。
	Backfill bool
}

// RegistryFilter 注册表查询条件。
type RegistryFilter struct {
	Verdicts       []Verdict      // 按生效真实性（人优先）过滤；空 = 不限
	ReportStatuses []ReportStatus // 空 = 不限
	RuleIDs        []string       // 空 = 不限
	TaskID         TaskID         // 非空 = 只看与该任务 finding 关联的键
	Target         string         // 非空 = 只看该目标任务关联的键（经 links→scan_tasks）
	Limit          int            // 0 = 不限（仓储硬上限兜底）
}
