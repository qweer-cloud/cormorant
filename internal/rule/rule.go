// Package rule 定义 Cormorant 的规则模型与 15 类内置规则。
//
// 设计取向：正则只负责“圈候选”，是否相信这个候选由 Validate 里的确定性校验决定
// （身份证校验位、银行卡 Luhn、JWT 真解码、AK 前缀与上下文等）。
package rule

import "regexp"

// Tier 表示规则的可信分级，决定验收标准与默认展示方式。
type Tier string

const (
	// TierA 结构型：算法/校验位可判定真伪，要求零误报。
	TierA Tier = "A"
	// TierB 上下文型：依赖关键词与形态，允许少量低置信项。
	TierB Tier = "B"
	// TierC 模糊型：天然有歧义，只作线索，默认标“待确认”。
	TierC Tier = "C"
)

// LooseConfidenceCap 是宽松（loose）规则命中的置信度上限（批次 5）。
// 取 59：低于既有“高置信”门槛 60（占位提示、--min-confidence 60 的口径），
// 使宽松线索永远不以高置信姿态进入结果；封顶是取 min 的幂等操作，
// 与既有表达式降至 40、占位降至 32 的逐条降级不叠加、不打架
// （已更低者保持原值，只封顶不抬升）。
const LooseConfidenceCap = 59

// Match 是校验通过后的一次命中。
type Match struct {
	Start      int // 命中在文本中的起始字节偏移（含）
	End        int // 结束字节偏移（不含）
	Normalized string
	Confidence int
	Tentative  bool
	// Loose 表示命中来自宽松规则（Rule.Loose）：天然易误报，只作线索。
	// 由引擎按规则定义统一置位，规则 Validate 不必（也不应）自行设置；
	// 引擎同时封顶置信度并置 Tentative，报告据此分区、门禁据此排除。
	Loose   bool
	Preview string // 可选：用于展示的替代文本（如多行堆栈只展示一行）
	Meta    map[string]string
}

// Rule 描述一类敏感信息的识别规则。
type Rule struct {
	ID          string
	Name        string
	Tier        Tier
	Description string
	Sensitive   bool // 命中值是否属于密钥/敏感类（仅作规则分类元数据，不做掩码）
	// Loose 标记宽松/易误报规则（批次 5）：命中只作线索，引擎统一封顶
	// 置信度（LooseConfidenceCap）、置 Tentative 并给 Finding 打 loose 标记，
	// 报告单独分区“线索（待确认）”，不进 confirmed 集合（批次 2/3 消费）。
	// 与 Tier 的关系：TierC 规则必须 Loose（有测试强制）；TierA/B 规则
	// 原则上不标 Loose——逐条降级（表达式 40 / 占位 32 / 泛名 Cookie 封顶等）
	// 已覆盖其误报面，整规则标 loose 会误伤真命中。未来确需时可标，
	// 引擎处理与 Tier 无关。
	Loose    bool
	Priority int // 区间重叠时优先级高者胜出
	Pattern  *regexp.Regexp
	// Validate 接收全文与 FindAllStringSubmatchIndex 返回的索引数组，
	// 返回 nil 表示这是误报，丢弃。
	Validate func(text string, idx []int) *Match
	// ValidateAll 可选批量校验：一次拿到该规则在全文的全部正则索引，返回
	// 按输入顺序排列的命中（nil 丢弃）。用于消除“每个命中都从自身位置重复
	// 扫描后续文本”的 O(n²) 退化（stack_trace 连续帧扩展）；设置后引擎优先使用。
	ValidateAll func(text string, allIdx [][]int) []*Match
	// InnerConfidenceCap >0 时，引擎在被拒候选 span 内回溯找到的内层命中
	// 置信度上限（数字型规则用校验位挖掘内层值时降置信，防订单号误报高置信）。
	InnerConfidenceCap int
}
