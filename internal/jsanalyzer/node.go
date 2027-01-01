package jsanalyzer

import (
	"sort"
	"strings"
	"unicode/utf8"

	"cormorant/internal/jsgrammar"
	sitter "github.com/odvcencio/gotreesitter"
)

var jsLanguage = jsgrammar.JSLanguage()

// astNode 是 gotreesitter 节点的轻量包装，提供带原始源码的便捷访问与位置信息。
type astNode struct {
	n   *sitter.Node
	src []byte
}

func (n *astNode) valid() bool { return n != nil && n.n != nil }

func (n *astNode) typ() string {
	if !n.valid() {
		return ""
	}
	return n.n.Type(jsLanguage)
}

func (n *astNode) text() string {
	if !n.valid() {
		return ""
	}
	return n.n.Text(n.src)
}

func (n *astNode) startByte() int {
	if !n.valid() {
		return 0
	}
	return int(n.n.StartByte())
}

func (n *astNode) endByte() int {
	if !n.valid() {
		return 0
	}
	return int(n.n.EndByte())
}

func (n *astNode) childByField(name string) *astNode {
	if !n.valid() {
		return nil
	}
	child := n.n.ChildByFieldName(name, jsLanguage)
	if child == nil {
		return nil
	}
	return &astNode{n: child, src: n.src}
}

// namedChild 返回第 i 个命名子节点。gotreesitter 的 NamedChild/NamedChildCount
// 每次都从头扫描全部子节点，在 program 等子节点很多的节点上反复调用是 O(n²)；
// Child(i) 是 O(1)，这里单趟遍历到目标即停。
func (n *astNode) namedChild(i int) *astNode {
	if !n.valid() || i < 0 {
		return nil
	}
	seen := 0
	for j, cnt := 0, n.n.ChildCount(); j < cnt; j++ {
		child := n.n.Child(j)
		if child == nil || !child.IsNamed() {
			continue
		}
		if seen == i {
			return &astNode{n: child, src: n.src}
		}
		seen++
	}
	return nil
}

func (n *astNode) namedChildCount() int {
	if !n.valid() {
		return 0
	}
	return int(n.n.NamedChildCount())
}

func (n *astNode) namedChildren() []*astNode {
	if !n.valid() {
		return nil
	}
	cnt := n.n.ChildCount()
	out := make([]*astNode, 0, cnt)
	for i := 0; i < cnt; i++ {
		child := n.n.Child(i)
		if child == nil || !child.IsNamed() {
			continue
		}
		out = append(out, &astNode{n: child, src: n.src})
	}
	return out
}

func (n *astNode) children() []*astNode {
	if !n.valid() {
		return nil
	}
	cnt := int(n.n.ChildCount())
	out := make([]*astNode, 0, cnt)
	for i := 0; i < cnt; i++ {
		child := n.n.Child(i)
		if child == nil {
			continue
		}
		out = append(out, &astNode{n: child, src: n.src})
	}
	return out
}

func (n *astNode) parent() *astNode {
	if !n.valid() {
		return nil
	}
	p := n.n.Parent()
	if p == nil {
		return nil
	}
	return &astNode{n: p, src: n.src}
}

// rawString 返回去掉首尾引号/反引号的原始字符串内容。
func (n *astNode) rawString() string {
	return dequote(n.text())
}

// decodedString 解码带引号 JS 字符串字面量。
func (n *astNode) decodedString() string {
	return DecodeString(n.text())
}

// IsStringy 判断节点是否为字符串字面量、模板字符串或字符串开头的拼接表达式。
func (n *astNode) IsStringy() bool {
	if n == nil || !n.valid() {
		return false
	}
	switch n.typ() {
	case "string", "template_string":
		return true
	case "binary_expression", "parenthesized_expression":
		content := strings.TrimSpace(n.text())
		if content == "" {
			return false
		}
		c := content[0]
		return c == '"' || c == '\'' || c == '`'
	}
	return false
}

func isStringLikeType(t string) bool {
	return t == "string" || t == "template_string"
}

func isStatementOrBlock(t string) bool {
	switch t {
	case "program", "statement_block":
		return true
	}
	return false
}

func isFunctionType(t string) bool {
	switch t {
	case "function_declaration", "function_expression", "function", "arrow_function",
		"generator_function", "generator_function_declaration", "method_definition":
		return true
	}
	return false
}

// sourceIndex 预处理换行位置，按字节偏移计算 1-based 行号与 1-based rune 列号。
type sourceIndex struct {
	cacheLineStart int
	cacheCountedTo int
	cacheRunes     int
	cacheValid     bool
	lineStarts     []int
}

func newSourceIndex(src []byte) *sourceIndex {
	starts := []int{0}
	for i, b := range src {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &sourceIndex{lineStarts: starts}
}

func (si *sourceIndex) lineCol(src []byte, off int) (int, int) {
	if off < 0 {
		off = 0
	}
	if off > len(src) {
		off = len(src)
	}
	// 找到最后一个 <= off 的行首
	idx := sort.Search(len(si.lineStarts), func(i int) bool { return si.lineStarts[i] > off }) - 1
	if idx < 0 {
		idx = 0
	}
	ls := si.lineStarts[idx]
	// 单行压缩包内大量端点按偏移递增查询时增量计数，避免 O(n²) rune 扫描。
	if si.cacheValid && si.cacheLineStart == ls && off >= si.cacheCountedTo {
		si.cacheRunes += utf8.RuneCount(src[si.cacheCountedTo:off])
	} else {
		si.cacheRunes = utf8.RuneCount(src[ls:off])
		si.cacheLineStart = ls
		si.cacheValid = true
	}
	si.cacheCountedTo = off
	return idx + 1, si.cacheRunes + 1
}

func (si *sourceIndex) position(src []byte, n *astNode) Position {
	if !n.valid() {
		return Position{}
	}
	sb, eb := n.startByte(), n.endByte()
	if sb < 0 {
		sb = 0
	}
	if eb > len(src) {
		eb = len(src)
	}
	if eb < sb {
		eb = sb
	}
	sl, sc := si.lineCol(src, sb)
	el, ec := si.lineCol(src, eb)
	return Position{
		StartByte: sb, EndByte: eb,
		StartLine: sl, StartColumn: sc,
		EndLine: el, EndColumn: ec,
	}
}

func normalizeCalleeName(s string) string {
	return strings.TrimSpace(s)
}
