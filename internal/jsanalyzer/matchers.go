package jsanalyzer

import (
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// jsValKind 表示 JS 原始值类型，用于区分 + 的数值加法与字符串拼接。
type jsValKind int

const (
	jsValString jsValKind = iota
	jsValNumber
	jsValBool
	jsValNull
)

type jsVal struct {
	kind jsValKind
	str  string
	num  float64
}

// formatJSNumber 按 JS Number.prototype.toString 语义格式化：
// [1e-6, 1e21) 用定点，其余用指数（1e+21 / 1e-7）。
func formatJSNumber(n float64) string {
	if n == 0 {
		return "0"
	}
	abs := math.Abs(n)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	s := strconv.FormatFloat(n, 'e', -1, 64) // 如 1e+21 / 1e-07
	if i := strings.IndexByte(s, 'e'); i >= 0 {
		mant, exp := s[:i], s[i+1:]
		sign := "+"
		if strings.HasPrefix(exp, "-") {
			sign = "-"
			exp = exp[1:]
		} else {
			exp = strings.TrimPrefix(exp, "+")
		}
		exp = strings.TrimLeft(exp, "0")
		if exp == "" {
			exp = "0"
		}
		return mant + "e" + sign + exp
	}
	return s
}

func jsPrimToNumber(v jsVal) (float64, bool) {
	switch v.kind {
	case jsValNumber:
		return v.num, true
	case jsValBool:
		if v.str == "true" {
			return 1, true
		}
		return 0, true
	case jsValNull:
		return 0, true
	default:
		return 0, false
	}
}

func (v jsVal) toString() string {
	switch v.kind {
	case jsValNumber:
		return formatJSNumber(v.num)
	case jsValNull:
		return "null"
	default:
		return v.str
	}
}

// maxASTDepth 限制 jsanalyzer 自身 AST 递归遍历的最大深度，防止恶意超深嵌套输入
// 导致无限递归或深层 O(depth²) 扫描；到达上限时停止向更深层递归并输出一次告警。
const maxASTDepth = 1000

const depthTruncWarn = "JS AST 嵌套深度超过静态分析上限，已停止向超深层递归"

type scope struct {
	parent    *scope
	isFunc    bool // 函数/程序作用域（var 声明提升目标）
	constants map[string]jsVal
	axiosBase map[string]string
	xhrInst   map[string]bool
	fetchFns  map[string]bool   // 已知 fetch 函数别名（import/require/赋值别名）
	verbFns   map[string]string // 已知 axios verb 函数别名 -> verb（解构/导入）
	blocked   map[string]bool
	declared  map[string]bool     // 当前词法作用域本地声明/绑定的名字（用于赋值向声明作用域传播）
	prefixSrc map[string]string   // 变量 -> 动态前缀来源名（PageContext 等隐藏字段）
	objKeys   map[string][]string // 对象字面量变量 -> 顶层键名（data 参数关联用）
}

func newScope(parent *scope) *scope {
	return &scope{
		parent:    parent,
		constants: map[string]jsVal{},
		axiosBase: map[string]string{},
		xhrInst:   map[string]bool{},
		fetchFns:  map[string]bool{},
		verbFns:   map[string]string{},
		blocked:   map[string]bool{},
		declared:  map[string]bool{},
		prefixSrc: map[string]string{},
		objKeys:   map[string][]string{},
	}
}

func newFuncScope(parent *scope) *scope {
	s := newScope(parent)
	s.isFunc = true
	return s
}

// functionScope 返回最近的函数/程序作用域（var 提升目标）。
func (s *scope) functionScope() *scope {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.isFunc || cur.parent == nil {
			return cur
		}
	}
	return s
}

func (s *scope) declareLocal(name string) {
	if name != "" {
		s.declared[name] = true
	}
}

// scopeForAssignment 返回 name 被本地声明的作用域；未找到声明时返回当前作用域。
func (s *scope) scopeForAssignment(name string) *scope {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.declared[name] {
			return cur
		}
	}
	return s
}

func (s *scope) lookupPrim(name string) (jsVal, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.constants[name]; ok {
			return v, true
		}
		if cur.blocked[name] {
			return jsVal{}, false
		}
	}
	return jsVal{}, false
}

func (s *scope) lookupAxiosBase(name string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.axiosBase[name]; ok {
			return v, true
		}
		if cur.blocked[name] {
			return "", false
		}
	}
	return "", false
}

func (s *scope) block(name string) {
	if name != "" {
		s.blocked[name] = true
		delete(s.constants, name)
		delete(s.axiosBase, name)
		delete(s.xhrInst, name)
		delete(s.fetchFns, name)
		delete(s.verbFns, name)
		delete(s.prefixSrc, name)
		delete(s.objKeys, name)
	}
}

func (s *scope) bindFetchFn(name string) {
	if name == "" {
		return
	}
	s.fetchFns[name] = true
	delete(s.constants, name)
	delete(s.axiosBase, name)
	delete(s.xhrInst, name)
	delete(s.verbFns, name)
	delete(s.blocked, name)
	delete(s.prefixSrc, name)
	delete(s.objKeys, name)
}

func (s *scope) bindVerbFn(name, verb, base string) {
	if name == "" || verb == "" {
		return
	}
	s.verbFns[name] = verb + "\x00" + base
	delete(s.constants, name)
	delete(s.axiosBase, name)
	delete(s.xhrInst, name)
	delete(s.fetchFns, name)
	delete(s.blocked, name)
	delete(s.prefixSrc, name)
	delete(s.objKeys, name)
}

func (s *scope) lookupFetchFn(name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.fetchFns[name] {
			return true
		}
		if cur.blocked[name] {
			return false
		}
	}
	return false
}

func (s *scope) lookupVerbFn(name string) (verb, base string, ok bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, hit := cur.verbFns[name]; hit {
			parts := strings.SplitN(v, "\x00", 2)
			if len(parts) == 2 {
				return parts[0], parts[1], true
			}
			return parts[0], "", true
		}
		if cur.blocked[name] {
			return "", "", false
		}
	}
	return "", "", false
}

func (s *scope) bindConst(name string, v jsVal) {
	if name == "" {
		return
	}
	s.constants[name] = v
	delete(s.blocked, name)
	delete(s.objKeys, name)
	if !(v.kind == jsValString && strings.HasPrefix(v.str, ExpressionPlaceholder+"/")) {
		delete(s.prefixSrc, name)
	}
	delete(s.axiosBase, name)
	delete(s.xhrInst, name)
	delete(s.fetchFns, name)
	delete(s.verbFns, name)
}

func (s *scope) bindAxiosInstance(name, base string) {
	if name == "" {
		return
	}
	s.axiosBase[name] = base
	delete(s.constants, name)
	delete(s.blocked, name)
	delete(s.prefixSrc, name)
	delete(s.objKeys, name)
	delete(s.xhrInst, name)
	delete(s.fetchFns, name)
	delete(s.verbFns, name)
}

func (s *scope) bindXHRInstance(name string) {
	if name == "" {
		return
	}
	s.xhrInst[name] = true
	delete(s.constants, name)
	delete(s.axiosBase, name)
	delete(s.blocked, name)
	delete(s.prefixSrc, name)
	delete(s.objKeys, name)
	delete(s.fetchFns, name)
	delete(s.verbFns, name)
}

func (s *scope) lookupXHRInstance(name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.xhrInst[name] {
			return true
		}
		if cur.blocked[name] {
			return false
		}
	}
	return false
}

func (s *scope) bindPrefixSrc(name, src string) {
	if name == "" || src == "" {
		return
	}
	s.prefixSrc[name] = src
	delete(s.blocked, name)
}

func (s *scope) lookupPrefixSrc(name string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.prefixSrc[name]; ok {
			return v, true
		}
		if cur.blocked[name] {
			return "", false
		}
	}
	return "", false
}

// bindObjKeys 记录对象字面量变量的顶层键名，供 var data = {...};
// $.ajax({data: data}) 这类参数关联提取参数名（值是否静态无关）。
func (s *scope) bindObjKeys(name string, keys []string) {
	if name == "" {
		return
	}
	if len(keys) == 0 {
		delete(s.objKeys, name)
		return
	}
	s.objKeys[name] = keys
}

func (s *scope) lookupObjKeys(name string) ([]string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.objKeys[name]; ok {
			return v, true
		}
		if cur.blocked[name] {
			return nil, false
		}
	}
	return nil, false
}

func (s *scope) isShadowed(name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if _, ok := cur.axiosBase[name]; ok {
			return false // 已识别的 axios 实例变量不作为遮蔽处理
		}
		if cur.xhrInst[name] {
			return false // 已识别的 XMLHttpRequest 实例变量不作为遮蔽处理
		}
		if cur.fetchFns[name] {
			return false
		}
		if _, ok := cur.verbFns[name]; ok {
			return false
		}
		if cur.blocked[name] {
			return true
		}
		if _, ok := cur.constants[name]; ok {
			return true
		}
	}
	return false
}

type analyzer struct {
	src              []byte
	idx              *sourceIndex
	tree             *sitter.Tree
	root             *astNode
	claimed          map[int]bool
	endpoints        []Endpoint
	defaultAxiosBase string
	hasError         bool
	walkDepth        int
	extraWarnings    []string
	shadowScopes     []lexicalShadowScope // 精确到函数/块/catch 自身范围的遮蔽表（仅在语法错误文件中构建）
	assignedCache    map[[2]int]map[string]bool
	xhrCallCache     map[[2]int][]xhrCallSite
}

func (a *analyzer) noteDepthLimit() {
	for _, w := range a.extraWarnings {
		if w == depthTruncWarn {
			return
		}
	}
	a.extraWarnings = append(a.extraWarnings, depthTruncWarn)
}

// maxParseBracketDepth 是交给第三方解析器前的最大括号嵌套深度上限。
// gotreesitter 在超深模板替换（${${...}}）错误恢复中存在超线性节点分配与 GC 放大，
// 通过解析前等长空白截断（保留换行与字节偏移）把极端深度挡在解析器之外。
const maxParseBracketDepth = 1024

const lexDepthTruncWarn = "JS 词法括号嵌套深度超过解析上限，超深嵌套片段已按空白截断"

// capLexicalBracketDepth 以线性时间扫描 JS 源码（跳过引号字符串、模板文本、注释内的括号），
// 对超过 maxDepth 的整段括号块替换为等长空格（保留 \r/\n），使解析后的 AST 字节偏移与原文一致，
// 且超深块内部与外部的闭合括号仍然配对，避免超深块本身触发语法错误与昂贵的分片重解析。
func capLexicalBracketDepth(src []byte, maxDepth int) ([]byte, bool) {
	const (
		lexCode = iota
		lexSingle
		lexDouble
		lexTemplateText
		lexLineComment
		lexBlockComment
	)
	var (
		out        []byte
		stack      []byte // '(' '[' '{' 或 'T'（模板 ${ 占位）
		mode       = lexCode
		resumeMode = lexCode
		skipping   bool
		skipDepth  int
		truncated  bool
	)
	blankByte := func(i int) {
		if src[i] == '\n' || src[i] == '\r' {
			return
		}
		if out == nil {
			out = append([]byte(nil), src...)
		}
		out[i] = ' '
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		if skipping {
			blankByte(i)
			switch c {
			case '(', '[', '{':
				skipDepth++
			case '$':
				if i+1 < len(src) && src[i+1] == '{' {
					blankByte(i + 1)
					skipDepth++
					i++
				}
			case ')', ']', '}':
				skipDepth--
				if skipDepth <= 0 {
					skipping = false
					mode = resumeMode
				}
			}
			continue
		}
		switch mode {
		case lexSingle, lexDouble:
			if c == '\\' {
				i++
				continue
			}
			if (mode == lexSingle && c == '\'') || (mode == lexDouble && c == '"') || c == '\n' {
				mode = lexCode
			}
			continue
		case lexLineComment:
			if c == '\n' {
				mode = lexCode
			}
			continue
		case lexBlockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				mode = lexCode
				i++
			}
			continue
		case lexTemplateText:
			if c == '\\' {
				i++
				continue
			}
			if c == '`' {
				mode = lexCode
				continue
			}
			if c != '$' || i+1 >= len(src) || src[i+1] != '{' {
				continue
			}
			// ${ 开启模板替换，进入代码模式
			if len(stack) >= maxDepth {
				blankByte(i)
				blankByte(i + 1)
				skipping = true
				skipDepth = 1
				resumeMode = lexTemplateText
				truncated = true
				i++
				continue
			}
			stack = append(stack, 'T')
			mode = lexCode
			i++
			continue
		}
		// lexCode：代码上下文
		switch c {
		case '\'':
			mode = lexSingle
		case '"':
			mode = lexDouble
		case '`':
			mode = lexTemplateText
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				mode = lexLineComment
				i++
			} else if i+1 < len(src) && src[i+1] == '*' {
				mode = lexBlockComment
				i++
			}
		case '(', '[', '{':
			if len(stack) >= maxDepth {
				blankByte(i)
				skipping = true
				skipDepth = 1
				resumeMode = lexCode
				truncated = true
				continue
			}
			stack = append(stack, c)
		case '$':
			if i+1 < len(src) && src[i+1] == '{' {
				if len(stack) >= maxDepth {
					blankByte(i)
					blankByte(i + 1)
					skipping = true
					skipDepth = 1
					resumeMode = lexCode
					truncated = true
					i++
					continue
				}
				stack = append(stack, 'T')
				i++
			}
		case ')', ']', '}':
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if c == '}' && top == 'T' {
					mode = lexTemplateText
				}
			}
		}
	}
	if out == nil {
		return src, false
	}
	return out, truncated
}

// capLongOperatorChains 截断单条语句内超过上限的二元运算符链尾部
// （80 万二元链解析曾耗时 32s）：保留偏移与语句边界后的内容，截断处以空格填充。
// 扫描跳过字符串/模板/注释；分号或花括号重置计数。
func capLongOperatorChains(src []byte) ([]byte, bool) {
	const maxOpsPerStatement = 50000
	ops := 0
	var quote byte
	escaped := false
	lineComment := false
	blockComment := false
	var out []byte
	truncated := false
	blanking := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if blanking {
			if c == ';' || c == '\n' {
				blanking = false
				ops = 0
			} else {
				if out == nil {
					out = append([]byte{}, src...)
				}
				out[i] = ' '
				continue
			}
		}
		if lineComment {
			if c == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				blockComment = false
				i++
			}
			continue
		}
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				lineComment = true
				i++
			} else if i+1 < len(src) && src[i+1] == '*' {
				blockComment = true
				i++
			}
		case ';', '{', '}':
			ops = 0
		case '+':
			if i+1 < len(src) && (src[i+1] == '+' || src[i+1] == '=') {
				i++
				continue
			}
			ops++
			if ops > maxOpsPerStatement {
				blanking = true
				truncated = true
				if out == nil {
					out = append([]byte{}, src...)
				}
				out[i] = ' '
			}
		}
	}
	if out == nil {
		return src, false
	}
	return out, truncated
}

func newAnalyzer(source []byte) (*analyzer, []string, error) {
	if jsLanguage == nil {
		return nil, nil, fmt.Errorf("JS 语法加载失败，已跳过 JS 分析")
	}
	parser := sitter.NewParser(jsLanguage)
	parseSrc, lexTruncated := capLexicalBracketDepth(source, maxParseBracketDepth)
	parseSrc, chainTruncated := capLongOperatorChains(parseSrc)
	tree, err := parser.Parse(parseSrc)
	if err != nil {
		return nil, nil, fmt.Errorf("JS 解析失败: %w", err)
	}
	if tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil, nil, fmt.Errorf("JS 解析失败: 空语法树")
	}
	root := &astNode{n: tree.RootNode(), src: source}
	a := &analyzer{
		src:      source,
		idx:      newSourceIndex(source),
		tree:     tree,
		root:     root,
		claimed:  map[int]bool{},
		hasError: aRootHasError(root),
	}
	var warnings []string
	if lexTruncated {
		warnings = append(warnings, lexDepthTruncWarn)
	}
	if chainTruncated {
		warnings = append(warnings, "JS 超长表达式链已截断分析（保留语句边界后的内容）")
	}
	if a.hasError {
		warnings = append(warnings, "JS 存在语法错误或不完整片段，已尽力分析可识别部分")
		// 仅在语法错误文件中构建精确字节范围的局部遮蔽表，避免对干净代码行为产生影响。
		a.shadowScopes = collectOriginalShadowScopes(root, a)
	}
	return a, warnings, nil
}

func aRootHasError(n *astNode) bool {
	if n == nil || n.n == nil {
		return false
	}
	return n.n.HasError()
}

func (a *analyzer) rootTreeHasError() bool {
	return aRootHasError(a.root)
}

func (a *analyzer) result() []Endpoint {
	return a.endpoints
}

func (a *analyzer) run() {
	if a.root == nil || !a.root.valid() {
		return
	}
	a.walkBlock(a.root, nil, nil)
}

func (a *analyzer) walkBlock(n *astNode, parent *scope, params []*astNode) {
	env := newScope(parent)
	if n.typ() == "program" {
		env.isFunc = true
	}
	for _, p := range params {
		a.blockPatternNames(p, env)
	}
	a.prebind(n, env)
	for _, ch := range n.namedChildren() {
		a.walkNode(ch, env)
	}
}

// collectBindingNamesFromPattern 只从 AST 绑定模式中提取真正的本地绑定名：
//   - identifier / shorthand_property_identifier_pattern：自身即绑定名；
//   - pair_pattern / pair（解构 { key: local }）：只取 value（本地名），不取 key（属性键）；
//   - object_pattern / array_pattern：递归其元素；
//   - assignment_pattern（参数 x = ...）与 object_assignment_pattern（对象解构 { x = ... }）：只取 left，
//     不取 right 默认值表达式中的标识符；rest_pattern：取其元素；
//   - 参数包装节点 formal_parameters / required_parameter：只递归 pattern 子节点。
func collectBindingNamesFromPattern(n *astNode, out *[]string) {
	collectBindingNamesDepth(n, out, 0)
}

func collectBindingNamesDepth(n *astNode, out *[]string, depth int) {
	if n == nil || !n.valid() || depth > maxASTDepth {
		return
	}
	switch n.typ() {
	case "identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier":
		*out = append(*out, n.text())
	case "assignment_pattern", "object_assignment_pattern":
		// 只从 left 收集本地绑定名，绝不递归 right 默认值表达式（避免把默认值里的全局函数名当成局部绑定）。
		collectBindingNamesDepth(n.childByField("left"), out, depth+1)
	case "rest_pattern", "rest_pattern_element":
		if c := n.childByField("pattern"); c != nil {
			collectBindingNamesDepth(c, out, depth+1)
		} else if c := n.namedChild(0); c != nil {
			collectBindingNamesDepth(c, out, depth+1)
		}
	case "object_pattern", "array_pattern", "formal_parameters":
		for _, c := range n.namedChildren() {
			collectBindingNamesDepth(c, out, depth+1)
		}
	case "required_parameter", "optional_parameter":
		if p := n.childByField("pattern"); p != nil {
			collectBindingNamesDepth(p, out, depth+1)
		} else {
			for _, c := range n.namedChildren() {
				collectBindingNamesDepth(c, out, depth+1)
			}
		}
	case "pair_pattern", "pair":
		collectBindingNamesDepth(n.childByField("value"), out, depth+1)
	}
}

func (a *analyzer) blockPatternNames(n *astNode, env *scope) {
	if n == nil || !n.valid() || env == nil {
		return
	}
	var names []string
	collectBindingNamesFromPattern(n, &names)
	for _, name := range names {
		if name != "" && name != ExpressionPlaceholder {
			env.block(name)
			env.declareLocal(name)
		}
	}
}

// collectImportLocalNames 从 import_statement 的 AST 结构提取本地导入绑定名
// （默认导入、named_imports 的 alias/name、namespace_import 的本地名；不含 source 字符串）。
func collectImportLocalNames(imp *astNode) []string {
	var out []string
	if imp == nil || !imp.valid() || imp.typ() != "import_statement" {
		return nil
	}
	var clause *astNode
	for _, c := range imp.namedChildren() {
		if c.typ() == "import_clause" {
			clause = c
			break
		}
	}
	if clause == nil {
		return nil
	}
	for _, c := range clause.namedChildren() {
		switch c.typ() {
		case "identifier":
			out = append(out, c.text())
		case "namespace_import":
			for _, nc := range c.namedChildren() {
				if nc.typ() == "identifier" {
					out = append(out, nc.text())
					break
				}
			}
		case "named_imports":
			for _, spec := range c.namedChildren() {
				if spec.typ() != "import_specifier" {
					continue
				}
				if al := spec.childByField("alias"); al != nil {
					out = append(out, al.text())
				} else if nm := spec.childByField("name"); nm != nil {
					out = append(out, nm.text())
				}
			}
		}
	}
	return out
}

func (a *analyzer) blockImportBindings(imp *astNode, env *scope) {
	for _, name := range collectImportLocalNames(imp) {
		if name != "" {
			env.block(name)
			env.declareLocal(name)
		}
	}
}

func (a *analyzer) walkFunction(n *astNode, parent *scope) {
	env := newFuncScope(parent)
	paramsNode := n.childByField("parameters")
	if paramsNode == nil {
		paramsNode = n.childByField("parameter")
	}
	if paramsNode != nil {
		// 直接传入 paramsNode 本身而非仅 namedChildren()：
		// 单参数箭头函数 `x => ...` / `async x => ...` 的 parameter 字段直接是 identifier 节点。
		a.blockPatternNames(paramsNode, env)
	}
	body := n.childByField("body")
	if body == nil {
		// method_definition 等节点可能直接以 statement_block 为 named child
		for _, c := range n.namedChildren() {
			if c.typ() == "statement_block" {
				body = c
				break
			}
		}
	}
	if body == nil {
		return
	}
	if body.typ() == "statement_block" {
		a.prebind(body, env)
		for _, ch := range body.namedChildren() {
			a.walkNode(ch, env)
		}
	} else {
		a.walkNode(body, env)
	}
}

// declTargetScope 返回声明的绑定作用域：var 提升到函数/程序作用域，let/const 留在块内。
func declTargetScope(decl *astNode, env *scope) *scope {
	if decl != nil {
		if parent := decl.parent(); parent != nil && parent.typ() == "variable_declaration" {
			return env.functionScope()
		}
	}
	return env
}

// prebind 预收集当前块内从未被重新赋值的字符串/对象常量、axios 实例 baseURL，并遮蔽局部变量。
// 凡在当前块（含内部 if/循环，不含嵌套函数）中出现重赋值的变量，不在预绑定阶段填入旧常量，
// 改由顺序遍历到声明与赋值语句时按当时值绑定/更新/失效化，避免使用过期值。
func (a *analyzer) prebind(n *astNode, env *scope) {
	decls := a.collectDeclarators(n)
	reassigned := a.collectAssignedIdentNames(n)
	// 块内函数声明名称同样参与词法遮蔽（如局部 function request / function fetch）。
	for _, fn := range a.collectFunctionDeclNames(n) {
		env.declareLocal(fn)
		if _, isAxios := env.axiosBase[fn]; !isAxios {
			env.block(fn)
		}
	}
	// import 本地绑定在模块作用域内生效（ES module 提升），加入当前模块 env 的 blocked。
	for _, ch := range n.namedChildren() {
		if ch.typ() == "import_statement" {
			a.bindImportBindings(ch, env)
		}
	}
	// 非标识符声明模式（对象/数组解构）：基于 AST 模式提取真实绑定名并遮蔽，
	// 不把模式中的属性键名或值表达式标识符一律加入 blocked；
	// const {get} = axios 类解构识别为 verb 别名。
	for _, decl := range decls {
		if nm := decl.childByField("name"); nm != nil && nm.typ() != "identifier" {
			a.blockPatternNames(nm, env)
			a.bindDestructuredFromValue(nm, decl.childByField("value"), env)
		} else if nm != nil && nm.typ() == "identifier" {
			declTargetScope(decl, env).declareLocal(nm.text())
		}
	}
	// 多轮不动点折叠：允许后续轮次用更完整的信息修正早先轮次的半静态部分占位绑定，
	// 直到所有可解析常量不再变化或达到收敛轮次上限（防止循环自引用死循环）。
	maxPasses := len(decls) + 1
	if maxPasses > 32 {
		maxPasses = 32
	}
	for pass := 0; pass < maxPasses; pass++ {
		changed := false
		for _, decl := range decls {
			nameNode := decl.childByField("name")
			if nameNode == nil {
				continue
			}
			if nameNode.typ() != "identifier" {
				if a.bindDestructuredFromValue(nameNode, decl.childByField("value"), env) {
					changed = true
				}
				continue
			}
			name := nameNode.text()
			if reassigned[name] {
				continue
			}
			val := decl.childByField("value")
			if val == nil {
				continue
			}
			target := declTargetScope(decl, env)
			if a.bindPrefixFromValue(name, val, env, target) {
				changed = true
			}
			if v, static := a.evalPrim(val, env, 0); static {
				if prev, ok := target.constants[name]; !ok || prev != v {
					target.bindConst(name, v)
					changed = true
				}
				continue
			} else if v, ok := a.evalSemiStaticBinding(val, env); ok {
				// 半静态含 EXPR 绑定：仅在未绑定或 EXPR 数量减少时更新，避免静态值被降级。
				if prev, ok := target.constants[name]; !ok ||
					(prev.kind == jsValString && strings.Count(v.str, ExpressionPlaceholder) < strings.Count(prev.str, ExpressionPlaceholder)) {
					target.bindConst(name, v)
					changed = true
				}
				continue
			}
			if base, ok := a.axiosCreateBase(val, env); ok {
				if prev, ok := target.axiosBase[name]; !ok || prev != base {
					target.bindAxiosInstance(name, base)
					changed = true
				}
				continue
			}
			if a.bindAliasFromValueTo(name, val, env, target) {
				changed = true
				continue
			}
			if val.typ() == "object" {
				if a.bindObjectConstants(name, val, target) {
					changed = true
				}
			}
			if isXHRConstructorNew(val, env) {
				if !target.xhrInst[name] {
					target.bindXHRInstance(name)
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	for _, decl := range decls {
		nameNode := decl.childByField("name")
		if nameNode == nil || nameNode.typ() != "identifier" {
			continue
		}
		name := nameNode.text()
		if reassigned[name] {
			// 重赋值变量在源码顺序执行到声明前按未初始化局部变量处理（遮蔽外层同名常量）。
			env.block(name)
			continue
		}
		if _, ok := env.constants[name]; ok {
			continue
		}
		if _, ok := env.axiosBase[name]; ok {
			continue
		}
		if env.xhrInst[name] || env.fetchFns[name] {
			continue
		}
		if _, ok := env.verbFns[name]; ok {
			continue
		}
		if _, ok := declTargetScope(decl, env).constants[name]; ok {
			continue
		}
		if _, ok := env.lookupPrefixSrc(name); ok {
			continue
		}
		env.block(name)
	}
}

// isXHRConstructorNew 判断表达式是否为未遮蔽的全局 new XMLHttpRequest()。
func isXHRConstructorNew(n *astNode, env *scope) bool {
	if n == nil || !n.valid() || n.typ() != "new_expression" {
		return false
	}
	fn := n.childByField("function")
	if fn == nil {
		for _, c := range n.namedChildren() {
			if c.typ() == "identifier" || c.typ() == "member_expression" {
				fn = c
				break
			}
		}
	}
	if fn == nil || strings.TrimSpace(fn.text()) != "XMLHttpRequest" {
		return false
	}
	if env != nil && env.isShadowed("XMLHttpRequest") {
		return false
	}
	return true
}

// looksLikeSemiStaticURLText 判断含 EXPR 占位的值是否具有明确 URL 路径结构。
// 除 /、./、../、http(s):// 开头外，也认变量前缀拼接的相对路径
// （_webRootPath + "frame/droplist/getDropLists.action" 求值为
// EXPRframe/...，前缀变量不带尾斜杠）与带查询串的相对路径
// （"public/getXLInfos.action?year=" + y + "&month=" + m）：
// 去除 EXPR 后路径部分须含至少一个带字母数字的段，且有接口后缀、
// 查询参数或多段结构之一，普通拼接文案不进入 URL 常量表。
func looksLikeSemiStaticURLText(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n\t ") || !strings.Contains(s, ExpressionPlaceholder) {
		return false
	}
	rest := strings.TrimSpace(strings.ReplaceAll(s, ExpressionPlaceholder, ""))
	if rest == "" || !hasMeaningfulURL(s) {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, ExpressionPlaceholder+"/") ||
		strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return true
	}
	pth := urlPathOnly(rest)
	segs := pathSegments(pth)
	if len(segs) == 0 {
		return false
	}
	if len(queryParamsFromURL(rest)) > 0 {
		return true
	}
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(strings.ToLower(pth)), "."))
	return interfaceExtSet[ext] || len(segs) >= 2
}

// evalSemiStaticBinding 允许路径形态的含 EXPR 模板/拼接字符串作为半静态常量绑定传播；
// 普通未知变量或纯文本变量不进入 URL 常量表。
func (a *analyzer) evalSemiStaticBinding(n *astNode, env *scope) (jsVal, bool) {
	v, _ := a.evalPrim(n, env, 0)
	if v.kind == jsValString && looksLikeSemiStaticURLText(v.str) {
		return v, true
	}
	return jsVal{}, false
}

// logicalChildNodes 返回节点的逻辑命名子节点：将 program_repeat1 等非命名内部包装节点的
// 命名子节点提升展开（叶子 token 如 ;、(、=> 自然无子节点被跳过）。仅在 ERROR 恢复处理中使用。
func logicalChildNodes(n *astNode) []*astNode {
	return logicalChildNodesDepth(n, 0)
}

func logicalChildNodesDepth(n *astNode, depth int) []*astNode {
	if n == nil || !n.valid() || depth > maxASTDepth {
		return nil
	}
	var out []*astNode
	for i := 0; i < n.n.ChildCount(); i++ {
		c := n.n.Child(i)
		if c == nil {
			continue
		}
		wc := &astNode{n: c, src: n.src}
		if c.IsNamed() {
			out = append(out, wc)
		} else if c.NamedChildCount() > 0 {
			out = append(out, logicalChildNodesDepth(wc, depth+1)...)
		}
	}
	return out
}

// lexicalShadowScope 记录一个词法作用域自身的字节范围 [lo, hi) 与该作用域内本地绑定名称集合。
// 每个函数参数、箭头参数、catch 参数或块级声明只拥有各自的闭区间范围，兄弟作用域互不合并。
type lexicalShadowScope struct {
	lo, hi int
	names  map[string]bool
}

type lexToken struct {
	lo, hi int
	text   string
	typ    string
	named  bool
}

// collectLeafTokens 按源码顺序收集原始 AST 的终结叶子 token（含匿名 { } ( ) function => 等）。
// 即使非终结符包装被错误恢复改写成 ERROR / program_repeat1，叶子 token 序列仍保持原顺序。
// 使用显式栈迭代遍历，超深语法树不会导致调用栈溢出。
func collectLeafTokens(root *astNode) []lexToken {
	var out []lexToken
	if root == nil || !root.valid() {
		return nil
	}
	stack := []*sitter.Node{root.n}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		if n.ChildCount() == 0 {
			out = append(out, lexToken{
				lo: int(n.StartByte()), hi: int(n.EndByte()),
				text: strings.TrimSpace(n.Text(root.src)), typ: n.Type(jsLanguage), named: n.IsNamed(),
			})
			continue
		}
		for i := n.ChildCount() - 1; i >= 0; i-- {
			if ch := n.Child(i); ch != nil {
				stack = append(stack, ch)
			}
		}
	}
	return out
}

// walkAllASTNodes 迭代前序遍历语法树（保持与原递归实现一致的 visit 顺序，避免深树栈溢出）。
func walkAllASTNodes(root *astNode, visit func(*astNode)) {
	if root == nil || !root.valid() {
		return
	}
	// 与原递归顺序严格一致：先 visit 当前节点，再按序处理子节点；用帧栈模拟递归返回。
	type frame struct {
		node *astNode
		idx  int
	}
	st := []frame{{node: root, idx: -1}}
	for len(st) > 0 {
		top := &st[len(st)-1]
		if top.idx == -1 {
			visit(top.node)
			top.idx = 0
		}
		n := top.node
		if top.idx >= n.n.ChildCount() {
			st = st[:len(st)-1]
			continue
		}
		c := n.n.Child(top.idx)
		top.idx++
		if c == nil {
			continue
		}
		wc := &astNode{n: c, src: n.src}
		if c.IsNamed() {
			st = append(st, frame{node: wc, idx: -1})
		} else {
			// 穿透非命名内部包装节点：对其每个子节点执行完整访问（含 visit(ch)）。
			for j := int(wc.n.ChildCount()) - 1; j >= 0; j-- {
				ch := wc.n.Child(j)
				if ch != nil {
					st = append(st, frame{node: &astNode{n: ch, src: n.src}, idx: -1})
				}
			}
		}
	}
}

func namesSet(list []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range list {
		if s != "" && s != ExpressionPlaceholder {
			m[s] = true
		}
	}
	return m
}

// tokenParamNames 在缺乏对应 AST formal_parameters 包装时，从参数括号内提取标识符形参名
// （跳过紧跟 ':' 的对象属性键名与默认表达式右侧，保守只取参数位置标识符）。
func tokenParamNames(tokens []lexToken, openIdx, closeIdx int) []string {
	var out []string
	depth := 0
	for i := openIdx + 1; i < closeIdx; i++ {
		t := tokens[i]
		if !t.named {
			switch t.text {
			case "(", "{", "[":
				depth++
				continue
			case ")", "}", "]":
				depth--
				continue
			case ",", ":":
				continue
			}
		}
		if t.typ == "identifier" {
			// 排除 obj: val 中的 key（后一个 token 是 ':'）以及对象解构里的嵌套值取 key 之外的标识符
			if i+1 < closeIdx && tokens[i+1].text == ":" {
				continue
			}
			out = append(out, t.text)
		}
	}
	return uniqueSorted(out)
}

// collectOriginalShadowScopes 基于原始 AST 的结构化绑定模式 + 叶 token 括号配对，构建精确到
// 函数/箭头/catch/块级作用域自身的局部遮蔽表。绝不把一个大 ERROR 区间里的所有名字合并到一个范围上。
func collectOriginalShadowScopes(root *astNode, a *analyzer) []lexicalShadowScope {
	if root == nil || !root.valid() || a == nil {
		return nil
	}
	tokens := collectLeafTokens(root)
	n := len(tokens)
	parenMatch := map[int]int{} // '(' index -> ')' index
	parenOpen := map[int]int{}  // ')' index -> '(' index
	braceMatch := map[int]int{} // '{' index -> '}' index
	braceOpen := map[int]int{}  // '}' index -> '{' index
	var ps, bs, ss []int
	for i, t := range tokens {
		if t.named {
			continue
		}
		switch t.text {
		case "(":
			ps = append(ps, i)
		case ")":
			if len(ps) > 0 {
				o := ps[len(ps)-1]
				ps = ps[:len(ps)-1]
				parenMatch[o] = i
				parenOpen[i] = o
			}
		case "{":
			bs = append(bs, i)
		case "}":
			if len(bs) > 0 {
				o := bs[len(bs)-1]
				bs = bs[:len(bs)-1]
				braceMatch[o] = i
				braceOpen[i] = o
			}
		case "[":
			ss = append(ss, i)
		case "]":
			if len(ss) > 0 {
				ss = ss[:len(ss)-1]
			}
		}
	}
	type braceSpan struct{ lo, hi int }
	var braces []braceSpan
	for o, c := range braceMatch {
		braces = append(braces, braceSpan{lo: tokens[o].lo, hi: tokens[c].hi})
	}
	// 找包含字节位置 pos 的最内层花括号块范围（用于块级 const/let/函数声明的作用域边界）
	innerBrace := func(pos int) (int, int, bool) {
		best := -1
		bestSize := int(^uint(0) >> 1)
		for i, b := range braces {
			if b.lo < pos && pos < b.hi {
				sz := b.hi - b.lo
				if sz < bestSize {
					bestSize = sz
					best = i
				}
			}
		}
		if best < 0 {
			return 0, 0, false
		}
		return braces[best].lo, braces[best].hi, true
	}

	// 预收集 AST 节点，便于用 AST 绑定模式精确提取解构参数名（区分 key 与本地名）
	formalBySpan := map[[2]int]*astNode{}
	var importNames []string
	var astDecls []*astNode
	var astFnDecls []*astNode
	var arrowRanges [][2]int
	var catchRanges [][2]int
	var astMethods []*astNode
	var methodBodySpans [][2]int
	walkAllASTNodes(root, func(nd *astNode) {
		switch nd.typ() {
		case "formal_parameters":
			formalBySpan[[2]int{nd.startByte(), nd.endByte()}] = nd
		case "import_statement":
			known := knownImportLocals(nd)
			for _, nm := range collectImportLocalNames(nd) {
				if !known[nm] {
					importNames = append(importNames, nm)
				}
			}
		case "lexical_declaration", "variable_declaration":
			astDecls = append(astDecls, nd)
		case "function_declaration", "class_declaration":
			astFnDecls = append(astFnDecls, nd)
		case "arrow_function":
			arrowRanges = append(arrowRanges, [2]int{nd.startByte(), nd.endByte()})
		case "catch_clause":
			catchRanges = append(catchRanges, [2]int{nd.startByte(), nd.endByte()})
		case "method_definition":
			astMethods = append(astMethods, nd)
			if b := nd.childByField("body"); b != nil {
				methodBodySpans = append(methodBodySpans, [2]int{b.startByte(), b.endByte()})
			}
		}
	})
	inRanges := func(ranges [][2]int, pos int) bool {
		for _, r := range ranges {
			if pos >= r[0] && pos < r[1] {
				return true
			}
		}
		return false
	}

	var out []lexicalShadowScope
	addScope := func(lo, hi int, names []string) {
		if hi <= lo {
			return
		}
		m := namesSet(names)
		if len(m) == 0 {
			return
		}
		out = append(out, lexicalShadowScope{lo: lo, hi: hi, names: m})
	}

	// 1. 模块级 import 本地绑定：作用于整个模块源码范围
	addScope(0, len(root.src), importNames)

	// 2. 函数参数作用域：按 token 中的 function 头定位 ( 参数 ) { 花括号匹配边界，范围仅限该函数自身
	for i, t := range tokens {
		if t.named || t.text != "function" {
			continue
		}
		j := i + 1
		if j < n && tokens[j].text == "*" {
			j++
		}
		if j < n && tokens[j].typ == "identifier" {
			j++
		}
		if j >= n || tokens[j].text != "(" {
			continue
		}
		closeP, ok := parenMatch[j]
		if !ok || closeP+1 >= n || tokens[closeP+1].text != "{" {
			continue
		}
		openBrace := closeP + 1
		hi := len(root.src)
		if closeBrace, ok := braceMatch[openBrace]; ok {
			hi = tokens[closeBrace].hi
		}
		openP := j
		spanKey := [2]int{tokens[openP].lo, tokens[closeP].hi}
		var pnames []string
		if fp, ok := formalBySpan[spanKey]; ok {
			collectBindingNamesFromPattern(fp, &pnames)
		} else {
			pnames = tokenParamNames(tokens, openP, closeP)
		}
		addScope(t.lo, hi, pnames)
	}

	// 3. 箭头函数参数作用域：已存在完整 arrow_function AST 的交由正常 walkFunction；对被打散的用 token 范围补齐
	for i, t := range tokens {
		if t.named || t.text != "=>" || i == 0 {
			continue
		}
		if inRanges(arrowRanges, t.lo) {
			continue
		}
		lo := t.lo
		var pnames []string
		prev := tokens[i-1]
		if prev.text == ")" {
			openP, ok := parenOpen[i-1]
			if !ok {
				continue
			}
			lo = tokens[openP].lo
			closeP := i - 1
			spanKey := [2]int{tokens[openP].lo, tokens[closeP].hi}
			if fp, ok := formalBySpan[spanKey]; ok {
				collectBindingNamesFromPattern(fp, &pnames)
			} else {
				pnames = tokenParamNames(tokens, openP, closeP)
			}
		} else if prev.typ == "identifier" {
			lo = prev.lo
			pnames = []string{prev.text}
		} else {
			continue
		}
		hi := len(root.src)
		if i+1 < n && tokens[i+1].text == "{" {
			if cb, ok := braceMatch[i+1]; ok {
				hi = tokens[cb].hi
			}
		} else {
			// 表达式箭头体：截止到当前括号/花括号层级外的第一个 ';'
			depth := 0
			for k := i + 1; k < n; k++ {
				if tokens[k].named {
					continue
				}
				switch tokens[k].text {
				case "(", "{", "[":
					depth++
				case ")", "}", "]":
					if depth == 0 && tokens[k].text == "}" {
						hi = tokens[k].lo
						goto arrowDone
					}
					depth--
				case ";":
					if depth <= 0 {
						hi = tokens[k].lo
						goto arrowDone
					}
				}
			}
		}
	arrowDone:
		addScope(lo, hi, pnames)
	}

	// 4. catch 参数作用域：catch (...) 后对应的花括号体范围
	for i, t := range tokens {
		if t.named || t.text != "catch" || inRanges(catchRanges, t.lo) {
			continue
		}
		openP := i + 1
		if openP >= n || tokens[openP].text != "(" {
			continue
		}
		closeP, ok := parenMatch[openP]
		if !ok {
			continue
		}
		hi := tokens[closeP].hi
		if closeP+1 < n && tokens[closeP+1].text == "{" {
			if cb, ok := braceMatch[closeP+1]; ok {
				hi = tokens[cb].hi
			}
		}
		pnames := tokenParamNames(tokens, openP, closeP)
		addScope(t.lo, hi, pnames)
	}

	// 5. 块级变量声明（const/let/var 含解构模式）：绑定名生效范围为声明起点到所属最内层块闭括号
	for _, decl := range astDecls {
		var names []string
		for _, ch := range decl.namedChildren() {
			if ch.typ() == "variable_declarator" {
				collectBindingNamesFromPattern(ch.childByField("name"), &names)
			}
		}
		if len(names) == 0 {
			continue
		}
		lo := decl.startByte()
		hi := len(root.src)
		if _, endB, ok := innerBrace(lo); ok {
			hi = endB
		}
		addScope(lo, hi, names)
	}

	// 6. 局部函数/类声明名称：在其所属最内层花括号块范围内生效（顶层则模块范围）
	for _, fn := range astFnDecls {
		nm := fn.childByField("name")
		if nm == nil || nm.typ() != "identifier" {
			continue
		}
		lo, hi := 0, len(root.src)
		if bLo, bHi, ok := innerBrace(fn.startByte()); ok {
			lo, hi = bLo, bHi
		}
		addScope(lo, hi, []string{nm.text()})
	}

	// 7. 类方法与对象字面量方法参数作用域：method_definition 的 parameters 提取绑定模式名
	//（不取 name 字段的方法名本身），范围严格限制在该方法 body 字段的字节区间，不扩散到整个 class/object。
	for _, md := range astMethods {
		params := md.childByField("parameters")
		if params == nil {
			params = md.childByField("parameter")
		}
		if params == nil {
			continue
		}
		var pnames []string
		collectBindingNamesFromPattern(params, &pnames)
		body := md.childByField("body")
		if body != nil && body.valid() {
			addScope(body.startByte(), body.endByte(), pnames)
		} else {
			addScope(md.startByte(), md.endByte(), pnames)
		}
	}

	// 仅在 ERROR 扁平化导致 method_definition 节点消失时，才用 token 括号配对做保守恢复：
	// 识别紧邻 '{ 方法体' 之前的 ') 参数 )' 与标识符/属性标识符方法名结构（排除 if/for/while/catch 等匿名关键字 token），
	// 范围仅覆盖该花括号对 [bodyOpen, bodyCloseEnd) 本身，绝不覆盖整个 ERROR。
	for b := 0; b < n; b++ {
		if tokens[b].named || tokens[b].text != "{" {
			continue
		}
		cb, ok := braceMatch[b]
		if !ok || inRanges(methodBodySpans, tokens[b].lo) {
			continue
		}
		closeP := b - 1
		if closeP <= 0 || tokens[closeP].text != ")" {
			continue
		}
		openP, ok := parenOpen[closeP]
		if !ok || openP <= 0 {
			continue
		}
		nameTok := tokens[openP-1]
		if !nameTok.named || (nameTok.typ != "identifier" && nameTok.typ != "property_identifier") {
			continue
		}
		spanKey := [2]int{tokens[openP].lo, tokens[closeP].hi}
		var pnames []string
		if fp, ok := formalBySpan[spanKey]; ok {
			collectBindingNamesFromPattern(fp, &pnames)
		} else {
			pnames = tokenParamNames(tokens, openP, closeP)
		}
		addScope(tokens[b].lo, tokens[cb].hi, pnames)
	}

	return out
}

// endpointCalleeRoot 从调用 AST 节点的精确 Source 文本（如 fetch(...)、axios.get(...)）提取根标识符名，
// 仅用于 fallback 的作用域遮蔽判断（不用于定位字节偏移）。
func endpointCalleeRoot(sourceText string) string {
	s := strings.TrimSpace(sourceText)
	i := strings.IndexByte(s, '(')
	if i <= 0 {
		return ""
	}
	s = strings.TrimSpace(s[:i])
	for _, pre := range []string{"window.", "globalThis.", "self."} {
		s = strings.TrimPrefix(s, pre)
	}
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		s = strings.TrimSpace(s[:dot])
	}
	if s == "" || strings.ContainsAny(s, "\"'` ") {
		return ""
	}
	return s
}

func isCalleeShadowedInScopes(scopes []lexicalShadowScope, root string, pos int) bool {
	if root == "" {
		return false
	}
	for _, sc := range scopes {
		if pos >= sc.lo && pos < sc.hi && sc.names[root] {
			return true
		}
	}
	return false
}

// callShadowed 综合顺序遍历环境的作用域绑定与精确字节范围的原始词法遮蔽表（后者在语法错误文件中生效）。
func (a *analyzer) callShadowed(env *scope, name string, callStart int) bool {
	if env != nil && env.isShadowed(name) {
		return true
	}
	return isCalleeShadowedInScopes(a.shadowScopes, name, callStart)
}

func (a *analyzer) collectFunctionDeclNames(n *astNode) []string {
	var out []string
	for _, ch := range n.namedChildren() {
		if ch.typ() == "function_declaration" || ch.typ() == "class_declaration" {
			if name := ch.childByField("name"); name != nil && name.typ() == "identifier" {
				out = append(out, name.text())
			}
		}
		if ch.typ() == "export_statement" {
			for _, sub := range ch.namedChildren() {
				if sub.typ() == "function_declaration" || sub.typ() == "class_declaration" {
					if name := sub.childByField("name"); name != nil && name.typ() == "identifier" {
						out = append(out, name.text())
					}
				}
			}
		}
	}
	return out
}

// collectAssignedIdentNames 收集 AST 子树内被简单赋值/自增自减的标识符左值名称，
// 不深入嵌套函数内部（嵌套函数的重赋值在其自身调用作用域内处理）。
func (a *analyzer) collectAssignedIdentNames(n *astNode) map[string]bool {
	if n != nil && n.valid() {
		if a.assignedCache == nil {
			a.assignedCache = map[[2]int]map[string]bool{}
		}
		key := [2]int{n.startByte(), n.endByte()}
		if cached, ok := a.assignedCache[key]; ok {
			return cached
		}
		out := a.collectAssignedIdentNamesUncached(n)
		a.assignedCache[key] = out
		return out
	}
	return a.collectAssignedIdentNamesUncached(n)
}

func (a *analyzer) collectAssignedIdentNamesUncached(n *astNode) map[string]bool {
	out := map[string]bool{}
	var walk func(*astNode, bool, int)
	walk = func(x *astNode, isRoot bool, depth int) {
		if x == nil || !x.valid() || depth > maxASTDepth {
			return
		}
		if !isRoot && isFunctionType(x.typ()) {
			return
		}
		switch x.typ() {
		case "assignment_expression", "augmented_assignment_expression":
			if left := x.childByField("left"); left != nil && left.typ() == "identifier" {
				out[left.text()] = true
			}
		case "update_expression":
			for _, c := range x.namedChildren() {
				if c.typ() == "identifier" {
					out[c.text()] = true
				}
			}
		}
		for _, c := range x.namedChildren() {
			walk(c, false, depth+1)
		}
	}
	walk(n, true, 0)
	return out
}

// handleVarDecl 在源码顺序执行到声明语句时绑定当前初始值（覆盖预绑定中的遮蔽标记）。
func (a *analyzer) handleVarDecl(n *astNode, env *scope) {
	for _, decl := range n.namedChildren() {
		if decl.typ() != "variable_declarator" {
			continue
		}
		nameNode := decl.childByField("name")
		if nameNode == nil {
			continue
		}
		val := decl.childByField("value")
		if nameNode.typ() != "identifier" {
			// 解构声明：先遮蔽模式绑定名，再识别 const {get} = axios 类 verb 别名。
			a.blockPatternNames(nameNode, env)
			a.bindDestructuredFromValue(nameNode, val, env)
			continue
		}
		target := declTargetScope(decl, env)
		target.declareLocal(nameNode.text())
		name := nameNode.text()
		if val == nil {
			target.block(name)
			continue
		}
		pfx := a.bindPrefixFromValue(name, val, env, target)
		if v, static := a.evalPrim(val, env, 0); static {
			target.bindConst(name, v)
			continue
		} else if v, ok := a.evalSemiStaticBinding(val, env); ok {
			target.bindConst(name, v)
			continue
		}
		if base, ok := a.axiosCreateBase(val, env); ok {
			target.bindAxiosInstance(name, base)
			continue
		}
		if a.bindAliasFromValueTo(name, val, env, target) {
			continue
		}
		if isXHRConstructorNew(val, env) {
			target.bindXHRInstance(name)
			continue
		}
		if val.typ() == "object" {
			target.block(name)
			a.bindObjectConstants(name, val, target)
			target.bindObjKeys(name, a.paramNamesFromNode(val, env))
			continue
		}
		if _, prebound := target.constants[name]; prebound && !target.blocked[name] {
			// prebind 多轮不动点已解析出的前向引用常量：保留已收敛的预绑定值。
			continue
		}
		if _, prebound := env.constants[name]; prebound && !env.blocked[name] {
			continue
		}
		if pfx {
			continue
		}
		target.block(name)
	}
}

func (a *analyzer) collectDeclarators(n *astNode) []*astNode {
	var out []*astNode
	var scan func(*astNode)
	scan = func(node *astNode) {
		if node == nil {
			return
		}
		switch node.typ() {
		case "lexical_declaration", "variable_declaration":
			for _, c := range node.namedChildren() {
				if c.typ() == "variable_declarator" {
					out = append(out, c)
				}
			}
		case "export_statement":
			for _, c := range node.namedChildren() {
				if c.typ() == "lexical_declaration" || c.typ() == "variable_declaration" {
					scan(c)
				}
			}
		}
	}
	for _, ch := range n.namedChildren() {
		scan(ch)
	}
	return out
}

func (a *analyzer) bindObjectConstants(prefix string, obj *astNode, env *scope) bool {
	changed := false
	for _, e := range objectEntries(obj) {
		if e.spread != nil {
			if e.spread.typ() == "object" {
				if a.bindObjectConstants(prefix, e.spread, env) {
					changed = true
				}
			} else if e.spread.typ() == "identifier" {
				srcPrefix := e.spread.text() + "."
				for cur := env; cur != nil; cur = cur.parent {
					for k, v := range cur.constants {
						if strings.HasPrefix(k, srcPrefix) {
							full := prefix + "." + strings.TrimPrefix(k, srcPrefix)
							if _, ok := env.constants[full]; !ok {
								env.constants[full] = v
								changed = true
							}
						}
					}
				}
			}
			continue
		}
		if e.key == "" || e.key == ExpressionPlaceholder || e.val == nil {
			continue
		}
		if src, ok := a.prefixSourceOfExpr(e.val, env); ok {
			full := prefix + "." + e.key
			if env.prefixSrc[full] != src {
				env.prefixSrc[full] = src
				changed = true
			}
			continue
		}
		if v, static := a.evalPrim(e.val, env, 0); static {
			full := prefix + "." + e.key
			if prev, ok := env.constants[full]; !ok || prev != v {
				env.constants[full] = v
				changed = true
			}
		}
	}
	return changed
}

func (a *analyzer) axiosCreateBase(val *astNode, env *scope) (string, bool) {
	if val == nil || val.typ() != "call_expression" {
		return "", false
	}
	fn := val.childByField("function")
	if fn == nil {
		return "", false
	}
	callee := normalizeCalleeAST(fn)
	effective := stripGlobalPrefix(callee)
	receiver, prop := splitCallee(effective)
	if strings.ToLower(prop) != "create" {
		return "", false
	}
	explicitGlobal := effective != callee
	if receiver == "axios" {
		if !explicitGlobal && a.callShadowed(env, "axios", val.startByte()) {
			return "", false
		}
	} else if _, ok := env.lookupAxiosBase(receiver); !ok {
		return "", false
	}
	// axios.create() 无参数或无 baseURL 键同样是合法 axios 实例（baseURL 为空，不拼前缀）。
	args := val.childByField("arguments")
	if args == nil {
		return "", true
	}
	cfg := args.namedChild(0)
	if cfg == nil {
		return "", true
	}
	if cfg.typ() == "identifier" {
		// 变量配置：axios.create(cfg)，从对象常量取 cfg.baseURL。
		if v, ok := env.lookupPrim(cfg.text() + ".baseURL"); ok {
			return strings.TrimSpace(v.toString()), true
		}
		return "", true
	}
	if cfg.typ() != "object" {
		return "", true
	}
	parsed := a.parseConfigObject(cfg, env, "axios")
	return strings.TrimSpace(parsed.baseURL), true
}

func (a *analyzer) walkNode(n *astNode, env *scope) {
	if n == nil || !n.valid() {
		return
	}
	if a.walkDepth >= maxASTDepth {
		a.noteDepthLimit()
		return
	}
	a.walkDepth++
	a.walkNodeInner(n, env)
	a.walkDepth--
}

func (a *analyzer) walkNodeInner(n *astNode, env *scope) {
	switch n.typ() {
	case "program":
		a.walkBlock(n, env, nil)
		return
	case "statement_block":
		a.walkBlock(n, env, nil)
		return
	}
	if isFunctionType(n.typ()) {
		a.walkFunction(n, env)
		return
	}
	switch n.typ() {
	case "call_expression":
		a.handleCall(n, env)
	case "new_expression":
		// 继续递归参数
	case "ERROR":
		// 不在整个 ERROR 区间上合并所有局部名字做统一 blocked（会污染兄弟函数与全局调用）；
		// 只展开非命名 program_repeat1 包装遍历子节点，局部遮蔽由精确字节范围的 a.shadowScopes 判断。
		for _, ch := range logicalChildNodes(n) {
			a.walkNode(ch, env)
		}
		return
	case "import_statement":
		a.bindImportBindings(n, env)
		return
	case "catch_clause":
		// catch 参数（含解构/默认值模式）只在 catch 局部作用域内绑定，不外泄到块外。
		cenv := newScope(env)
		if p := n.childByField("parameter"); p != nil {
			a.blockPatternNames(p, cenv)
		}
		if body := n.childByField("body"); body != nil {
			a.walkNode(body, cenv)
		} else {
			for _, ch := range n.namedChildren() {
				a.walkNode(ch, cenv)
			}
		}
		return
	case "lexical_declaration", "variable_declaration":
		a.handleVarDecl(n, env)
	case "assignment_expression":
		a.handleAssignment(n, env)
	case "augmented_assignment_expression":
		a.handleAssignment(n, env)
	case "try_statement":
		// try / catch / finally 内部按源码顺序分析调用（赋值沿声明作用域临时生效供块内后续调用使用），
		// 但整个 try 语句结束后，其中被赋值过的变量最终值取决于是否抛异常及 catch/finally 走向，
		// 统一在所属作用域失效化旧绑定，避免后续调用继续使用过期高置信路径。
		for _, ch := range n.namedChildren() {
			a.walkNode(ch, env)
		}
		for name := range a.collectAssignedIdentNames(n) {
			env.block(name)
		}
		return
	case "for_statement", "for_in_statement":
		// for 初始化中的 let/const 只在循环作用域内生效，不外泄覆盖外层常量。
		fenv := newScope(env)
		for _, ch := range n.namedChildren() {
			a.walkNode(ch, fenv)
		}
		for name := range a.collectAssignedIdentNames(n) {
			env.block(name)
		}
		return
	case "if_statement", "switch_statement", "while_statement", "do_statement":
		// 分支/循环内部会遍历分析其中的调用，但分支或循环结束后其中发生的简单变量赋值
		// 具有不确定性（未必执行或多次执行），不得继续保留进入分支前的旧常量值。
		for _, ch := range n.namedChildren() {
			a.walkNode(ch, env)
		}
		for name := range a.collectAssignedIdentNames(n) {
			env.block(name)
		}
		return
	case "pair":
		a.handlePair(n, env)
	case "string", "template_string":
		a.handleString(n, env)
		if n.typ() == "template_string" {
			for _, c := range n.namedChildren() {
				if c.typ() == "template_substitution" {
					for _, sub := range c.namedChildren() {
						a.walkNode(sub, env)
					}
				}
			}
		}
		return
	}
	for _, ch := range n.namedChildren() {
		a.walkNode(ch, env)
	}
}

func (a *analyzer) markClaimed(n *astNode) {
	a.markClaimedDepth(n, 0)
}

func (a *analyzer) markClaimedDepth(n *astNode, depth int) {
	if n == nil || !n.valid() || depth > maxASTDepth {
		return
	}
	t := n.typ()
	if isStringLikeType(t) {
		a.claimed[n.startByte()] = true
	}
	for _, c := range n.namedChildren() {
		a.markClaimedDepth(c, depth+1)
	}
}

func (a *analyzer) isClaimed(n *astNode) bool {
	if n == nil || !n.valid() {
		return false
	}
	if isStringLikeType(n.typ()) && a.claimed[n.startByte()] {
		return true
	}
	found := false
	var scan func(*astNode, int)
	scan = func(x *astNode, depth int) {
		if found || x == nil || depth > maxASTDepth {
			return
		}
		if isStringLikeType(x.typ()) && a.claimed[x.startByte()] {
			found = true
			return
		}
		for _, c := range x.namedChildren() {
			scan(c, depth+1)
		}
	}
	scan(n, 0)
	return found
}

// evalString 将 JS 表达式折叠为字符串；static=true 表示完全静态确定（不含 EXPR）。
// 底层复用 evalPrim 的类型语义：数值 + 为加法，含字符串时按 JS ToString 转字符串拼接。
func (a *analyzer) evalString(n *astNode, env *scope, depth int) (string, bool) {
	v, ok := a.evalPrim(n, env, depth)
	s := v.toString()
	if !ok && s == "" {
		return ExpressionPlaceholder, false
	}
	return s, ok
}

func parseJSNumberText(s string) (float64, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	s = strings.TrimSuffix(s, "n") // BigInt 字面量后缀
	if s == "" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return f, true
	}
	if i, err := strconv.ParseInt(s, 0, 64); err == nil {
		return float64(i), true
	}
	return 0, false
}

// evalPrim 以最小 JS 原始值类型语义求值表达式（string / number / bool / null）。
// 返回 ok=true 表示完全静态确定；ok=false 时字符串中保留可确定的静态片段与 EXPR 动态占位，
// 不把未知表达式伪装成确定数值或确定字符串。不执行任何 JS 代码。
func (a *analyzer) evalPrim(n *astNode, env *scope, depth int) (jsVal, bool) {
	dynVal := jsVal{kind: jsValString, str: ExpressionPlaceholder}
	if n == nil || !n.valid() || depth > 64 {
		return dynVal, false
	}
	switch n.typ() {
	case "string":
		s := n.decodedString()
		return jsVal{kind: jsValString, str: s}, !strings.Contains(s, ExpressionPlaceholder)
	case "template_string":
		kids := n.namedChildren()
		hasSub := false
		for _, c := range kids {
			if c.typ() == "template_substitution" {
				hasSub = true
				break
			}
		}
		if !hasSub {
			s := n.decodedString()
			return jsVal{kind: jsValString, str: s}, !strings.Contains(s, ExpressionPlaceholder)
		}
		var b strings.Builder
		static := true
		for _, c := range kids {
			if c.typ() == "template_substitution" {
				// ${...} 内的表达式与外部 + 共用 evalPrim 类型求值语义（如 ${1+2} => 3）；
				// 无法静态确定的子表达式统一用 EXPR 占位。
				subs := c.namedChildren()
				if len(subs) == 1 {
					v, st := a.evalPrim(subs[0], env, depth+1)
					if st {
						vs := v.toString()
						if !strings.Contains(vs, ExpressionPlaceholder) {
							b.WriteString(vs)
							continue
						}
					}
				}
				b.WriteString(ExpressionPlaceholder)
				static = false
				continue
			}
			b.WriteString(Unescape(c.text()))
		}
		s := b.String()
		return jsVal{kind: jsValString, str: s}, static && !strings.Contains(s, ExpressionPlaceholder)
	case "string_fragment":
		return jsVal{kind: jsValString, str: Unescape(n.text())}, true
	case "binary_expression":
		op := binaryOperator(n)
		if op != "+" {
			return dynVal, false
		}
		left := n.childByField("left")
		right := n.childByField("right")
		lv, ls := a.evalPrim(left, env, depth+1)
		rv, rs := a.evalPrim(right, env, depth+1)
		if ls && rs {
			// JS + 原始值规则（支持 number/string/boolean/null，不实现对象 ToPrimitive）：
			// 任一侧为字符串时按 ToString 字符串拼接（如 true+"2" => "true2"）；
			// 两侧都不是字符串时执行 ToNumeric 数值加法（number 原值、boolean true=1/false=0、null=0），结果仍为数值类型。
			if lv.kind == jsValString || rv.kind == jsValString {
				return jsVal{kind: jsValString, str: lv.toString() + rv.toString()}, true
			}
			ln, lok := jsPrimToNumber(lv)
			rn, rok := jsPrimToNumber(rv)
			if lok && rok {
				sum := ln + rn
				if !math.IsNaN(sum) && !math.IsInf(sum, 0) {
					return jsVal{kind: jsValNumber, num: sum}, true
				}
			}
			return dynVal, false
		}
		// 部分动态：保留可确定的静态片段，动态侧用 EXPR 占位（如 "/api/v" + u => /api/vEXPR 或 EXPR1）。
		lsStr := lv.toString()
		rsStr := rv.toString()
		if !ls && lsStr == "" {
			lsStr = ExpressionPlaceholder
		}
		if !rs && rsStr == "" {
			rsStr = ExpressionPlaceholder
		}
		return jsVal{kind: jsValString, str: lsStr + rsStr}, false
	case "parenthesized_expression":
		if c := n.namedChild(0); c != nil {
			return a.evalPrim(c, env, depth+1)
		}
		return dynVal, false
	case "unary_expression":
		// 优先取 operator 字段或非命名子节点文本（+ / -）
		opText := ""
		if opN := n.childByField("operator"); opN != nil {
			opText = strings.TrimSpace(opN.text())
		}
		if opText == "" {
			for _, c := range n.children() {
				if c.valid() && c.n != nil && !c.n.IsNamed() {
					opText = strings.TrimSpace(c.text())
					break
				}
			}
		}
		if opText == "+" || opText == "-" {
			arg := n.childByField("argument")
			if arg == nil {
				arg = n.namedChild(0)
			}
			v, st := a.evalPrim(arg, env, depth+1)
			if st {
				if v.kind == jsValNumber {
					if opText == "-" {
						return jsVal{kind: jsValNumber, num: -v.num}, true
					}
					return v, true
				}
				if v.kind == jsValString {
					if f, ok := parseJSNumberText(v.str); ok {
						if opText == "-" {
							f = -f
						}
						return jsVal{kind: jsValNumber, num: f}, true
					}
				}
			}
		}
		return dynVal, false
	case "identifier", "shorthand_property_identifier":
		name := n.text()
		if v, ok := env.lookupPrim(name); ok {
			st := v.kind != jsValString || !strings.Contains(v.str, ExpressionPlaceholder)
			return v, st
		}
		return dynVal, false
	case "member_expression", "subscript_expression":
		// 支持 const OBJ = {url: "..."} 的 OBJ.url / OBJ["url"] / OBJ?.url 常量展开
		key := normalizeCalleeAST(n)
		if key == "" {
			key = strings.ReplaceAll(strings.TrimSpace(n.text()), "?.", ".")
		}
		if v, ok := env.lookupPrim(key); ok {
			st := v.kind != jsValString || !strings.Contains(v.str, ExpressionPlaceholder)
			return v, st
		}
		return dynVal, false
	case "number":
		if f, ok := parseJSNumberText(n.text()); ok {
			return jsVal{kind: jsValNumber, num: f}, true
		}
		return dynVal, false
	case "true", "false":
		return jsVal{kind: jsValBool, str: n.text()}, true
	case "null":
		return jsVal{kind: jsValNull}, true
	case "undefined":
		return dynVal, false
	case "call_expression":
		// 字符串方法部分求值：解析被调用对象，永不把方法名/标识符当值。
		// 解析不出或结果形态不确定时返回 EXPR 动态未解析。
		fn := n.childByField("function")
		if fn == nil || fn.typ() != "member_expression" {
			return dynVal, false
		}
		obj := fn.childByField("object")
		prop := fn.childByField("property")
		if obj == nil || prop == nil {
			return dynVal, false
		}
		method := prop.text()
		recv, recvStatic := a.evalPrim(obj, env, depth+1)
		recvStr := recv.toString()
		meaningful := recvStr != "" && recvStr != ExpressionPlaceholder
		var argNodes []*astNode
		if args := n.childByField("arguments"); args != nil {
			argNodes = args.namedChildren()
		}
		argStr := func(i int) (string, bool) {
			if i >= len(argNodes) {
				return "", false
			}
			v, st := a.evalPrim(argNodes[i], env, depth+1)
			return v.toString(), st
		}
		switch method {
		case "trim", "trimStart", "trimEnd", "toString", "toLowerCase", "toUpperCase":
			if !meaningful {
				return dynVal, false
			}
			out := recvStr
			if recvStatic {
				switch method {
				case "trim":
					out = strings.TrimSpace(out)
				case "trimStart":
					out = strings.TrimLeft(out, " \t\r\n")
				case "trimEnd":
					out = strings.TrimRight(out, " \t\r\n")
				case "toLowerCase":
					out = strings.ToLower(out)
				case "toUpperCase":
					out = strings.ToUpper(out)
				}
			}
			return jsVal{kind: jsValString, str: out}, recvStatic && !strings.Contains(out, ExpressionPlaceholder)
		case "concat":
			if !meaningful {
				return dynVal, false
			}
			out, static := recvStr, recvStatic
			for i := range argNodes {
				s, st := argStr(i)
				if s == "" && !st {
					s = ExpressionPlaceholder
				}
				out += s
				static = static && st
			}
			return jsVal{kind: jsValString, str: out}, static && !strings.Contains(out, ExpressionPlaceholder)
		case "replace", "replaceAll":
			if !meaningful {
				return dynVal, false
			}
			if recvStatic && len(argNodes) >= 2 {
				from, ok1 := argStr(0)
				to, ok2 := argStr(1)
				if ok1 && ok2 {
					out := strings.Replace(recvStr, from, to, 1)
					if method == "replaceAll" {
						out = strings.ReplaceAll(recvStr, from, to)
					}
					return jsVal{kind: jsValString, str: out}, !strings.Contains(out, ExpressionPlaceholder)
				}
			}
			// 接收者含静态片段时保留片段作动态未解析，不编造替换结果。
			return jsVal{kind: jsValString, str: recvStr}, false
		case "slice", "substring", "substr":
			if recvStatic && len(argNodes) >= 1 {
				v, st := a.evalPrim(argNodes[0], env, depth+1)
				if st && v.kind == jsValNumber {
					start := int(v.num)
					if start < 0 {
						start = len(recvStr) + start
					}
					if start < 0 {
						start = 0
					}
					if start > len(recvStr) {
						start = len(recvStr)
					}
					out := recvStr[start:]
					if len(argNodes) >= 2 {
						v2, st2 := a.evalPrim(argNodes[1], env, depth+1)
						if st2 && v2.kind == jsValNumber {
							end := int(v2.num)
							if method == "substr" {
								end = start + end
							} else if end < 0 {
								end = len(recvStr) + end
							}
							if end < start {
								end = start
							}
							if end > len(recvStr) {
								end = len(recvStr)
							}
							out = recvStr[start:end]
						}
					}
					return jsVal{kind: jsValString, str: out}, !strings.Contains(out, ExpressionPlaceholder)
				}
			}
			return dynVal, false
		}
		return dynVal, false
	default:
		return dynVal, false
	}
}

func binaryOperator(n *astNode) string {
	for _, c := range n.children() {
		if !c.valid() || c.n == nil || c.n.IsNamed() {
			continue
		}
		t := strings.TrimSpace(c.text())
		if t != "" {
			return t
		}
	}
	if op := n.childByField("operator"); op != nil {
		return strings.TrimSpace(op.text())
	}
	return ""
}

// selectorFieldName 从 "#PageContext" / "input#basePath" / "[name='contextPath']"
// 这类选择器里取字段名；取不到返回空。
func selectorFieldName(sel string) string {
	sel = strings.TrimSpace(sel)
	if i := strings.Index(sel, "["); i >= 0 {
		rest := sel[i:]
		for _, attr := range []string{"id=", "name="} {
			if j := strings.Index(rest, attr); j >= 0 {
				v := strings.Trim(rest[j+len(attr):], `"' ]`)
				if v != "" {
					return v
				}
			}
		}
	}
	if i := strings.IndexByte(sel, '#'); i >= 0 {
		v := sel[i+1:]
		end := len(v)
		for j := 0; j < len(v); j++ {
			c := v[j]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				end = j
				break
			}
		}
		return v[:end]
	}
	return ""
}

// prefixSourceOfExpr 识别动态前缀表达式：$("#PageContext").val()、
// document.getElementById("PageContext").value、querySelector("#basePath").value
// 及已绑定前缀来源的变量。只报来源名，不猜运行时值。
func (a *analyzer) prefixSourceOfExpr(n *astNode, env *scope) (string, bool) {
	if n == nil || !n.valid() {
		return "", false
	}
	switch n.typ() {
	case "parenthesized_expression":
		return a.prefixSourceOfExpr(n.namedChild(0), env)
	case "identifier", "member_expression", "subscript_expression":
		key := normalizeCalleeAST(n)
		if key == "" {
			key = strings.ReplaceAll(strings.TrimSpace(n.text()), "?.", ".")
		}
		if env != nil {
			if src, ok := env.lookupPrefixSrc(key); ok {
				return src, true
			}
		}
		// document.getElementById("X").value / querySelector("#X").value / $("#X")[0].value
		if n.typ() == "member_expression" {
			prop := n.childByField("property")
			obj := n.childByField("object")
			if prop != nil && strings.TrimSpace(prop.text()) == "value" && obj != nil {
				if src, ok := a.domFieldName(obj, env); ok {
					return src, true
				}
			}
		}
		return "", false
	case "call_expression":
		fn := n.childByField("function")
		args := n.childByField("arguments")
		if fn == nil || fn.typ() != "member_expression" {
			return "", false
		}
		prop := fn.childByField("property")
		obj := fn.childByField("object")
		if prop == nil || obj == nil {
			return "", false
		}
		switch strings.TrimSpace(prop.text()) {
		case "val":
			if args != nil && args.namedChild(0) != nil {
				return "", false // .val(x) 是赋值不是取值
			}
			return a.jqueryFieldName(obj, env)
		case "attr":
			if args == nil {
				return "", false
			}
			first := args.namedChild(0)
			if first == nil || !isStringLikeType(first.typ()) || first.decodedString() != "value" || args.namedChild(1) != nil {
				return "", false
			}
			return a.jqueryFieldName(obj, env)
		}
	}
	return "", false
}

// jqueryFieldName 识别 $(selector) / jQuery(selector) 调用结果的字段名。
func (a *analyzer) jqueryFieldName(obj *astNode, env *scope) (string, bool) {
	if obj == nil || obj.typ() != "call_expression" {
		return "", false
	}
	fn := obj.childByField("function")
	args := obj.childByField("arguments")
	if fn == nil || args == nil {
		return "", false
	}
	root := stripGlobalPrefix(normalizeCalleeAST(fn))
	if root != "$" && root != "jQuery" {
		return "", false
	}
	if env != nil && a.callShadowed(env, root, obj.startByte()) {
		return "", false
	}
	sel := args.namedChild(0)
	if sel == nil || !isStringLikeType(sel.typ()) {
		return "", false
	}
	name := selectorFieldName(sel.decodedString())
	return name, name != ""
}

// domFieldName 识别 getElementById/querySelector/$("#X")[0] 的字段名。
func (a *analyzer) domFieldName(obj *astNode, env *scope) (string, bool) {
	if obj == nil {
		return "", false
	}
	if obj.typ() == "subscript_expression" {
		return a.jqueryFieldName(obj.childByField("object"), env)
	}
	if obj.typ() != "call_expression" {
		return "", false
	}
	fn := obj.childByField("function")
	args := obj.childByField("arguments")
	if fn == nil || args == nil {
		return "", false
	}
	callee := stripGlobalPrefix(normalizeCalleeAST(fn))
	_, prop := splitCallee(callee)
	if env != nil && (strings.HasPrefix(callee, "document.") && a.callShadowed(env, "document", obj.startByte())) {
		return "", false
	}
	arg := args.namedChild(0)
	if arg == nil || !isStringLikeType(arg.typ()) {
		return "", false
	}
	switch prop {
	case "getElementById":
		name := strings.TrimSpace(arg.decodedString())
		return name, name != ""
	case "querySelector":
		name := selectorFieldName(arg.decodedString())
		return name, name != ""
	}
	return "", false
}

// leftmostPrefixSource 取 URL 表达式最左动态段的来源名；静态开头返回空。
func (a *analyzer) leftmostPrefixSource(n *astNode, env *scope) string {
	if n == nil || !n.valid() {
		return ""
	}
	switch n.typ() {
	case "parenthesized_expression":
		return a.leftmostPrefixSource(n.namedChild(0), env)
	case "binary_expression":
		if binaryOperator(n) != "+" {
			return "expression"
		}
		left := n.childByField("left")
		if v, static := a.evalPrim(left, env, 0); static && v.toString() != "" {
			return ""
		}
		if src := a.leftmostPrefixSource(left, env); src != "" {
			return src
		}
		return "expression"
	case "template_string":
		kids := n.namedChildren()
		if len(kids) == 0 {
			return ""
		}
		if kids[0].typ() != "template_substitution" {
			return ""
		}
		if subs := kids[0].namedChildren(); len(subs) == 1 {
			if src, ok := a.prefixSourceOfExpr(subs[0], env); ok {
				return src
			}
		}
		return "expression"
	default:
		if src, ok := a.prefixSourceOfExpr(n, env); ok {
			return src
		}
		return "expression"
	}
}

// urlPrefixMeta 计算动态前缀元数据：URL 以 EXPR 开头才算前缀未解析。
func (a *analyzer) urlPrefixMeta(urlNode *astNode, rawURL string, env *scope, srcOverride string) (string, string, bool) {
	if !strings.HasPrefix(rawURL, ExpressionPlaceholder) {
		return "", "", false
	}
	suffix := rawURL[len(ExpressionPlaceholder):]
	if i := strings.IndexAny(suffix, "?#"); i >= 0 {
		suffix = suffix[:i]
	}
	if !strings.HasPrefix(suffix, "/") {
		// EXPRframe/... / EXPRload.do 也给干净后缀，不丢静态片段。
		if i := strings.Index(suffix, "/"); i >= 0 {
			suffix = suffix[i:]
		} else if suffix != "" {
			suffix = "/" + suffix
		}
	}
	src := srcOverride
	if src == "" {
		src = a.leftmostPrefixSource(urlNode, env)
	}
	if src == "" {
		src = "expression"
	}
	return src, suffix, true
}

// bindPrefixFromValue 把前缀表达式/派生 EXPR/... 值的来源绑定到变量。
func (a *analyzer) bindPrefixFromValue(name string, val *astNode, env, target *scope) bool {
	if src, ok := a.prefixSourceOfExpr(val, env); ok {
		target.bindPrefixSrc(name, src)
		return true
	}
	if v, ok := a.evalSemiStaticBinding(val, env); ok && strings.HasPrefix(v.str, ExpressionPlaceholder+"/") {
		if src := a.leftmostPrefixSource(val, env); src != "" && src != "expression" {
			target.bindPrefixSrc(name, src)
			return true
		}
	}
	return false
}

func (a *analyzer) evalURLArg(n *astNode, env *scope) (string, bool) {
	if n == nil || !n.valid() {
		return "", false
	}
	// 对非 stringy 的 identifier/成员常量也尝试常量解析；纯函数调用等返回 EXPR。
	v, ok := a.evalString(n, env, 0)
	if !ok && !strings.Contains(v, ExpressionPlaceholder) {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" || !hasMeaningfulURL(v) {
		return "", false
	}
	// 含未编码空格或控制字符的整句英文/说明文本不是合法 URL 字符串。
	// 误杀含原始空格的真 URL（应编码为 %20），可接受：放宽会把说明文案
	// 整句当端点，且此处不区分调用上下文、无法只对请求调用放宽。
	if strings.ContainsAny(v, "\r\n\t ") {
		return "", false
	}
	return v, true
}

func (a *analyzer) addEndpoint(sourceNode, urlNode *astNode, rawURL, method, matchType string, queryParams, bodyParams, headerNames []string, keyHint string, requestCall bool, env *scope, prefixSrc string) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || !hasMeaningfulURL(rawURL) {
		return
	}
	if sourceNode == nil || !sourceNode.valid() {
		sourceNode = urlNode
	}
	if sourceNode == nil || !sourceNode.valid() {
		return
	}
	qp := append([]string{}, queryParams...)
	qp = append(qp, queryParamsFromURL(rawURL)...)
	bodyParams = uniqueSorted(bodyParams)
	headerNames = uniqueSorted(headerNames)
	qp = uniqueSorted(qp)

	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" && requestCall {
		method = "GET"
	}
	kind, conf, reason, tentative, skip := classifyEndpoint(rawURL, method, matchType, requestCall, keyHint, len(qp), len(bodyParams), len(headerNames))
	if skip {
		return
	}
	if conf < 1 {
		return
	}
	pfxSrc, pfxSuffix, pfxUnresolved := a.urlPrefixMeta(urlNode, rawURL, env, prefixSrc)
	src := sourceNode.text()
	if len(src) > 4000 {
		src = src[:4000]
	}
	a.endpoints = append(a.endpoints, Endpoint{
		URL:              rawURL,
		Method:           method,
		QueryParams:      qp,
		BodyParams:       bodyParams,
		HeaderNames:      headerNames,
		MatchType:        matchType,
		SourceKind:       kind,
		Source:           src,
		Position:         a.idx.position(a.src, sourceNode),
		URLPosition:      a.idx.position(a.src, urlNode),
		Confidence:       conf,
		Reason:           reason,
		Tentative:        tentative,
		PrefixSource:     pfxSrc,
		PathSuffix:       pfxSuffix,
		PrefixUnresolved: pfxUnresolved,
	})
}

// ---------------------------------------------------------------------------
// 请求调用识别
// ---------------------------------------------------------------------------

var httpMethods = map[string]bool{
	// HTTP 标准方法（RFC 9110）
	"GET": true, "HEAD": true, "OPTIONS": true, "POST": true,
	"PUT": true, "PATCH": true, "DELETE": true, "CONNECT": true, "TRACE": true,
	// 常见合法扩展方法（WebDAV、CDN 缓存刷新、Link 等），避免误伤合法非核心方法
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true,
	"MOVE": true, "LOCK": true, "UNLOCK": true, "SEARCH": true,
	"PURGE": true, "LINK": true, "UNLINK": true,
}

func splitCallee(callee string) (receiver, prop string) {
	callee = strings.TrimSpace(callee)
	callee = strings.TrimPrefix(callee, "window.")
	callee = strings.TrimPrefix(callee, "globalThis.")
	callee = strings.TrimPrefix(callee, "self.")
	idx := strings.LastIndexByte(callee, '.')
	if idx <= 0 || idx == len(callee)-1 {
		return "", callee
	}
	return strings.TrimSpace(callee[:idx]), strings.TrimSpace(callee[idx+1:])
}

func (a *analyzer) handleCall(n *astNode, env *scope) {
	args := n.childByField("arguments")
	fn := n.childByField("function")
	if args == nil || fn == nil {
		return
	}
	if a.handleJQueryChainCall(n, args, fn, env) {
		return
	}
	if a.handleFormSetAttribute(n, args, fn, env) {
		return
	}
	callee := normalizeCalleeAST(fn)
	if callee == "" {
		callee = normalizeCalleeName(fn.text())
	}
	if callee == "" {
		return
	}
	effective := stripGlobalPrefix(callee)
	explicitGlobal := effective != callee
	receiver, prop := splitCallee(effective)
	propLow := strings.ToLower(prop)

	// Axios.create 配置不是端点，但需要阻止其对象字段被当作低置信配置输出。
	if effective == "axios.create" && (explicitGlobal || !a.callShadowed(env, "axios", n.startByte())) {
		a.markClaimed(args)
		return
	}
	if propLow == "create" {
		if _, ok := env.lookupAxiosBase(receiver); ok {
			a.markClaimed(args)
			return
		}
	}

	// XMLHttpRequest.open(method, url)：未动态/非法的静态合法方法直接采用；
	// 显式指定但动态/非法的 method 统一为 UNKNOWN（不回退 GET、不静默丢失请求上下文）。
	// 显式排除 window.open/self.open/globalThis.open（两参数形式为 url, target）。
	isXHRRecv := strings.Contains(receiver, "XMLHttpRequest") || env.lookupXHRInstance(receiver)
	if propLow == "open" && receiver != "" &&
		callee != "window.open" && callee != "self.open" && callee != "globalThis.open" &&
		(isXHRRecv || !a.callShadowed(env, receiver, n.startByte())) {
		methodArg := args.namedChild(0)
		urlArg := args.namedChild(1)
		if methodArg != nil && urlArg != nil {
			methodStr, static := a.evalString(methodArg, env, 0)
			methodStr = strings.ToUpper(strings.TrimSpace(methodStr))
			method := "UNKNOWN"
			if static && httpMethods[methodStr] {
				method = methodStr
			}
			// fs.open(path, flags) 形态：首参静态非方法且像路径、次参为 flags，
			// 不是 XHR（未知接收者但首参为合法/动态方法时仍按 XHR 处理）。
			if !isXHRRecv && static && !httpMethods[methodStr] {
				if flagStr, fstatic := a.evalString(urlArg, env, 0); fstatic &&
					(flagStr == "r" || flagStr == "w" || flagStr == "a" || flagStr == "r+" || flagStr == "w+" || flagStr == "wx" || flagStr == "ax") {
					return
				}
			}
			if rawURL, ok := a.evalURLArg(urlArg, env); ok {
				headers, body := a.xhrExtras(n, receiver, env)
				a.addEndpoint(n, urlArg, rawURL, method, "XMLHttpRequest.open", nil, body, headers, "", true, env, "")
			}
			a.markClaimed(args)
			return
		}
	}

	// fetch(url, init)：局部同名遮蔽时不按全局 fetch 匹配；
	// window.fetch/globalThis.fetch 显式全局与已知 fetch 别名（import/赋值）同样识别。
	isFetchCall := (effective == "fetch" && (explicitGlobal || !a.callShadowed(env, "fetch", n.startByte()))) ||
		(receiver == "" && env.lookupFetchFn(prop))
	if isFetchCall {
		urlArg := args.namedChild(0)
		if urlArg != nil {
			if rawURL, ok := a.evalURLArg(urlArg, env); ok {
				method, query, body, headers := "GET", []string(nil), []string(nil), []string(nil)
				if init := args.namedChild(1); init != nil && init.typ() == "object" {
					cfg := a.parseConfigObject(init, env, "fetch")
					if cfg.method != "" {
						method = cfg.method
					}
					query = append(query, cfg.params...)
					body = append(body, cfg.body...)
					headers = append(headers, cfg.headers...)
				}
				a.addEndpoint(n, urlArg, rawURL, method, "fetch", query, body, headers, "", true, env, "")
			}
		}
		a.markClaimed(args)
		return
	}

	// axios({url, method, ...}) 全局调用；别名实例直接调用 http({...}) 同理。
	if effective == "axios" && (explicitGlobal || !a.callShadowed(env, "axios", n.startByte())) {
		a.handleAxiosConfigCall(n, args, "axios", a.defaultAxiosBase, env)
		a.markClaimed(args)
		return
	}
	if receiver == "" {
		if base, ok := env.lookupAxiosBase(prop); ok {
			a.handleAxiosConfigCall(n, args, "axios", a.resolveAxiosBase(base), env)
			a.markClaimed(args)
			return
		}
		if verb, base, ok := env.lookupVerbFn(prop); ok {
			if verb == "request" {
				a.handleAxiosConfigCall(n, args, "axios.request", a.resolveAxiosBase(base), env)
			} else {
				a.handleAxiosVerbCall(n, args, verb, a.resolveAxiosBase(base), env)
			}
			a.markClaimed(args)
			return
		}
	}
	// axios.create({...}).get(...) / .post(...) 直接链式实例：从 callee 的 object 字段解析实例 baseURL。
	chainBase, chainIsAxios := "", false
	if fn.typ() == "member_expression" {
		if objExpr := fn.childByField("object"); objExpr != nil && objExpr.typ() == "call_expression" {
			if cb, ok := a.axiosCreateBase(objExpr, env); ok {
				chainBase, chainIsAxios = cb, true
			}
		}
	}

	// axios.request({...}) 与已识别的 axios 实例 .request(...)
	instBase, instIsAxios := env.lookupAxiosBase(receiver)
	rootAxios := receiver == "axios" && (explicitGlobal || !a.callShadowed(env, "axios", n.startByte()))
	if propLow == "request" && (rootAxios || instIsAxios || chainIsAxios) {
		base := a.resolveAxiosBase(instBase)
		if rootAxios {
			base = a.defaultAxiosBase
		} else if chainIsAxios {
			base = chainBase
		}
		a.handleAxiosConfigCall(n, args, "axios.request", base, env)
		a.markClaimed(args)
		return
	}
	if receiver != "" {
		base, isInstance := a.resolveAxiosBase(instBase), instIsAxios
		if chainIsAxios {
			base, isInstance = chainBase, true
		}
		if receiver == "axios" && (explicitGlobal || !a.callShadowed(env, "axios", n.startByte())) {
			base, isInstance = a.defaultAxiosBase, true
		}
		if isInstance && isAxiosVerb(propLow) {
			a.handleAxiosVerbCall(n, args, propLow, base, env)
			a.markClaimed(args)
			return
		}
	}

	// jQuery $.ajax / $.get / $.post（含 jQuery.*）；局部 $ 或 jQuery 绑定遮蔽时不按全局 jQuery 匹配。
	if effective == "$.ajax" || effective == "jQuery.ajax" || effective == "$.get" || effective == "jQuery.get" ||
		effective == "$.post" || effective == "jQuery.post" || effective == "$.getJSON" || effective == "jQuery.getJSON" {
		jqRoot := "$"
		if strings.HasPrefix(effective, "jQuery.") {
			jqRoot = "jQuery"
		}
		if explicitGlobal || !a.callShadowed(env, jqRoot, n.startByte()) {
			a.handleJQueryCall(n, args, effective, env)
		}
		a.markClaimed(args)
		return
	}

	// 通用 request 配置对象：request({url, method, data}) / http.request(...) / https.request(...)
	// 局部遮蔽（function request / const request / 参数 request 等）时停止全局 HTTP 库匹配。
	if (effective == "request" && !a.callShadowed(env, "request", n.startByte())) ||
		((receiver == "http" || receiver == "https" || receiver == "got" || receiver == "ky") && !a.callShadowed(env, receiver, n.startByte()) && (propLow == "request" || isAxiosVerb(propLow))) ||
		(effective == "got" && !a.callShadowed(env, "got", n.startByte())) {
		a.handleGenericRequestCall(n, args, effective, receiver, propLow, env)
		a.markClaimed(args)
		return
	}

	// window.open(url[, target]) / location.assign(url) / location.replace(url)
	if callee == "window.open" || callee == "open" || callee == "self.open" || callee == "globalThis.open" {
		if urlArg := args.namedChild(0); urlArg != nil {
			if rawURL, ok := a.evalURLArg(urlArg, env); ok {
				a.addEndpoint(n, urlArg, rawURL, "GET", "window.open", nil, nil, nil, "", false, env, "")
			}
		}
		a.markClaimed(args)
		return
	}
	if (propLow == "assign" || propLow == "replace") && strings.Contains(strings.ToLower(receiver), "location") {
		if urlArg := args.namedChild(0); urlArg != nil {
			if rawURL, ok := a.evalURLArg(urlArg, env); ok {
				a.addEndpoint(n, urlArg, rawURL, "GET", "location."+propLow, nil, nil, nil, "", false, env, "")
			}
		}
		a.markClaimed(args)
	}
}

func isAxiosVerb(p string) bool {
	switch p {
	case "get", "post", "put", "delete", "patch", "head", "options":
		return true
	}
	return false
}

type parsedConfig struct {
	url           string
	urlNode       *astNode
	method        string
	methodSet     bool
	baseURL       string
	basePrefixSrc string // baseURL 为动态前缀表达式时的来源名
	params        []string
	body          []string
	headers       []string
	hasURL        bool
}

func (a *analyzer) parseConfigObject(obj *astNode, env *scope, flavor string) parsedConfig {
	var cfg parsedConfig
	if obj == nil || obj.typ() != "object" {
		return cfg
	}
	a.applyConfigEntries(&cfg, obj, env, flavor, 0)
	return cfg
}

func (a *analyzer) applyConfigEntries(cfg *parsedConfig, obj *astNode, env *scope, flavor string, depth int) {
	if depth > 8 {
		return
	}
	for _, e := range objectEntries(obj) {
		if e.spread != nil {
			if e.spread.typ() == "object" {
				a.applyConfigEntries(cfg, e.spread, env, flavor, depth+1)
			} else if e.spread.typ() == "identifier" {
				// {...cfg}：从对象常量展开 url/method/baseURL（顺序覆盖）。
				prefix := e.spread.text() + "."
				for _, k := range []string{"url", "method", "baseURL"} {
					if v, ok := env.lookupPrim(prefix + k); ok {
						a.applyConfigValue(cfg, strings.ToLower(k), nil, v.toString(), env, flavor)
					}
				}
			}
			continue
		}
		if e.val == nil {
			continue
		}
		key := strings.ToLower(e.key)
		a.applyConfigValue(cfg, key, e.val, "", env, flavor)
	}
}

// applyConfigValue 应用一条 config 条目；重复键后写覆盖先写（JS 语义）。
// val 为 nil 时使用 spread 常量字符串 staticVal。
func (a *analyzer) applyConfigValue(cfg *parsedConfig, key string, val *astNode, staticVal string, env *scope, flavor string) {
	switch key {
	case "url", "uri", "endpoint":
		if val != nil {
			if u, ok := a.evalURLArg(val, env); ok {
				cfg.url, cfg.urlNode, cfg.hasURL = u, val, true
			} else {
				cfg.url, cfg.urlNode, cfg.hasURL = "", nil, false
			}
		} else if staticVal != "" {
			cfg.url, cfg.hasURL = staticVal, true
		}
	case "method", "type":
		if key == "type" && !(flavor == "jquery" || flavor == "config" || flavor == "request") {
			return
		}
		cfg.methodSet = true
		if val != nil {
			cfg.method = resolveHTTPMethodValue(a, val, env)
		} else if httpMethods[strings.ToUpper(strings.TrimSpace(staticVal))] {
			cfg.method = strings.ToUpper(strings.TrimSpace(staticVal))
		} else {
			cfg.method = "UNKNOWN"
		}
	case "baseurl", "base_url":
		cfg.basePrefixSrc = ""
		if val != nil {
			if b, ok := a.evalString(val, env, 0); ok {
				cfg.baseURL = strings.TrimSpace(b)
			} else if src, isPfx := a.prefixSourceOfExpr(val, env); isPfx {
				cfg.baseURL = ExpressionPlaceholder
				cfg.basePrefixSrc = src
			} else if b, _ := a.evalString(val, env, 0); strings.HasPrefix(b, ExpressionPlaceholder) {
				cfg.baseURL = ExpressionPlaceholder
				cfg.basePrefixSrc = a.leftmostPrefixSource(val, env)
			} else {
				cfg.baseURL = ""
			}
		} else {
			cfg.baseURL = strings.TrimSpace(staticVal)
		}
	case "headers":
		if val != nil {
			cfg.headers = append(cfg.headers, headerNamesFromNode(val, env)...)
		}
	case "params", "query", "qs":
		if val != nil {
			cfg.params = append(cfg.params, a.paramNamesFromNode(val, env)...)
		}
	case "data", "body", "form", "json":
		if val != nil {
			cfg.body = append(cfg.body, a.paramNamesFromNode(val, env)...)
		}
	}
}

// resolveHTTPMethodValue 仅在值静态可确定且属于已知合法 HTTP 方法集合时返回大写方法名，
// 其余（动态表达式、未知变量、任意普通字符串如 "route"）一律返回 "UNKNOWN"，不直接输出非法字符串。
func resolveHTTPMethodValue(a *analyzer, val *astNode, env *scope) string {
	m, static := a.evalString(val, env, 0)
	if !static {
		return "UNKNOWN"
	}
	m = strings.ToUpper(strings.TrimSpace(m))
	if httpMethods[m] {
		return m
	}
	return "UNKNOWN"
}

func (a *analyzer) handleAxiosConfigCall(n, args *astNode, mt, defaultBase string, env *scope) {
	first := args.namedChild(0)
	if first == nil {
		return
	}
	// mt 已由调用方指定（axios / axios.request）；避免同段重复分支
	if first.typ() == "object" {
		cfg := a.parseConfigObject(first, env, "axios")
		if !cfg.hasURL {
			return
		}
		base := defaultBase
		if cfg.baseURL != "" {
			base = cfg.baseURL
		}
		u := JoinBaseURL(base, cfg.url)
		method := cfg.method
		if method == "" {
			method = "GET"
		}
		a.addEndpoint(n, cfg.urlNode, u, method, mt, cfg.params, cfg.body, cfg.headers, "", true, env, cfg.basePrefixSrc)
		return
	}
	if rawURL, ok := a.evalURLArg(first, env); ok {
		method, params, body, headers := "GET", []string(nil), []string(nil), []string(nil)
		usedCfgBase := false
		basePfx := ""
		if cfgNode := args.namedChild(1); cfgNode != nil && cfgNode.typ() == "object" {
			cfg := a.parseConfigObject(cfgNode, env, "axios")
			if cfg.method != "" {
				method = cfg.method
			}
			if cfg.baseURL != "" {
				rawURL = JoinBaseURL(cfg.baseURL, rawURL)
				usedCfgBase = true
				basePfx = cfg.basePrefixSrc
			}
			params, body, headers = cfg.params, cfg.body, cfg.headers
		}
		if !usedCfgBase && defaultBase != "" {
			rawURL = JoinBaseURL(defaultBase, rawURL)
		}
		a.addEndpoint(n, first, rawURL, method, mt, params, body, headers, "", true, env, basePfx)
	}
}

func (a *analyzer) handleAxiosVerbCall(n, args *astNode, verb, base string, env *scope) {
	urlArg := args.namedChild(0)
	if urlArg == nil {
		return
	}
	rawURL, ok := a.evalURLArg(urlArg, env)
	if !ok {
		return
	}
	method := strings.ToUpper(verb)
	params, body, headers := []string(nil), []string(nil), []string(nil)
	cfgBase := ""
	cfgPfx := ""
	if verb == "get" || verb == "delete" || verb == "head" || verb == "options" {
		if cfgNode := args.namedChild(1); cfgNode != nil && cfgNode.typ() == "object" {
			cfg := a.parseConfigObject(cfgNode, env, "axios")
			if cfg.method != "" {
				method = cfg.method
			}
			cfgBase = cfg.baseURL
			cfgPfx = cfg.basePrefixSrc
			params = append(params, cfg.params...)
			body = append(body, cfg.body...)
			headers = append(headers, cfg.headers...)
		}
	} else {
		// post/put/patch: 第二参数为 data，第三参数为 config
		if dataNode := args.namedChild(1); dataNode != nil {
			body = append(body, a.paramNamesFromNode(dataNode, env)...)
		}
		if cfgNode := args.namedChild(2); cfgNode != nil && cfgNode.typ() == "object" {
			cfg := a.parseConfigObject(cfgNode, env, "axios")
			cfgBase = cfg.baseURL
			cfgPfx = cfg.basePrefixSrc
			params = append(params, cfg.params...)
			headers = append(headers, cfg.headers...)
		}
	}
	u := rawURL
	if cfgBase != "" {
		// 单次请求 cfg.baseURL 覆盖实例 base，不再叠加拼接。
		u = JoinBaseURL(cfgBase, u)
	} else {
		u = JoinBaseURL(base, u)
	}
	a.addEndpoint(n, urlArg, u, method, "axios."+verb, params, body, headers, "", true, env, cfgPfx)
}

func (a *analyzer) handleJQueryCall(n, args *astNode, callee string, env *scope) {
	first := args.namedChild(0)
	if first == nil {
		return
	}
	method := ""
	switch {
	case strings.HasSuffix(callee, ".post"):
		method = "POST"
	case strings.HasSuffix(callee, ".get"), strings.HasSuffix(callee, ".getJSON"):
		method = "GET"
	}
	// $.ajax(url, settings) 或 $.ajax({...})
	var cfgNode, urlNode *astNode
	var rawURL string
	var dataObj *astNode
	basePfx := ""
	if first.typ() == "object" && strings.HasSuffix(callee, ".ajax") {
		cfgNode = first
	} else if isURLExprType(first.typ()) {
		if u, ok := a.evalURLArg(first, env); ok {
			rawURL, urlNode = u, first
		}
		if second := args.namedChild(1); second != nil {
			if strings.HasSuffix(callee, ".ajax") {
				cfgNode = second
			} else {
				dataObj = second
			}
		}
	}
	var params, body, headers []string
	if cfgNode != nil && cfgNode.typ() == "object" {
		cfg := a.parseConfigObject(cfgNode, env, "jquery")
		if rawURL == "" {
			rawURL = JoinBaseURL(cfg.baseURL, cfg.url)
			urlNode = cfg.urlNode
			basePfx = cfg.basePrefixSrc
		}
		if method == "" {
			method = cfg.method
		}
		headers = append(headers, cfg.headers...)
		if method == "POST" || (method != "" && method != "GET") {
			body = append(body, cfg.body...)
			params = append(params, cfg.params...)
		} else {
			params = append(params, cfg.params...)
			// jQuery ajax GET data 作为查询参数
			if data := objectValueByKey(cfgNode, "data"); data != nil {
				params = append(params, a.paramNamesFromNode(data, env)...)
			}
		}
	}
	if dataObj != nil {
		names := a.paramNamesFromNode(dataObj, env)
		if method == "POST" {
			body = append(body, names...)
		} else {
			params = append(params, names...)
		}
	}
	if method == "" {
		method = "GET"
	}
	if rawURL != "" && urlNode != nil {
		a.addEndpoint(n, urlNode, rawURL, method, callee, params, body, headers, "", true, env, basePfx)
	}
}

func isURLExprType(t string) bool {
	switch t {
	case "string", "template_string", "binary_expression", "parenthesized_expression",
		"identifier", "member_expression", "subscript_expression", "call_expression":
		return true
	}
	return false
}

// jqueryChainRoot 判断接收者是否为 $(...) / jQuery(...) 及其链式调用结果，
// 返回根名（$ 或 jQuery）；局部遮蔽时返回空。
func (a *analyzer) jqueryChainRoot(obj *astNode, env *scope) string {
	for obj != nil && obj.typ() == "call_expression" {
		fn := obj.childByField("function")
		if fn == nil {
			return ""
		}
		if root := stripGlobalPrefix(normalizeCalleeAST(fn)); root == "$" || root == "jQuery" {
			if env != nil && a.callShadowed(env, root, obj.startByte()) {
				return ""
			}
			return root
		}
		if fn.typ() != "member_expression" {
			return ""
		}
		obj = fn.childByField("object")
	}
	return ""
}

// handleJQueryChainCall 处理 $(sel).load(url[, data]) 与
// $(sel).attr("action", url) / .prop("action", url)（含链式接收者）。
// 只认 $/jQuery 调用结果，普通对象 .load 不误报。
func (a *analyzer) handleJQueryChainCall(n, args, fn *astNode, env *scope) bool {
	if fn.typ() != "member_expression" {
		return false
	}
	propNode := fn.childByField("property")
	obj := fn.childByField("object")
	if propNode == nil || obj == nil {
		return false
	}
	prop := strings.TrimSpace(propNode.text())
	if prop != "load" && prop != "attr" && prop != "prop" {
		return false
	}
	root := a.jqueryChainRoot(obj, env)
	if root == "" {
		return false
	}
	first := args.namedChild(0)
	if first == nil {
		return true
	}
	if prop == "load" {
		rawURL, ok := a.evalLoadURL(first, env)
		if !ok {
			a.markClaimed(args)
			return true
		}
		method := "GET"
		var params, body []string
		if data := args.namedChild(1); data != nil {
			switch data.typ() {
			case "object":
				method = "POST"
				body = a.paramNamesFromNode(data, env)
			case "string", "template_string":
				params = a.paramNamesFromNode(data, env)
			}
		}
		a.addEndpoint(n, first, rawURL, method, root+".load", params, body, nil, "", true, env, "")
		a.markClaimed(args)
		return true
	}
	// attr/prop 设置表单 action：方法无法从此处确定，报 UNKNOWN 不猜。
	var urlNode *astNode
	if first.typ() == "object" {
		urlNode = objectValueByKey(first, "action")
	} else if isStringLikeType(first.typ()) && strings.EqualFold(first.decodedString(), "action") {
		urlNode = args.namedChild(1)
	}
	if urlNode != nil {
		if rawURL, ok := a.evalURLArg(urlNode, env); ok {
			a.addEndpoint(n, urlNode, rawURL, "UNKNOWN", "formAction", nil, nil, nil, "", false, env, "")
		}
		a.markClaimed(args)
		return true
	}
	return false
}

// evalLoadURL 求值 .load 的 URL；jQuery 允许 "url #selector" 形式，
// 选择器部分不是请求路径，剥掉后再校验。
func (a *analyzer) evalLoadURL(n *astNode, env *scope) (string, bool) {
	if !isURLExprType(n.typ()) {
		return "", false
	}
	v, _ := a.evalString(n, env, 0)
	v = strings.TrimSpace(v)
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "" || !hasMeaningfulURL(v) || strings.ContainsAny(v, "\r\n\t ") {
		return "", false
	}
	return v, true
}

var formNameRe = regexp.MustCompile(`(?i)form[0-9]*$`)

// isFormReceiver 判断表达式是否稳妥地指向表单元素：
// form / loginForm / document.forms[0] / document.forms.f /
// document.getElementById(..) / querySelector(..) / $("#f")[0]。
func (a *analyzer) isFormReceiver(obj *astNode, env *scope) bool {
	if obj == nil || !obj.valid() {
		return false
	}
	switch obj.typ() {
	case "identifier":
		return formNameRe.MatchString(obj.text())
	case "member_expression":
		key := stripGlobalPrefix(normalizeCalleeAST(obj))
		if strings.HasPrefix(key, "document.forms.") || key == "document.forms" {
			return true
		}
		if strings.HasPrefix(key, "document.") && formNameRe.MatchString(strings.TrimPrefix(key, "document.")) {
			return true
		}
		prop := obj.childByField("property")
		return prop != nil && formNameRe.MatchString(strings.TrimSpace(prop.text()))
	case "subscript_expression":
		inner := obj.childByField("object")
		if inner == nil {
			return false
		}
		key := stripGlobalPrefix(normalizeCalleeAST(inner))
		if key == "document.forms" || key == "forms" {
			return true
		}
		_, ok := a.jqueryFieldName(inner, env)
		return ok
	case "call_expression":
		_, ok := a.domFieldName(obj, env)
		return ok
	case "parenthesized_expression":
		return a.isFormReceiver(obj.namedChild(0), env)
	}
	return false
}

// handleFormSetAttribute 处理 form.setAttribute("action", url)。
func (a *analyzer) handleFormSetAttribute(n, args, fn *astNode, env *scope) bool {
	if fn.typ() != "member_expression" {
		return false
	}
	propNode := fn.childByField("property")
	obj := fn.childByField("object")
	if propNode == nil || obj == nil || strings.TrimSpace(propNode.text()) != "setAttribute" {
		return false
	}
	first := args.namedChild(0)
	if first == nil || !isStringLikeType(first.typ()) || !strings.EqualFold(first.decodedString(), "action") {
		return false
	}
	if !a.isFormReceiver(obj, env) {
		return false
	}
	if urlNode := args.namedChild(1); urlNode != nil {
		if rawURL, ok := a.evalURLArg(urlNode, env); ok {
			a.addEndpoint(n, urlNode, rawURL, "UNKNOWN", "formAction", nil, nil, nil, "", false, env, "")
		}
		a.markClaimed(args)
	}
	return true
}

func (a *analyzer) handleGenericRequestCall(n, args *astNode, callee, receiver, propLow string, env *scope) {
	first := args.namedChild(0)
	if first == nil {
		return
	}
	mt := callee
	if receiver == "http" || receiver == "https" {
		mt = receiver + "." + propLow
	}
	if first.typ() == "object" {
		cfg := a.parseConfigObject(first, env, "request")
		if !cfg.hasURL {
			return
		}
		u := JoinBaseURL(cfg.baseURL, cfg.url)
		method := cfg.method
		if method == "" {
			method = "GET"
		}
		a.addEndpoint(n, cfg.urlNode, u, method, mt, cfg.params, cfg.body, cfg.headers, "", true, env, cfg.basePrefixSrc)
		return
	}
	// request(url, options) / got(url, options) / http.get(url, options)
	var rawURL string
	var urlNode *astNode
	if first.IsStringy() || first.typ() == "identifier" || first.typ() == "binary_expression" || first.typ() == "template_string" {
		if u, ok := a.evalURLArg(first, env); ok {
			rawURL, urlNode = u, first
		}
	}
	if rawURL == "" {
		return
	}
	method := strings.ToUpper(propLow)
	if !isAxiosVerb(propLow) {
		method = "GET"
	}
	var params, body, headers []string
	if opts := args.namedChild(1); opts != nil && opts.typ() == "object" {
		cfg := a.parseConfigObject(opts, env, "request")
		if cfg.method != "" {
			method = cfg.method
		}
		params, body, headers = cfg.params, cfg.body, cfg.headers
	}
	a.addEndpoint(n, urlNode, rawURL, method, mt, params, body, headers, "", true, env, "")
}

func (a *analyzer) handleAssignment(n *astNode, env *scope) {
	left := n.childByField("left")
	right := n.childByField("right")
	if left == nil || right == nil {
		return
	}
	// 简单变量赋值按源码顺序更新声明所在作用域的当前绑定（普通独立块内赋值外层变量可传播到外层；
	// 内层块/函数若有同名声明则 scopeForAssignment 命中内层 declared，更新内层而不覆盖外层）。
	// 动态或无法确定的右值失效化旧常量。
	if left.typ() == "identifier" {
		name := left.text()
		target := env.scopeForAssignment(name)
		pfx := n.typ() != "augmented_assignment_expression" && a.bindPrefixFromValue(name, right, env, target)
		if n.typ() == "augmented_assignment_expression" {
			target.block(name)
		} else if v, static := a.evalPrim(right, env, 0); static {
			target.bindConst(name, v)
		} else if v, ok := a.evalSemiStaticBinding(right, env); ok {
			target.bindConst(name, v)
		} else if base, ok := a.axiosCreateBase(right, env); ok {
			target.bindAxiosInstance(name, base)
		} else if a.bindAliasFromValueTo(name, right, env, target) {
			// 已绑定 fetch/axios 别名
		} else if isXHRConstructorNew(right, env) {
			target.bindXHRInstance(name)
		} else if right.typ() == "object" {
			target.block(name)
			a.bindObjectConstants(name, right, target)
			target.bindObjKeys(name, a.paramNamesFromNode(right, env))
		} else if !pfx {
			target.block(name)
		}
	} else if left.typ() == "member_expression" || left.typ() == "subscript_expression" {
		if key := normalizeCalleeAST(left); key != "" {
			if src, ok := a.prefixSourceOfExpr(right, env); ok {
				env.scopeForAssignment(key).bindPrefixSrc(key, src)
			}
		}
	}
	if left.typ() == "array_pattern" || left.typ() == "object_pattern" {
		// 解构赋值 [ds] = [...] / ({u} = ...): 不对模式逐项求值，但不得保留被覆盖变量的旧常量。
		var boundNames []string
		collectBindingNamesFromPattern(left, &boundNames)
		for _, bn := range boundNames {
			if bn != "" && bn != ExpressionPlaceholder {
				env.scopeForAssignment(bn).block(bn)
			}
		}
		a.bindDestructuredFromValue(left, right, env)
	}
	leftText := strings.TrimSpace(left.text())
	lowLeft := strings.ToLower(leftText)
	// axios.defaults.baseURL 作为默认 axios base（不产生端点自身；局部遮蔽 axios 时不污染全局默认 base）
	if (strings.HasSuffix(lowLeft, "axios.defaults.baseurl") || lowLeft == "axios.defaults.baseurl") &&
		!a.callShadowed(env, "axios", n.startByte()) {
		if s, static := a.evalString(right, env, 0); static {
			a.defaultAxiosBase = strings.TrimSpace(s)
		}
		a.markClaimed(right)
		return
	}
	if left.typ() == "member_expression" {
		if prop := left.childByField("property"); prop != nil &&
			strings.EqualFold(strings.TrimSpace(prop.text()), "action") &&
			a.isFormReceiver(left.childByField("object"), env) {
			if rawURL, ok := a.evalURLArg(right, env); ok {
				a.addEndpoint(n, right, rawURL, "UNKNOWN", "formAction", nil, nil, nil, "", false, env, "")
				a.markClaimed(right)
			}
			return
		}
	}
	isLocation := lowLeft == "location" ||
		strings.HasSuffix(lowLeft, ".location") ||
		strings.HasSuffix(lowLeft, ".href") ||
		lowLeft == "location.href" ||
		lowLeft == "document.location.href" ||
		lowLeft == "window.location.href" ||
		lowLeft == "document.url" ||
		lowLeft == "this.url" || lowLeft == "this._url" || lowLeft == "this.baseurl"
	if !isLocation {
		return
	}
	if rawURL, ok := a.evalURLArg(right, env); ok {
		a.addEndpoint(n, right, rawURL, "GET", "locationAssignment", nil, nil, nil, "", false, env, "")
		a.markClaimed(right)
	}
}

func (a *analyzer) handlePair(n *astNode, env *scope) {
	keyNode := n.childByField("key")
	val := n.childByField("value")
	if keyNode == nil || val == nil {
		return
	}
	key := keyName(keyNode)
	lowKey := strings.ToLower(key)
	valType := val.typ()
	if !isStringLikeType(valType) && valType != "binary_expression" && valType != "identifier" {
		// 非字符串/拼接/标识符值（嵌套对象/数组/调用等）不会产出 configObject；仅保留敏感键/base 键
		// 原有的 claimed 标记副作用，避免逐层 isClaimed 子树扫描形成 O(depth²) 退化。
		if lowKey == "base" || lowKey == "baseurl" || lowKey == "base_url" ||
			strings.Contains(lowKey, "credential") || strings.Contains(lowKey, "password") ||
			strings.Contains(lowKey, "secret") || strings.Contains(lowKey, "token") || strings.HasSuffix(lowKey, "apikey") {
			a.markClaimed(val)
		}
		return
	}
	if a.isClaimed(val) {
		return
	}
	// 敏感键名优先于值形态：即使值是完整 https:// URL，也属于凭据/业务字段而非 URL 配置，
	// 标记 claimed 后直接返回，不产生 configured_url 也不重复产生裸 URL。
	secretLikeKey := strings.Contains(lowKey, "credential") || strings.Contains(lowKey, "password") ||
		strings.Contains(lowKey, "secret") || strings.Contains(lowKey, "token") || strings.HasSuffix(lowKey, "apikey")
	if secretLikeKey {
		a.markClaimed(val)
		return
	}
	if lowKey == "baseurl" || lowKey == "base_url" {
		// 通用配置对象中的 baseURL（baseUrl/baseURL 大小写经 ToLower 归一）：值是路径/URL 形态时
		// 产生一次 configured_url，同时标记 claimed 避免随后 handleString 再报成 bare_url_reference。
		rawURL, ok := a.evalURLArg(val, env)
		a.markClaimed(val)
		if ok && looksLikeConfigURLShape(rawURL) {
			a.addEndpoint(n, val, rawURL, "", "configObject", nil, nil, nil, "baseURL", false, env, "")
		}
		return
	}
	if lowKey == "base" {
		a.markClaimed(val)
		return
	}
	// 区分 URL 配置键：url/uri/endpoint 词或后缀 api（如 searchApi）视为 URL 键。
	urlKey := strings.Contains(lowKey, "url") || strings.Contains(lowKey, "uri") ||
		strings.Contains(lowKey, "endpoint") || strings.HasSuffix(lowKey, "api")
	rawURL, ok := a.evalURLArg(val, env)
	if !ok {
		return
	}
	// 配置对象 URL 必须是路径/URL 形态，纯随机 Token 字符串不作为配置 URL。
	if !looksLikeConfigURLShape(rawURL) {
		return
	}
	if !urlKey && !looksLikeFullHTTPURL(rawURL) {
		return
	}
	// 配置对象中同时携带 method/data/params/headers 时保留上下文，但来源仍为低置信配置。
	method, params, body, headers := "", []string(nil), []string(nil), []string(nil)
	if parent := n.parent(); parent != nil && parent.typ() == "object" {
		cfg := a.parseConfigObject(parent, env, "config")
		if cfg.method != "" {
			method = cfg.method
		}
		params, body, headers = cfg.params, cfg.body, cfg.headers
	}
	a.addEndpoint(n, val, rawURL, method, "configObject", params, body, headers, key, false, env, "")
	a.markClaimed(val)
}

// looksLikeConfigURLShape 限定配置对象 URL 形状。误杀单段相对配置
// （{url: "users"}）与含下划线/数字段的相对路径；可接受：单段字符串
// 与普通配置值不可区分，带前导斜杠或多段形态已覆盖绝大多数端点配置。
func looksLikeConfigURLShape(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		looksLikeFullHTTPURL(s) {
		return true
	}
	// 相对配置 URL api/users、users/list（排除 MIME 形态）。
	segs := pathSegments(urlPathOnly(s))
	if len(segs) >= 2 {
		switch segs[0] {
		case "application", "text", "image", "audio", "video", "font", "multipart", "model", "message":
			return false
		}
		for _, seg := range segs {
			if !isSimpleRouteWord(strings.ReplaceAll(seg, "_", "-")) {
				return false
			}
		}
		return true
	}
	return false
}

func (a *analyzer) handleString(n *astNode, env *scope) {
	if n == nil || !n.valid() || a.isClaimed(n) {
		return
	}
	parent := n.parent()
	if parent != nil {
		pt := parent.typ()
		switch pt {
		// call_expression 直接包含的字符串属于调用实参（含语法错误恢复时未包入 arguments 的残片），
		// 由 handleCall 统一处理，避免同一 URL 额外产生 Method="" 的 stringLiteral 重复端点。
		case "arguments", "call_expression", "new_expression", "import_declaration", "export_statement", "import_statement":
			return
		case "pair":
			if key := parent.childByField("key"); key != nil && key.startByte() == n.startByte() {
				return
			}
		}
	}
	rawURL, ok := a.evalURLArg(n, env)
	if !ok {
		return
	}
	a.addEndpoint(n, n, rawURL, "", "stringLiteral", nil, nil, nil, "", false, env, "")
	a.markClaimed(n)
}

type xhrCallSite struct {
	name string
	pos  int
	args *astNode
}

func (a *analyzer) xhrExtras(call *astNode, receiver string, env *scope) (headers, body []string) {
	// 在最近的函数/块作用域内查找同一接收者的 setRequestHeader / send，
	// 只取本次 open 之后、下一次同接收者 open 之前的调用，避免多次请求串话。
	scopeNode := call.parent()
	for scopeNode != nil && !isStatementOrBlock(scopeNode.typ()) && !isFunctionType(scopeNode.typ()) {
		scopeNode = scopeNode.parent()
	}
	if scopeNode == nil {
		return nil, nil
	}
	if a.xhrCallCache == nil {
		a.xhrCallCache = map[[2]int][]xhrCallSite{}
	}
	cacheKey := [2]int{scopeNode.startByte(), scopeNode.endByte()}
	sites, ok := a.xhrCallCache[cacheKey]
	if !ok {
		var walk func(*astNode, int)
		walk = func(x *astNode, depth int) {
			if x == nil || !x.valid() || depth > maxASTDepth {
				return
			}
			if x.typ() == "call_expression" {
				fn := x.childByField("function")
				args := x.childByField("arguments")
				if fn != nil && args != nil {
					name := normalizeCalleeAST(fn)
					if name == "" {
						name = strings.TrimSpace(fn.text())
					}
					sites = append(sites, xhrCallSite{name: name, pos: x.startByte(), args: args})
				}
			}
			for _, c := range x.namedChildren() {
				walk(c, depth+1)
			}
		}
		walk(scopeNode, 0)
		a.xhrCallCache[cacheKey] = sites
	}
	openPos := call.startByte()
	nextOpen := int(^uint(0) >> 1)
	for _, s := range sites {
		if s.name == receiver+".open" && s.pos > openPos && s.pos < nextOpen {
			nextOpen = s.pos
		}
	}
	for _, s := range sites {
		if s.pos <= openPos || s.pos >= nextOpen {
			continue
		}
		switch s.name {
		case receiver + ".setRequestHeader":
			if a0 := s.args.namedChild(0); a0 != nil && isStringLikeType(a0.typ()) {
				headers = append(headers, a0.decodedString())
			}
		case receiver + ".send":
			if a0 := s.args.namedChild(0); a0 != nil {
				body = append(body, a.paramNamesFromNode(a0, env)...)
			}
		}
	}
	return uniqueSorted(headers), uniqueSorted(body)
}

// ---------------------------------------------------------------------------
// 对象/参数/URL 解析辅助
// ---------------------------------------------------------------------------

func objectPairs(obj *astNode) []*astNode {
	if obj == nil || !obj.valid() || obj.typ() != "object" {
		return nil
	}
	var out []*astNode
	for _, c := range obj.namedChildren() {
		if c.typ() == "pair" {
			out = append(out, c)
		}
	}
	return out
}

func keyName(key *astNode) string {
	if key == nil || !key.valid() {
		return ""
	}
	if isStringLikeType(key.typ()) {
		return key.decodedString()
	}
	if key.typ() == "computed_property_name" {
		if c := key.namedChild(0); c != nil && isStringLikeType(c.typ()) {
			return c.decodedString()
		}
		return ""
	}
	ret := strings.TrimSpace(key.text())
	ret = strings.Trim(ret, `"'`+"`")
	return ret
}

func objectValueByKey(obj *astNode, keys ...string) *astNode {
	var found *astNode
	for _, e := range objectEntries(obj) {
		if e.spread != nil {
			if e.spread.typ() == "object" {
				if v := objectValueByKey(e.spread, keys...); v != nil {
					found = v
				}
			}
			continue
		}
		k := strings.ToLower(e.key)
		for _, want := range keys {
			if k == strings.ToLower(want) {
				found = e.val // 重复键后写覆盖
			}
		}
	}
	return found
}

func headerNamesFromNode(n *astNode, env *scope) []string {
	if n == nil || !n.valid() {
		return nil
	}
	switch n.typ() {
	case "object":
		var out []string
		for _, e := range objectEntries(n) {
			if e.spread != nil {
				if e.spread.typ() == "object" {
					out = append(out, headerNamesFromNode(e.spread, env)...)
				}
				continue
			}
			if e.key != "" {
				out = append(out, e.key)
			}
		}
		return out
	case "new_expression", "call_expression":
		// new Headers({...}) / Headers({...})
		args := n.childByField("arguments")
		if args == nil && n.typ() == "new_expression" {
			// gotreesitter 的 new_expression 构造函数字段/参数可能 named child
			for _, c := range n.namedChildren() {
				if c.typ() == "arguments" {
					args = c
					break
				}
			}
		}
		if args != nil {
			if first := args.namedChild(0); first != nil && first.typ() == "object" {
				return headerNamesFromNode(first, env)
			}
		}
	}
	return nil
}

func (a *analyzer) paramNamesFromNode(n *astNode, env *scope) []string {
	if n == nil || !n.valid() {
		return nil
	}
	switch n.typ() {
	case "identifier":
		// var data = {...}; $.ajax({data: data}) / $.post(url, data)
		if keys, ok := env.lookupObjKeys(n.text()); ok {
			return append([]string(nil), keys...)
		}
		return nil
	case "object":
		var out []string
		for _, e := range objectEntries(n) {
			if e.spread != nil {
				if e.spread.typ() == "object" || e.spread.typ() == "identifier" {
					out = append(out, a.paramNamesFromNode(e.spread, env)...)
				}
				continue
			}
			if e.key != "" {
				out = append(out, e.key)
			}
		}
		return out
	case "string":
		return formParamNames(n.decodedString())
	case "template_string":
		if s, static := a.evalString(n, env, 0); static {
			return formParamNames(s)
		}
		return nil
	case "call_expression":
		fn := n.childByField("function")
		args := n.childByField("arguments")
		if fn == nil || args == nil {
			return nil
		}
		name := strings.ToLower(strings.TrimSpace(fn.text()))
		if strings.HasSuffix(name, ".stringify") || name == "json.stringify" || name == "stringify" {
			if first := args.namedChild(0); first != nil {
				return a.paramNamesFromNode(first, env)
			}
		}
		if strings.Contains(name, "urlsearchparams") {
			if first := args.namedChild(0); first != nil && first.typ() == "object" {
				return a.paramNamesFromNode(first, env)
			}
		}
		return nil
	case "new_expression":
		for _, c := range n.namedChildren() {
			if c.typ() == "identifier" && strings.ToLower(c.text()) == "urlsearchparams" {
				for _, a2 := range n.namedChildren() {
					if a2.typ() == "arguments" {
						if first := a2.namedChild(0); first != nil && first.typ() == "object" {
							return a.paramNamesFromNode(first, env)
						}
					}
				}
			}
		}
	}
	return nil
}

func formParamNames(s string) []string {
	if s == "" || (!strings.Contains(s, "=") && !strings.Contains(s, "&")) {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, "&") {
		if part == "" {
			continue
		}
		key := part
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			key = part[:eq]
		}
		if dec, err := url.QueryUnescape(key); err == nil {
			key = dec
		}
		key = strings.TrimSpace(key)
		if key != "" && key != ExpressionPlaceholder {
			out = append(out, key)
		}
	}
	return out
}

func queryParamsFromURL(raw string) []string {
	base := raw
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	qi := strings.IndexByte(base, '?')
	if qi < 0 {
		return nil
	}
	q := base[qi+1:]
	var out []string
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		name := part
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			name = part[:eq]
		}
		dec := name
		if d, err := url.QueryUnescape(dec); err == nil {
			dec = d
		}
		if dec == "" || dec == ExpressionPlaceholder {
			continue
		}
		out = append(out, dec)
	}
	return out
}

func looksLikeFullHTTPURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

// ---------------------------------------------------------------------------
// 分类与过滤
// ---------------------------------------------------------------------------

var staticExtSet = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "jsx": true, "ts": true, "tsx": true,
	"css": true, "scss": true, "less": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "ico": true, "webp": true, "avif": true, "bmp": true,
	"woff": true, "woff2": true, "ttf": true, "eot": true, "otf": true,
	"mp4": true, "webm": true, "mp3": true, "wav": true, "ogg": true,
	"map": true, "wasm": true, "html": true, "htm": true, "pdf": true,
}

// interfaceExtSet 是常见接口/数据后缀：.js/.json 后缀接口、.php/.aspx/.jsp
// 服务端页面、.pdf 导出、.html 片段都可能是真端点，不能只按静态扩展名丢弃。
var interfaceExtSet = map[string]bool{
	"json": true, "xml": true, "js": true, "mjs": true, "cjs": true,
	"php": true, "aspx": true, "jsp": true, "do": true, "action": true,
	"html": true, "htm": true, "pdf": true,
}

var pageRouteWords = map[string]bool{
	"login": true, "logout": true, "signin": true, "signup": true, "register": true,
	"dashboard": true, "profile": true, "settings": true, "setting": true, "overview": true,
	"home": true, "app": true, "admin": true, "data": true, "opt": true, "workspace": true,
	"project": true, "reset": true, "forgot": true, "about": true, "contact": true,
}

var apiPathIndicators = map[string]bool{
	"api": true, "rest": true, "graphql": true, "oauth": true, "auth": true,
	"token": true, "ajax": true, "gateway": true,
}

var versionSegRe = regexp.MustCompile(`(?i)^v[0-9]+(?:\.[0-9]+)?$`)

// classifyEndpoint 是端点噪声过滤的集中点（批次 5 误杀审计后口径）：
// 能降级保留的不丢弃（降置信+ Tentative 线索），只丢弃无救援信号的纯噪声。
// 每道过滤的误杀面与可接受理由见各分支注释，样本矩阵见
// endpoint_filter_audit_g5_test.go。
func classifyEndpoint(rawURL, method, matchType string, requestCall bool, keyHint string, nQuery, nBody, nHeaders int) (kind string, conf int, reason string, tentative bool, skip bool) {
	rawURL = strings.TrimSpace(rawURL)
	// 纯 EXPR 占位（fetch(`${base}`)）无静态内容可报，丢弃；
	// 误杀全动态拼出的端点，可接受：报出来也只是无信息量的占位串。
	if rawURL == "" || !hasMeaningfulURL(rawURL) {
		return "", 0, "", false, true
	}
	low := strings.ToLower(rawURL)
	// 非 HTTP scheme 不是网络端点，全部丢弃；误杀 file:// 内网路径类线索，
	// 可接受：本模块只提取 HTTP 端点，路径类线索由 server_path 规则覆盖。
	for _, p := range []string{
		"data:", "blob:", "javascript:", "about:", "mailto:", "tel:", "file:", "chrome:",
		"webpack:", "webpack-internal:", "turbopack:", "vite:", "node:", "npm:",
	} {
		if strings.HasPrefix(low, p) {
			return "", 0, "", false, true
		}
	}
	pth := urlPathOnly(rawURL) // 查询串不参与扩展名/路径判定，带参接口不被误杀
	lowPath := strings.ToLower(pth)
	// 纯占位符文案（"N/A"、"null" 等）与只有查询串无路径（"?random="）
	// 不是端点：前者是展示占位，后者是给当前页拼参数的片段。
	// 请求调用上下文也不救：fetch("?random=") 拼的是当前地址，无路径信息。
	switch strings.ToLower(strings.TrimSpace(pth)) {
	case "n/a", "na", "null", "undefined", "none", "-", "--", "":
		return "", 0, "", false, true
	}
	// 黑名单兜底：单段方法名/标识符永不当端点（真路径 /api/replace 不受影响）。
	if !strings.Contains(pth, "/") && !strings.Contains(rawURL, "?") {
		switch strings.ToLower(strings.TrimSpace(pth)) {
		case "replace", "replaceall", "trim", "trimstart", "trimend", "split", "concat",
			"tostring", "slice", "substring", "substr", "indexof", "includes", "map",
			"filter", "foreach", "push", "pop", "join", "then", "catch", "val", "text", "html", "attr", "data":
			return "", 0, "", false, true
		}
	}
	keyLow := strings.ToLower(strings.TrimSpace(keyHint))
	strong := isAPIishPath(rawURL, pth, keyLow)
	hasContext := nQuery > 0 || nBody > 0 || nHeaders > 0
	dynamic := strings.Contains(rawURL, ExpressionPlaceholder)

	// 静态特征：静态扩展名/静态目录/node_modules/webpack/sourcemap。
	// 误杀面：.js/.pdf 后缀接口、/static/ 下的数据接口、验证码图片接口。
	// 救援（降级保留，封顶 62 + Tentative）：请求调用且有强 API 特征；
	// 或请求调用的接口后缀且不在静态目录下（/service/user.js）；
	// 或请求调用带参数/动态段/非 GET（/captcha.png?t=1、POST 上传）；
	// 或配置/跳转引用接口后缀（cfg url=/service/user.js）。
	// 无救援信号的纯静态引用（fetch("/static/app.js")、裸 "/lib/x.js"）
	// 仍丢弃：与资源引用不可区分，保留会淹没真端点。
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(lowPath), "."))
	assetPath := hasStaticPrefix(lowPath) || strings.Contains(low, "node_modules/") ||
		strings.Contains(lowPath, "/webpack/") || strings.Contains(lowPath, "/sourcemap") ||
		strings.Contains(low, "sourcemappingurl")
	hardFiltered := assetPath || staticExtSet[ext]
	if hardFiltered {
		nonGET := httpMethods[method] && method != "GET"
		rescue := (requestCall && strong) ||
			(requestCall && interfaceExtSet[ext] && !assetPath) ||
			(requestCall && (hasContext || dynamic || nonGET) && !assetPath) ||
			(!requestCall && interfaceExtSet[ext] && !assetPath &&
				(matchType == "configObject" || strings.HasPrefix(matchType, "location") || matchType == "window.open" || matchType == "formAction"))
		if !rescue {
			return "", 0, "", false, true
		}
	}
	// 页面路由（/login、/app/profile）：非请求引用丢弃，误杀裸字符串里的
	// 同名 POST 接口；可接受：无请求上下文时与前端路由不可区分，
	// 真请求调用（fetch("/login")）与带显式方法的配置仍保留（见下）。
	pageLike := isPageRoutePath(pth) && !strong

	if requestCall {
		kind = "api_endpoint"
		conf = 88
		var why []string
		why = append(why, matchType+" 请求调用")
		if strong {
			conf += 4
			why = append(why, "API 路径特征")
		}
		if httpMethods[method] && method != "GET" {
			conf += 2
			why = append(why, "非 GET 方法")
		}
		if hasContext {
			conf++
			why = append(why, "含参数/请求体/Headers")
		}
		if dynamic {
			conf -= 6
			why = append(why, "含动态占位符，离线未验证已降分")
			if strings.HasPrefix(rawURL, ExpressionPlaceholder) && conf > 80 {
				conf = 80
				why = append(why, "前缀未解析")
			}
		}
		if pageLike && method == "GET" && !hasContext && !dynamic {
			conf = 72
			why = append(why, "页面路由风格但存在请求调用上下文，中置信")
		}
		if method == "UNKNOWN" {
			// 显式指定但动态/非法的 Method：使用 UNKNOWN 并显著降低置信度，不给非 GET 奖励。
			conf = 64
			why = append(why, "Method 动态或非法，方法未知（已降低置信度）")
		}
		if hardFiltered && conf > 62 {
			conf = 62
			why = append(why, "路径含静态资源/node_modules/webpack 特征，已降低置信度")
		}
		if conf > 95 {
			conf = 95
		}
		reason = strings.Join(why, "；")
		// 静态特征救援项只作线索；其余请求端点为确定结果。
		return kind, conf, reason, hardFiltered, false
	}

	// 非请求上下文（location/config/bare）一律 Tentative 线索。
	// 配置对象带显式非 GET 方法是 API 配置而非页面路由，不按 pageLike 丢弃。
	if pageLike && !(matchType == "configObject" && httpMethods[method] && method != "GET") {
		return "", 0, "", false, true
	}
	// 弱信号：多段路由形态（/users/list 与 users/list 同等对待）或带查询串
	// （/search?keyword=x）。只够支撑配置/裸字符串线索，不给请求置信加分，
	// 也不豁免页面路由判定（/app/profile 仍按路由丢弃）。
	// 完整 URL 的裸引用不认弱信号：文档/仓库链接（github.com/org/repo/pull/123）
	// 路径形态与端点无异，只认强信号。
	weak := !looksLikeFullHTTPURL(rawURL) && !strings.HasPrefix(rawURL, "//") &&
		(isRouteShapePath(pth) || nQuery > 0)
	switch {
	case matchType == "formAction":
		// 表单目标是明确的提交地址，弱形态也保留；方法未知不猜 GET/POST。
		if !strong && !weak && !looksLikeFullHTTPURL(rawURL) {
			return "", 0, "", false, true
		}
		conf = 62
		if strong {
			conf += 6
		}
		reason = "表单 action 目标（formAction），提交方法未在同上下文确定"
		return "location_reference", conf, reason, true, false
	case strings.HasPrefix(matchType, "location") || matchType == "window.open":
		// 跳转引用只认强特征/完整 URL：弱形态多为页面导航，保留会刷屏；
		// 误杀 location.href="/users/list" 类接口跳转，可接受。
		if !strong && !looksLikeFullHTTPURL(rawURL) {
			return "", 0, "", false, true
		}
		conf = 48
		if strong {
			conf += 6
		}
		reason = "页面跳转/位置引用（" + matchType + "），非直接网络请求"
		return "location_reference", conf, reason, true, false
	case matchType == "configObject":
		// baseURL 键的值已由 handlePair 限定为路径/URL 形状，非 /api 词段（如 /gw）也保留为低置信配置线索。
		if !strong && !weak && keyLow != "baseurl" && keyLow != "base_url" {
			return "", 0, "", false, true
		}
		conf = 56
		if keyLow != "" && (strings.Contains(keyLow, "api") || strings.Contains(keyLow, "endpoint")) {
			conf += 2
		}
		reason = "配置对象 URL 引用（低置信），缺少请求调用上下文"
		return "configured_url", conf, reason, true, false
	default: // stringLiteral
		// 裸字符串无强/弱信号丢弃；误杀单段端点（"/users"）与无特征路径，
		// 可接受：与普通文案/路由名不可区分。
		if !strong && !weak {
			return "", 0, "", false, true
		}
		reason = "裸字符串中的 API 风格路径引用（低置信），缺少请求调用上下文"
		if !strong {
			// 只有弱形态（多段路由/带查询串，如 /custom/i18n/ 目录式路径）：
			// 与真接口拉开置信差距，默认排序沉底，--hide-tentative 可隐藏。
			return "bare_url_reference", 44, reason, true, false
		}
		return "bare_url_reference", 52, reason, true, false
	}
}

func urlPathOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return u.Path
		}
		idx := strings.Index(s, "://")
		rest := s[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[slash:]
		}
		return "/"
	}
	if strings.HasPrefix(s, "//") {
		rest := s[2:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[slash:]
		}
		return "/"
	}
	return s
}

// hasStaticPrefix 判断路径是否位于静态资源目录下。误杀面：/static/、
// /assets/ 下挂的真数据接口；无 API 段/参数等救援信号时按资源丢弃，
// 因为这类目录下绝大多数引用确为静态文件。
func hasStaticPrefix(lowPath string) bool {
	for _, pre := range []string{"/static/", "/assets/", "/styles/", "/css/", "/js/", "/images/", "/img/", "/fonts/", "/dist/", "/node_modules/"} {
		if strings.HasPrefix(lowPath, pre) {
			return true
		}
	}
	return false
}

func pathSegments(p string) []string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			out = append(out, strings.ToLower(part))
		}
	}
	return out
}

// isPageRoutePath 识别前端页面路由。带接口/资源后缀的路径直接排除
// （/data/list.json 不是页面路由）；误杀面是与路由词同名的真接口
// （/admin/login POST），由请求调用/显式方法配置救援，裸引用仍丢弃。
func isPageRoutePath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	for _, ext := range []string{".js", ".css", ".png", ".svg", ".woff", ".woff2", ".json", ".php", ".aspx"} {
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return false
		}
	}
	segs := pathSegments(p)
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		if apiPathIndicators[seg] || versionSegRe.MatchString(seg) {
			return false
		}
	}
	// 单段 /login、/dashboard、/profile 等前端路由
	if len(segs) == 1 {
		return pageRouteWords[segs[0]]
	}
	// 多段路径：所有段均常见前端路由词或 `/app/...`、`/data/...`、`/opt/...`、`/workspace/...` 组合
	ui := 0
	for _, seg := range segs {
		if pageRouteWords[seg] {
			ui++
		}
	}
	if ui == len(segs) {
		return true
	}
	first := segs[0]
	switch first {
	case "app", "data", "opt", "workspace", "project":
		for _, seg := range segs[1:] {
			if pageRouteWords[seg] || seg == "project" || seg == "workspace" {
				return true
			}
		}
	}
	return false
}

func isSimpleRouteWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}

func isAPIishPath(rawURL, pth, keyHint string) bool {
	low := strings.ToLower(rawURL)
	if keyHint != "" && (strings.Contains(keyHint, "api") || strings.Contains(keyHint, "endpoint")) {
		return true
	}
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "//") {
		host := ""
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
		} else if strings.HasPrefix(low, "//") {
			rest := low[2:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				host = rest[:slash]
			} else {
				host = rest
			}
		}
		// api. 子域是强信号，含 api2./openapi./gateway. 等常见变体；
		// 只看首个 host 标签，避免 example.com/api-docs 类子串误判。
		label := host
		if i := strings.IndexByte(host, '.'); i >= 0 {
			label = host[:i]
		}
		if label == "api" || label == "openapi" || label == "gateway" ||
			strings.HasPrefix(label, "api-") || isAPINumberedLabel(label) ||
			strings.Contains(host, ".api.") {
			return true
		}
	}
	segs := pathSegments(pth)
	for _, seg := range segs {
		if apiPathIndicators[seg] || versionSegRe.MatchString(seg) {
			return true
		}
	}
	// 接口后缀（/data/list.json、/service/user.js）是强信号，
	// 但静态目录下的同名文件（/static/config.json）不算。
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(strings.ToLower(pth)), "."))
	if interfaceExtSet[ext] && !hasStaticPrefix(strings.ToLower(pth)) {
		return true
	}
	return false
}

// isAPINumberedLabel 识别 api2、api10 等编号 API 子域标签。
func isAPINumberedLabel(label string) bool {
	if len(label) <= 3 || !strings.HasPrefix(label, "api") {
		return false
	}
	for i := 3; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// isRouteShapePath 是弱信号：多段简单路由词（/users/list 与 users/list
// 同等对待，旧口径只认相对写法会误杀带前导斜杠的端点常量）。
// 排除 MIME 类型 application/json 等；页面路由的豁免不看弱信号。
func isRouteShapePath(pth string) bool {
	segs := pathSegments(pth)
	if len(segs) < 2 {
		return false
	}
	switch segs[0] {
	case "application", "text", "image", "audio", "video", "font", "multipart", "model", "message":
		return false
	// 文件系统路径不是端点（/etc/passwd 等由 server_path 规则覆盖）。
	case "etc", "usr", "var", "home", "root", "tmp", "proc", "sys", "dev":
		return false
	}
	for _, seg := range segs {
		if !isSimpleRouteWord(strings.ReplaceAll(seg, "_", "-")) {
			return false
		}
	}
	return true
}
