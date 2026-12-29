package jsanalyzer

import "strings"

// 本文件处理请求库的绑定识别（A-M22）：import/require 的 axios/fetch 包、
// 赋值别名（const f = fetch）、解构（const {get} = axios）、括号/可选链
// callee 归一化（axios["get"]、axios?.get、window.fetch）与对象条目展开
// （spread/简写/计算键）。

const axiosDefaultBaseSentinel = "\x00axios-defaults"

func isFetchPackage(src string) bool {
	switch src {
	case "node-fetch", "cross-fetch", "whatwg-fetch", "isomorphic-fetch", "undici":
		return true
	}
	return false
}

// importBinding 描述一条 import 本地绑定：local 名、导入名（default/*/具名）、来源包。
type importBinding struct {
	local, imported, source string
}

func importBindings(imp *astNode) []importBinding {
	if imp == nil || !imp.valid() || imp.typ() != "import_statement" {
		return nil
	}
	src := ""
	if s := imp.childByField("source"); s != nil {
		src = s.decodedString()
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
	var out []importBinding
	for _, c := range clause.namedChildren() {
		switch c.typ() {
		case "identifier":
			out = append(out, importBinding{local: c.text(), imported: "default", source: src})
		case "namespace_import":
			for _, nc := range c.namedChildren() {
				if nc.typ() == "identifier" {
					out = append(out, importBinding{local: nc.text(), imported: "*", source: src})
					break
				}
			}
		case "named_imports":
			for _, spec := range c.namedChildren() {
				if spec.typ() != "import_specifier" {
					continue
				}
				name := ""
				if nm := spec.childByField("name"); nm != nil {
					name = nm.text()
				}
				local := name
				if al := spec.childByField("alias"); al != nil {
					local = al.text()
				}
				if local != "" {
					out = append(out, importBinding{local: local, imported: name, source: src})
				}
			}
		}
	}
	return out
}

// bindImportBindings 按来源包绑定 import：axios/fetch 包的默认/命名导入
// 识别为请求库，其余本地绑定遮蔽全局同名。
func (a *analyzer) bindImportBindings(imp *astNode, env *scope) {
	for _, b := range importBindings(imp) {
		env.declareLocal(b.local)
		switch {
		case b.source == "axios" && (b.imported == "default" || b.imported == "*"):
			env.bindAxiosInstance(b.local, axiosDefaultBaseSentinel)
		case b.source == "axios" && (isAxiosVerb(strings.ToLower(b.imported)) || b.imported == "request"):
			env.bindVerbFn(b.local, strings.ToLower(b.imported), axiosDefaultBaseSentinel)
		case isFetchPackage(b.source) && (b.imported == "default" || b.imported == "fetch"):
			env.bindFetchFn(b.local)
		default:
			env.block(b.local)
		}
	}
}

// knownImportLocals 返回 import 中已被识别为请求库的本地名（fallback 遮蔽表排除用）。
func knownImportLocals(imp *astNode) map[string]bool {
	out := map[string]bool{}
	for _, b := range importBindings(imp) {
		if (b.source == "axios") || (isFetchPackage(b.source) && (b.imported == "default" || b.imported == "fetch")) {
			out[b.local] = true
		}
	}
	return out
}

// normalizeCalleeAST 把 callee 表达式归一化为点分名：
// window.fetch / axios["get"] / axios?.get / (fetch) -> 对应点分字符串。
// 无法静态归一化（调用链、计算成员等）返回 ""。
func normalizeCalleeAST(n *astNode) string {
	if n == nil || !n.valid() {
		return ""
	}
	switch n.typ() {
	case "identifier", "property_identifier":
		return strings.TrimSpace(n.text())
	case "parenthesized_expression":
		if c := n.namedChild(0); c != nil {
			return normalizeCalleeAST(c)
		}
	case "member_expression":
		obj := normalizeCalleeAST(n.childByField("object"))
		prop := n.childByField("property")
		if obj == "" || prop == nil {
			return ""
		}
		return obj + "." + strings.TrimSpace(prop.text())
	case "subscript_expression":
		obj := normalizeCalleeAST(n.childByField("object"))
		idx := n.childByField("index")
		if obj == "" || idx == nil || !isStringLikeType(idx.typ()) {
			return ""
		}
		return obj + "." + idx.decodedString()
	}
	return ""
}

func stripGlobalPrefix(callee string) string {
	for _, pre := range []string{"window.", "globalThis.", "self."} {
		if strings.HasPrefix(callee, pre) {
			return strings.TrimPrefix(callee, pre)
		}
	}
	return callee
}

// requireSource 若表达式为 require('pkg') 返回包名。
func requireSource(n *astNode) string {
	if n == nil || n.typ() != "call_expression" {
		return ""
	}
	fn := n.childByField("function")
	if fn == nil || strings.TrimSpace(fn.text()) != "require" {
		return ""
	}
	args := n.childByField("arguments")
	if args == nil {
		return ""
	}
	first := args.namedChild(0)
	if first == nil || !isStringLikeType(first.typ()) {
		return ""
	}
	return first.decodedString()
}

// resolveAxiosBase 把 sentinel 解析为当前默认 base。
func (a *analyzer) resolveAxiosBase(base string) string {
	if base == axiosDefaultBaseSentinel {
		return a.defaultAxiosBase
	}
	return base
}

// bindAliasFromValue 识别赋值/声明右值为已知请求库形态并绑定别名：
// fetch/window.fetch、axios、axios.<verb>、实例.<verb>、require('axios') 等。
// 返回是否已绑定。
func (a *analyzer) bindAliasFromValue(name string, val *astNode, env *scope) bool {
	return a.bindAliasFromValueTo(name, val, env, env)
}

func (a *analyzer) bindAliasFromValueTo(name string, val *astNode, env, dest *scope) bool {
	if val == nil || name == "" {
		return false
	}
	if src := requireSource(val); src != "" {
		switch {
		case src == "axios":
			dest.bindAxiosInstance(name, axiosDefaultBaseSentinel)
			return true
		case isFetchPackage(src):
			dest.bindFetchFn(name)
			return true
		}
		return false
	}
	callee := normalizeCalleeAST(val)
	if callee == "" {
		return false
	}
	effective := stripGlobalPrefix(callee)
	explicitGlobal := effective != callee
	switch {
	case effective == "fetch" && (explicitGlobal || !a.callShadowed(env, "fetch", val.startByte())):
		dest.bindFetchFn(name)
		return true
	case effective == "axios" && (explicitGlobal || !a.callShadowed(env, "axios", val.startByte())):
		dest.bindAxiosInstance(name, axiosDefaultBaseSentinel)
		return true
	case effective == "axios.default" && !a.callShadowed(env, "axios", val.startByte()):
		dest.bindAxiosInstance(name, axiosDefaultBaseSentinel)
		return true
	}
	receiver, prop := splitCallee(effective)
	propLow := strings.ToLower(prop)
	if receiver != "" && (isAxiosVerb(propLow) || propLow == "request") {
		if receiver == "axios" && (explicitGlobal || !a.callShadowed(env, "axios", val.startByte())) {
			dest.bindVerbFn(name, propLow, axiosDefaultBaseSentinel)
			return true
		}
		if base, ok := env.lookupAxiosBase(receiver); ok {
			dest.bindVerbFn(name, propLow, base)
			return true
		}
	}
	if receiver == "" && env.lookupFetchFn(prop) {
		dest.bindFetchFn(name)
		return true
	}
	if receiver == "" {
		if verb, base, ok := env.lookupVerbFn(prop); ok {
			dest.bindVerbFn(name, verb, base)
			return true
		}
	}
	return false
}

// bindDestructuredFromValue 处理 const {get, post: p} = axios / require('axios') / 实例。
func (a *analyzer) bindDestructuredFromValue(pattern, val *astNode, env *scope) bool {
	if pattern == nil || pattern.typ() != "object_pattern" || val == nil {
		return false
	}
	base := ""
	isAxiosSrc := false
	if src := requireSource(val); src == "axios" {
		base, isAxiosSrc = axiosDefaultBaseSentinel, true
	} else if callee := normalizeCalleeAST(val); callee != "" {
		effective := stripGlobalPrefix(callee)
		if effective == "axios" && !a.callShadowed(env, "axios", val.startByte()) {
			base, isAxiosSrc = axiosDefaultBaseSentinel, true
		} else if b, ok := env.lookupAxiosBase(effective); ok {
			base, isAxiosSrc = b, true
		}
	}
	if !isAxiosSrc {
		return false
	}
	bound := false
	for _, c := range pattern.namedChildren() {
		var key, local string
		switch c.typ() {
		case "shorthand_property_identifier_pattern":
			key, local = c.text(), c.text()
		case "pair_pattern", "pair":
			key = keyName(c.childByField("key"))
			if v := c.childByField("value"); v != nil {
				if v.typ() == "identifier" {
					local = v.text()
				} else if v.typ() == "assignment_pattern" {
					if l := v.childByField("left"); l != nil {
						local = l.text()
					}
				}
			}
		case "object_assignment_pattern":
			if l := c.childByField("left"); l != nil {
				key, local = l.text(), l.text()
			}
		}
		keyLow := strings.ToLower(key)
		if local != "" && (isAxiosVerb(keyLow) || keyLow == "request") {
			env.declareLocal(local)
			env.bindVerbFn(local, keyLow, base)
			bound = true
		}
	}
	return bound
}

// objectEntry 是对象字面量的一条条目（pair/简写/spread）。
type objectEntry struct {
	key    string
	val    *astNode // pair 值或简写标识符节点
	spread *astNode // spread 的源表达式（key/val 为空时有效）
}

func objectEntries(obj *astNode) []objectEntry {
	if obj == nil || !obj.valid() || obj.typ() != "object" {
		return nil
	}
	var out []objectEntry
	for _, c := range obj.namedChildren() {
		switch c.typ() {
		case "pair":
			out = append(out, objectEntry{
				key: keyName(c.childByField("key")),
				val: c.childByField("value"),
			})
		case "shorthand_property_identifier":
			out = append(out, objectEntry{key: c.text(), val: c})
		case "spread_element":
			if src := c.namedChild(0); src != nil {
				out = append(out, objectEntry{spread: src})
			}
		}
	}
	return out
}
