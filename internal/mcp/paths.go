package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// fileAttributeReparsePoint 对应 Windows FILE_ATTRIBUTE_REPARSE_POINT 属性位。
const fileAttributeReparsePoint uint32 = 0x00000400

// pathChecker 实现路径词法 L1–L5 规范化、白名单预判优先与逐级 reparse 检查。
type pathChecker struct {
	startCWD     string
	allowedRoots []string
	// excluded 自身受保护路径（DB/WAL/SHM/审计/锁/密钥，D-05）：
	// 等于或位于其内的目标一律拒绝；目录祖先目标靠 service 枚举过滤子项。
	excluded    []string
	lstatFn     func(string) (os.FileInfo, error)
	fileAttrsFn func(string) (uint32, error)
	longPathFn  func(string) (string, error)
	// identityFn 返回文件身份键（卷+文件索引）与硬链接数；可注入测试。
	identityFn  func(string) (string, uint32, error)
	finalPathFn func(string) (string, error)
}

// SetExcludedPaths 注入自扫描排除清单（规范化后保存，大小写不敏感比较）。
func (c *pathChecker) SetExcludedPaths(paths []string) {
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" {
			continue
		}
		norm, reason := lexicalNormalize(p, c.startCWD)
		if reason != "" {
			norm = filepath.Clean(p)
		}
		norm = upperDriveClean(norm)
		k := strings.ToLower(norm)
		if !seen[k] {
			seen[k] = true
			c.excluded = append(c.excluded, norm)
		}
	}
}

// isExcluded 判断 target 是否等于或位于被排除路径内（词法，大小写不敏感）。
func (c *pathChecker) isExcluded(target string) bool {
	for _, e := range c.excluded {
		if pathWithinRoot(e, target) {
			return true
		}
	}
	return false
}

// excludedIdentityHit 以文件身份比对被排除文件（硬链接/别名指向同一文件）。
func (c *pathChecker) excludedIdentityHit(target string) bool {
	if c.identityFn == nil || len(c.excluded) == 0 {
		return false
	}
	tid, _, err := c.identityFn(target)
	if err != nil || tid == "" {
		return false
	}
	for _, e := range c.excluded {
		eid, _, err := c.identityFn(e)
		if err == nil && eid != "" && eid == tid {
			return true
		}
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isDriveAbsForm(p2 string) bool {
	return len(p2) >= 3 && p2[1] == ':' && p2[2] == '\\' && isASCIILetter(p2[0])
}

func upperDriveClean(p string) string {
	p = filepath.Clean(p)
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z' {
		p = string(p[0]-('a'-'A')) + p[1:]
	}
	return p
}

// cleanWindowsPath 与宿主无关的 Windows 路径 Clean（盘符大写、. / .. 消解）。
func cleanWindowsPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	drive := ""
	if len(p) >= 2 && p[1] == ':' {
		drive = strings.ToUpper(p[:2])
		p = p[2:]
	}
	var segs []string
	for _, seg := range strings.Split(p, `\`) {
		switch seg {
		case "", ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, seg)
		}
	}
	return drive + `\` + strings.Join(segs, `\`)
}

var reservedDeviceBases = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"CONIN$": true, "CONOUT$": true,
	// 上标数字变体（Windows 同样按设备名处理）。
	"COM¹": true, "COM²": true, "COM³": true,
	"LPT¹": true, "LPT²": true, "LPT³": true,
}

// lexicalNormalize 纯字符串执行 L1–L5 词法规范化，绝不访问文件系统。
func lexicalNormalize(p string, startCWD string) (normLex string, reason string) {
	// L1：原始串非法字符与原始 UNC 初查。
	if p == "" {
		return "", "unsupported_path_form"
	}
	for _, r := range p {
		if r == '?' || r == '#' || r < 0x20 || r == 0x7f {
			return "", "unsupported_path_form"
		}
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") ||
		strings.HasPrefix(p, `\/`) || strings.HasPrefix(p, `/\`) {
		return "", "unsupported_path_form"
	}

	// L2：分隔符统一并再次拒绝双反斜杠前缀。
	p2 := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(p2, `\\`) {
		return "", "unsupported_path_form"
	}

	// L3：路径形态分类与盘符大写。
	isDriveAbs := isDriveAbsForm(p2)
	if !isDriveAbs {
		if len(p2) >= 2 && p2[1] == ':' {
			return "", "drive_relative"
		}
		if strings.HasPrefix(p2, `\`) {
			return "", "unsupported_path_form"
		}
	}

	// L4：组合基准与 Clean（Windows 形态与宿主无关，Linux 上逻辑可测）。
	var pAbs string
	if isDriveAbs {
		pAbs = cleanWindowsPath(p2)
	} else if isDriveAbsForm(strings.ReplaceAll(startCWD, "/", `\`)) {
		pAbs = cleanWindowsPath(strings.ReplaceAll(startCWD, "/", `\`) + `\` + p2)
	} else {
		pAbs = filepath.Join(startCWD, p2)
	}
	normLex = pAbs

	// L5：Clean 后真实非根分量词法安全检查。
	if len(normLex) < 3 || normLex[1] != ':' || !isASCIILetter(normLex[0]) || normLex[2] != '\\' {
		return "", "unsupported_path_form"
	}
	rest := strings.TrimLeft(normLex[2:], `\`)
	if rest != "" {
		for _, seg := range strings.Split(rest, `\`) {
			if seg == "" || seg == "." || seg == ".." {
				continue
			}
			// D-02：分量内冒号即 ADS 流名（盘符冒号已在卷名中，不在此处），一律拒绝；
			// *<>|" 为 NTFS 非法字符，同样拒绝。
			if strings.ContainsAny(seg, ":*<>|\"") {
				return "", "alternate_data_stream"
			}
			segUp := strings.ToUpper(seg)
			baseName := segUp
			// 保留名按首个 '.' 前 base 判定（CON.foo.txt 同样是设备名）。
			if idx := strings.Index(segUp, "."); idx >= 0 {
				baseName = segUp[:idx]
			}
			if reservedDeviceBases[baseName] {
				return "", "device_name"
			}
			if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
				return "", "trailing_dot_or_space"
			}
		}
	}
	return normLex, ""
}

// pathWithinRoot 纯词法判断 target 是否落在 root 内（含等于根本身）。
func pathWithinRoot(root, target string) bool {
	if strings.HasPrefix(root, "/") && strings.HasPrefix(target, "/") {
		r := filepath.Clean(root)
		t := filepath.Clean(target)
		return t == r || strings.HasPrefix(t, r+"/")
	}
	// Windows 形态词法包含（宿主无关）。
	if len(root) >= 2 && root[1] == ':' && len(target) >= 2 && target[1] == ':' {
		r := strings.ToLower(cleanWindowsPath(root))
		t := strings.ToLower(cleanWindowsPath(target))
		return t == r || strings.HasPrefix(t, r+`\`)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, `..\`) {
		return false
	}
	return strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(target))
}

// componentPathsFromRoot 返回从卷根到 clean 目标逐级拼接的路径序列（含卷根与末级目标）。
func componentPathsFromRoot(clean string) []string {
	vol := filepath.VolumeName(clean)
	if len(vol) != 2 || len(clean) < len(vol)+1 {
		return nil
	}
	rootPrefix := clean[:len(vol)+1]
	rest := strings.TrimLeft(clean[len(vol):], `\`)
	out := []string{rootPrefix}
	cur := rootPrefix
	if rest == "" {
		return out
	}
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" {
			continue
		}
		if cur == rootPrefix {
			cur = rootPrefix + seg
		} else {
			cur = cur + `\` + seg
		}
		out = append(out, cur)
	}
	return out
}

func checkAncestorsAttrsWith(clean string, attrsFn func(string) (uint32, error)) error {
	comps := componentPathsFromRoot(clean)
	if len(comps) == 0 {
		return fmt.Errorf("路径形态无效，无法逐级检查属性")
	}
	for _, comp := range comps {
		attrs, err := attrsFn(comp)
		if err != nil {
			return fmt.Errorf("读取路径属性失败")
		}
		if attrs&fileAttributeReparsePoint != 0 {
			return fmt.Errorf("路径包含 reparse point")
		}
	}
	return nil
}

// checkNoReparseAncestors 用默认属性函数检查 path 自身及卷根到 path 的每级祖先无 reparse 位。
func checkNoReparseAncestors(path string) error {
	clean := filepath.Clean(path)
	return checkAncestorsAttrsWith(clean, platformFileAttrs)
}

func newPathChecker(rawAllowedRoots []string, startCWD string) (*pathChecker, error) {
	if startCWD == "" || !filepath.IsAbs(startCWD) {
		abs, err := filepath.Abs(startCWD)
		if err != nil {
			return nil, fmt.Errorf("解析启动工作目录失败")
		}
		startCWD = abs
	}
	startCWD = upperDriveClean(startCWD)

	c := &pathChecker{
		startCWD:     startCWD,
		allowedRoots: make([]string, 0, len(rawAllowedRoots)),
		lstatFn:      os.Lstat,
		fileAttrsFn:  platformFileAttrs,
		longPathFn:   platformLongPath,
		identityFn:   platformFileIdentity,
		finalPathFn:  platformFinalPath,
	}

	seen := make(map[string]bool, len(rawAllowedRoots))
	for _, rawRoot := range rawAllowedRoots {
		if rawRoot == "" {
			return nil, fmt.Errorf("白名单根不能为空")
		}
		if runtime.GOOS != "windows" && filepath.IsAbs(rawRoot) && !isDriveAbsForm(strings.ReplaceAll(rawRoot, "/", `\`)) {
			// 非 Windows 仅供逻辑测试（RunMain 仍拒绝启动）：POSIX 根。
			cleanRoot := filepath.Clean(rawRoot)
			st, err := c.lstatFn(cleanRoot)
			if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("白名单根不存在或不是真实目录")
			}
			if !seen[cleanRoot] {
				seen[cleanRoot] = true
				c.allowedRoots = append(c.allowedRoots, cleanRoot)
			}
			continue
		}
		p2 := strings.ReplaceAll(rawRoot, "/", `\`)
		if !isDriveAbsForm(p2) {
			return nil, fmt.Errorf("白名单根必须是盘符绝对路径")
		}
		normRoot, reason := lexicalNormalize(rawRoot, c.startCWD)
		if reason != "" {
			return nil, fmt.Errorf("白名单根词法检查失败: %s", reason)
		}
		cleanRoot := filepath.Clean(normRoot)
		st, err := c.lstatFn(cleanRoot)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("白名单根不存在或不是真实目录")
		}
		attrs, err := c.fileAttrsFn(cleanRoot)
		if err != nil {
			return nil, fmt.Errorf("读取白名单根属性失败")
		}
		if attrs&fileAttributeReparsePoint != 0 {
			return nil, fmt.Errorf("白名单根本身不能是 reparse point，请传入真实物理目录")
		}
		longRoot, err := c.longPathFn(cleanRoot)
		if err != nil {
			return nil, fmt.Errorf("展开白名单根长路径失败")
		}
		longRoot = upperDriveClean(longRoot)
		if err := checkAncestorsAttrsWith(longRoot, c.fileAttrsFn); err != nil {
			return nil, fmt.Errorf("白名单根祖先包含 reparse point 或属性不可读: %w", err)
		}
		key := strings.ToLower(longRoot)
		if !seen[key] {
			seen[key] = true
			c.allowedRoots = append(c.allowedRoots, longRoot)
		}
	}
	return c, nil
}

func (c *pathChecker) withinAnyRoot(p string) bool {
	for _, root := range c.allowedRoots {
		if pathWithinRoot(root, p) {
			return true
		}
	}
	return false
}

// pathForbiddenErr details 附当前允许根与配置方法：白名单是用户为 Agent
// 配置的扫描范围，回显它不泄露白名单外路径是否存在（存在/不存在仍逐字节
// 一致），但能让 Agent 不再盲猜。未配置任何根时 allowed_roots 为 []。
func (c *pathChecker) pathForbiddenErr(index int, reason string, cause error) *toolError {
	roots := append([]string{}, c.allowedRoots...)
	return newToolError("PATH_FORBIDDEN", map[string]any{
		"path_index":    index,
		"reason":        reason,
		"allowed_roots": roots,
		"how_to_enable": "在 MCP 客户端配置 args 中添加 --allow-read-root <盘符绝对路径的真实目录>（可重复），或设置环境变量 CORMORANT_ALLOW_READ_ROOTS（多个目录以系统路径分隔符分隔），重启 MCP 后 paths 须落在 allowed_roots 内；纯内联 inputs 不需要白名单",
	}, cause)
}

func inputNotFoundErr(index int, cause error) *toolError {
	return newToolError("INPUT_NOT_FOUND", map[string]any{
		"path_index": index,
	}, cause)
}

// CheckPaths 严格按 L1–L5 → 白名单预判（零触盘）→ 逐级属性检查 → 长名展开复核顺序检查输入路径。
func (c *pathChecker) CheckPaths(paths []string) ([]string, *toolError) {
	cleanPaths := make([]string, 0, len(paths))
	for i, p := range paths {
		if runtime.GOOS != "windows" && !isDriveAbsForm(strings.ReplaceAll(p, "/", `\`)) {
			clean, te := c.checkPOSIXPath(i, p)
			if te != nil {
				return nil, te
			}
			cleanPaths = append(cleanPaths, clean)
			continue
		}
		// 步骤 1：纯词法规范化（不触盘）。
		normLex, reason := lexicalNormalize(p, c.startCWD)
		if reason != "" {
			return nil, c.pathForbiddenErr(i, reason, nil)
		}
		// 步骤 2：纯词法白名单预判（不触盘）+ 自身受保护路径拒绝（D-05）。
		if !c.withinAnyRoot(normLex) {
			return nil, c.pathForbiddenErr(i, "outside_allowed_roots", nil)
		}
		if c.isExcluded(normLex) {
			return nil, c.pathForbiddenErr(i, "self_protected_path", nil)
		}

		// 步骤 3：从卷根到目标逐级 Lstat 与属性检查。
		comps := componentPathsFromRoot(normLex)
		if len(comps) == 0 {
			return nil, c.pathForbiddenErr(i, "unsupported_path_form", nil)
		}
		for j, comp := range comps {
			st, err := c.lstatFn(comp)
			if err != nil {
				return nil, inputNotFoundErr(i, err)
			}
			attrs, err := c.fileAttrsFn(comp)
			if err != nil {
				return nil, inputNotFoundErr(i, err)
			}
			if attrs&fileAttributeReparsePoint != 0 {
				return nil, c.pathForbiddenErr(i, "reparse_point", nil)
			}
			if j < len(comps)-1 {
				if !st.IsDir() {
					return nil, inputNotFoundErr(i, nil)
				}
			} else if !st.IsDir() && !st.Mode().IsRegular() {
				return nil, inputNotFoundErr(i, nil)
			}
		}

		// 步骤 4：长名展开与二次白名单包含复核。
		longAbs, err := c.longPathFn(normLex)
		if err != nil {
			return nil, c.pathForbiddenErr(i, "unsupported_path_form", err)
		}
		longAbs = upperDriveClean(longAbs)
		if !c.withinAnyRoot(longAbs) {
			return nil, c.pathForbiddenErr(i, "outside_allowed_roots", nil)
		}
		if c.isExcluded(longAbs) {
			return nil, c.pathForbiddenErr(i, "self_protected_path", nil)
		}
		// 句柄最终路径复核（subst/8.3/别名展开后二次包含，D-01/D-02）：
		// Windows 以 GetFinalPathNameByHandle 为准；非 Windows 桩返回原路径。
		if c.finalPathFn != nil {
			if finalAbs, ferr := c.finalPathFn(longAbs); ferr == nil && finalAbs != "" {
				finalAbs = upperDriveClean(finalAbs)
				if !c.withinAnyRoot(finalAbs) {
					return nil, c.pathForbiddenErr(i, "outside_allowed_roots", nil)
				}
				if c.isExcluded(finalAbs) {
					return nil, c.pathForbiddenErr(i, "self_protected_path", nil)
				}
				longAbs = finalAbs
			}
		}
		// 硬链接与自身文件身份比对（末级为普通文件时）。
		if st, serr := c.lstatFn(longAbs); serr == nil && st.Mode().IsRegular() {
			if c.excludedIdentityHit(longAbs) {
				return nil, c.pathForbiddenErr(i, "self_protected_path", nil)
			}
			if c.identityFn != nil {
				if _, nlink, ierr := c.identityFn(longAbs); ierr == nil && nlink > 1 {
					return nil, c.pathForbiddenErr(i, "hard_link", nil)
				}
			}
		}
		cleanPaths = append(cleanPaths, longAbs)
	}
	return cleanPaths, nil
}

// RecheckFinalPaths 紧邻 StartScan 前复查：覆盖全部祖先组件（D-01，不再只查末级），
// 并重做长名/最终路径包含、自身排除与硬链接检查，缩小 TOCTOU 窗口。
// 残余窗口：复查后到扫描器按名打开之间仍有竞态（句柄绑定需 input 层配合，
// 见报告残余）；目录子项由 service 枚举时逐个过排除/硬链接逻辑。
func (c *pathChecker) RecheckFinalPaths(cleanPaths []string) *toolError {
	for i, p := range cleanPaths {
		if runtime.GOOS != "windows" && strings.HasPrefix(p, "/") {
			if _, te := c.checkPOSIXPath(i, p); te != nil {
				return te
			}
			continue
		}
		if !c.withinAnyRoot(p) {
			return c.pathForbiddenErr(i, "outside_allowed_roots", nil)
		}
		if c.isExcluded(p) {
			return c.pathForbiddenErr(i, "self_protected_path", nil)
		}
		comps := componentPathsFromRoot(p)
		if len(comps) == 0 {
			return c.pathForbiddenErr(i, "unsupported_path_form", nil)
		}
		for j, comp := range comps {
			st, err := c.lstatFn(comp)
			if err != nil {
				return inputNotFoundErr(i, err)
			}
			attrs, err := c.fileAttrsFn(comp)
			if err != nil {
				return inputNotFoundErr(i, err)
			}
			if attrs&fileAttributeReparsePoint != 0 {
				return c.pathForbiddenErr(i, "reparse_point", nil)
			}
			if j < len(comps)-1 {
				if !st.IsDir() {
					return inputNotFoundErr(i, nil)
				}
			} else if !st.IsDir() && !st.Mode().IsRegular() {
				return inputNotFoundErr(i, nil)
			}
		}
		if c.finalPathFn != nil {
			if finalAbs, ferr := c.finalPathFn(p); ferr == nil && finalAbs != "" {
				finalAbs = upperDriveClean(finalAbs)
				if !c.withinAnyRoot(finalAbs) {
					return c.pathForbiddenErr(i, "outside_allowed_roots", nil)
				}
				if c.isExcluded(finalAbs) {
					return c.pathForbiddenErr(i, "self_protected_path", nil)
				}
			}
		}
		if st, serr := c.lstatFn(p); serr == nil && st.Mode().IsRegular() {
			if c.excludedIdentityHit(p) {
				return c.pathForbiddenErr(i, "self_protected_path", nil)
			}
			if c.identityFn != nil {
				if _, nlink, ierr := c.identityFn(p); ierr == nil && nlink > 1 {
					return c.pathForbiddenErr(i, "hard_link", nil)
				}
			}
		}
	}
	return nil
}

// checkPOSIXPath 非 Windows 逻辑测试路径（生产 Windows 不走此分支）。
func (c *pathChecker) checkPOSIXPath(i int, p string) (string, *toolError) {
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(c.startCWD, p)
	}
	clean := filepath.Clean(abs)
	if !c.withinAnyRoot(clean) {
		return "", c.pathForbiddenErr(i, "outside_allowed_roots", nil)
	}
	if c.isExcluded(clean) {
		return "", c.pathForbiddenErr(i, "self_protected_path", nil)
	}
	// 与 Windows 分支逐级检查对齐：白名单根以下每一级分量都不得是
	// symlink，否则中间目录链接可把词法在根内的路径实际指向根外。
	matchRoot := ""
	for _, root := range c.allowedRoots {
		if pathWithinRoot(root, clean) && len(root) > len(matchRoot) {
			matchRoot = root
		}
	}
	if matchRoot != "" {
		root := matchRoot
		rel, rerr := filepath.Rel(root, clean)
		if rerr == nil {
			cur := root
			parts := []string{}
			if rel != "." {
				parts = strings.Split(rel, string(filepath.Separator))
			}
			for _, part := range append([]string{""}, parts...) {
				if part != "" {
					cur = filepath.Join(cur, part)
				}
				cst, cerr := c.lstatFn(cur)
				if cerr != nil {
					return "", inputNotFoundErr(i, cerr)
				}
				if cst.Mode()&os.ModeSymlink != 0 {
					return "", c.pathForbiddenErr(i, "reparse_point", nil)
				}
			}
		}
	}
	st, err := c.lstatFn(clean)
	if err != nil {
		return "", inputNotFoundErr(i, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "", c.pathForbiddenErr(i, "reparse_point", nil)
	}
	if !st.IsDir() && !st.Mode().IsRegular() {
		return "", inputNotFoundErr(i, nil)
	}
	if st.Mode().IsRegular() {
		if c.excludedIdentityHit(clean) {
			return "", c.pathForbiddenErr(i, "self_protected_path", nil)
		}
		if c.identityFn != nil {
			if _, nlink, ierr := c.identityFn(clean); ierr == nil && nlink > 1 {
				return "", c.pathForbiddenErr(i, "hard_link", nil)
			}
		}
	}
	return clean, nil
}
