//go:build windows

package mcp

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	aclAceFlagOI         uint8 = 0x01
	aclAceFlagCI         uint8 = 0x02
	aclAceFlagNP         uint8 = 0x04
	aclAceFlagIO         uint8 = 0x08
	aclAceFlagID         uint8 = 0x10
	aclCustomDirFlagMask       = aclAceFlagOI | aclAceFlagCI | aclAceFlagNP | aclAceFlagID
)

func platformFileAttrs(path string) (uint32, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0xFFFFFFFF, err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return 0xFFFFFFFF, err
	}
	return uint32(attrs), nil
}

func platformLongPath(path string) (string, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	size := uint32(len(path)) + 64
	for i := 0; i < 8; i++ {
		buf := make([]uint16, size)
		n, err := windows.GetLongPathName(p16, &buf[0], size)
		if err != nil {
			return "", err
		}
		if n > 0 && n < size {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if n >= size {
			size = n + 1
		} else {
			size *= 2
		}
	}
	return "", errors.New("展开长路径名失败")
}

func aclCurrentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return "", errors.New("读取当前用户 SID 失败")
	}
	return u.User.Sid.String(), nil
}

// isAllowedOwnerSID 纯函数判定 Owner SID 是否属于允许集合（当前用户、SYSTEM）。
// D-24：不再放行 Administrators——组任一成员可凭 Owner 权限改 DACL，
// 与 ACE 精确集保护强度不一致。
func isAllowedOwnerSID(ownerSID, curSID string) bool {
	if ownerSID == "" {
		return false
	}
	if ownerSID == "S-1-5-18" {
		return true
	}
	return curSID != "" && ownerSID == curSID
}

// aclExpectedACECount 当前用户为 SYSTEM 时模板退化为单 ACE（D-24）。
func aclExpectedACECount(curSID string) int {
	if curSID == "S-1-5-18" {
		return 1
	}
	return 2
}

func aclProtectedSDDL(curSID string, dir bool) string {
	flags := ""
	if dir {
		flags = "OICI"
	}
	if curSID == "S-1-5-18" {
		return "D:P(A;" + flags + ";FA;;;SY)"
	}
	return "D:P(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;" + curSID + ")"
}

func aclSetProtectedDACL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return errors.New("构造安全描述符失败")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("读取模板 DACL 失败")
	}
	// D-18：以句柄设置 DACL——先以 OPEN_REPARSE_POINT 打开并校验非 reparse、
	// 最终路径与目标一致，再 SetSecurityInfo，避免换名竞态改写他人文件 DACL。
	h, err := aclOpenHandleNoReparse(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		return errors.New("设置 DACL 失败")
	}
	return nil
}

// aclOpenHandleNoReparse 打开文件/目录句柄并校验非 reparse point。
func aclOpenHandleNoReparse(path string) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p16,
		windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return windows.InvalidHandle, errors.New("打开目标句柄失败")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, errors.New("读取句柄文件信息失败")
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, errors.New("目标包含 reparse point")
	}
	return h, nil
}

// aclCheckAncestorsDangerous 检查祖先目录是否存在 Everyone/Authenticated Users
// 的写/删 ACE（D-17：父级删除子项权限可绕过子目录 DACL 做替换）。
// 判定细节见 ancestorACEDangerous：IO 继承型 ACE 与卷根 AU 纯 AppendData
// 是系统默认 ACE，不拦（否则默认库目录在 C: 盘永远起不来，2026-12-28 实测）。
func aclCheckAncestorsDangerous(path string) error {
	comps := componentPathsFromRoot(path)
	for i, comp := range comps[:max(0, len(comps)-1)] {
		_, _, _, aces, err := aclReadAndParse(comp)
		if err != nil {
			continue // 祖先不可读时不阻断（盘根等），危险 ACE 检出才拒绝
		}
		for _, a := range aces {
			if ancestorACEDangerous(i == 0, a.sid, a.flags, a.mask) {
				return errors.New("祖先目录存在 Everyone/Authenticated Users 写删权限")
			}
		}
	}
	return nil
}

// aclSDDLFlags 解析 SDDL 两段式继承/传播标志短码为 AceFlags 位掩码。
func aclSDDLFlags(s string) (uint8, error) {
	if len(s)%2 != 0 {
		return 0, errors.New("SDDL 标志长度异常")
	}
	var out uint8
	for i := 0; i < len(s); i += 2 {
		switch s[i : i+2] {
		case "OI":
			out |= aclAceFlagOI
		case "CI":
			out |= aclAceFlagCI
		case "NP":
			out |= aclAceFlagNP
		case "IO":
			out |= aclAceFlagIO
		case "ID":
			out |= aclAceFlagID
		default:
			return 0, errors.New("未知 SDDL 标志短码")
		}
	}
	return out, nil
}

// aclSDDLDACLFragments 提取 SDDL 中 D: 段的顶层 (...) ACE 片段，并确认无遗漏文本。
func aclSDDLDACLFragments(sd *windows.SECURITY_DESCRIPTOR) ([]string, error) {
	if sd == nil {
		return nil, errors.New("安全描述符为空")
	}
	s := sd.String()
	if s == "" {
		return nil, errors.New("安全描述符 SDDL 为空")
	}
	idx := strings.Index(s, "D:")
	if idx < 0 {
		return nil, errors.New("SDDL 不含 DACL 段")
	}
	rest := s[idx+2:]
	if sIdx := strings.Index(rest, "S:"); sIdx >= 0 {
		rest = rest[:sIdx]
	}
	// 括号前允许出现标准 DACL 控制短码（如 AI/AR/P），括号外其余位置不允许残留未解析文本。
	firstParen := strings.IndexByte(rest, '(')
	if firstParen < 0 {
		return nil, errors.New("SDDL DACL 不含括号片段")
	}
	switch strings.TrimSpace(rest[:firstParen]) {
	case "", "P", "AI", "AR", "PAI", "PAR":
	default:
		return nil, errors.New("SDDL DACL 头部标志异常")
	}
	var frags []string
	depth := 0
	start := -1
	var outside strings.Builder
	for i := firstParen; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("SDDL 括号不匹配")
			}
			if depth == 0 {
				frags = append(frags, rest[start+1:i])
				start = -1
			}
		default:
			if depth == 0 {
				outside.WriteByte(rest[i])
			}
		}
	}
	if depth != 0 || start != -1 || strings.TrimSpace(outside.String()) != "" {
		return nil, errors.New("SDDL DACL 片段解析不完整")
	}
	return frags, nil
}

type aclAllowEntry struct {
	sid   string
	flags uint8
	mask  uint32
}

// aclReadAndParse 读取 Owner/DACL/Control 并做内核 ACE 与 SDDL 片段交叉核对。
// 只读操作，绝不修改目标对象的 DACL 或 Owner。
func aclReadAndParse(path string) (ownerSID string, control uint32, dacl *windows.ACL, aces []aclAllowEntry, err error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return "", 0, nil, nil, errors.New("读取安全描述符失败")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", 0, nil, nil, errors.New("读取 Owner 失败")
	}
	if owner != nil {
		ownerSID = owner.String()
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return "", 0, nil, nil, errors.New("读取 DACL 控制位失败")
	}
	control = uint32(ctrl)
	dacl, _, err = sd.DACL()
	if err != nil {
		return "", 0, nil, nil, errors.New("读取 DACL 失败")
	}
	if dacl == nil {
		return ownerSID, control, nil, nil, nil
	}
	aceCount := int(dacl.AceCount)
	frags, err := aclSDDLDACLFragments(sd)
	if err != nil {
		return "", 0, nil, nil, err
	}
	if len(frags) != aceCount {
		return "", 0, nil, nil, errors.New("SDDL ACE 片段数与内核 AceCount 不一致")
	}
	aces = make([]aclAllowEntry, 0, aceCount)
	for i := 0; i < aceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil || ace == nil {
			return "", 0, nil, nil, errors.New("读取 ACE 失败")
		}
		// 非普通 Allow ACE（Deny、对象 OA/OD、Callback 等）一律直接拒绝。
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return "", 0, nil, nil, fmt.Errorf("拒绝非 Allow 类型的 ACE: %d", ace.Header.AceType)
		}
		parts := strings.Split(frags[i], ";")
		if len(parts) != 6 {
			return "", 0, nil, nil, errors.New("ACE 字段数异常")
		}
		if parts[0] != "A" || parts[3] != "" || parts[4] != "" {
			return "", 0, nil, nil, errors.New("ACE 类型或对象 GUID 字段异常")
		}
		sddlFlags, err := aclSDDLFlags(parts[1])
		if err != nil || sddlFlags != ace.Header.AceFlags {
			return "", 0, nil, nil, errors.New("SDDL 标志与内核 AceFlags 不一致")
		}
		sid, err := windows.StringToSid(parts[5])
		if err != nil || sid == nil {
			return "", 0, nil, nil, errors.New("解析 ACE SID 失败")
		}
		aces = append(aces, aclAllowEntry{
			sid:   sid.String(),
			flags: ace.Header.AceFlags,
			mask:  uint32(ace.Mask),
		})
	}
	return ownerSID, control, dacl, aces, nil
}

func aclTemplateMask(sddl string) (uint32, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return 0, errors.New("模板 DACL 结构异常")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil || ace == nil {
		return 0, errors.New("读取模板 ACE 失败")
	}
	runtime.KeepAlive(sd)
	return uint32(ace.Mask), nil
}

// aclCheckExactTwoSIDs 校验精确两条 Allow 且 SID 恰好为 SYSTEM 与当前用户各一次。
func aclCheckExactTwoSIDs(aces []aclAllowEntry, curSID string) bool {
	if curSID == "" || len(aces) != aclExpectedACECount(curSID) {
		return false
	}
	counts := map[string]int{}
	for _, a := range aces {
		counts[a.sid]++
	}
	if curSID == "S-1-5-18" {
		return len(counts) == 1 && counts["S-1-5-18"] == 1
	}
	return len(counts) == 2 && counts["S-1-5-18"] == 1 && counts[curSID] == 1
}

func applyProtectedDirDACL(path string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return errors.New("目录不存在或不是普通目录")
	}
	if err := checkNoReparseAncestors(path); err != nil {
		return err
	}
	curSID, err := aclCurrentUserSID()
	if err != nil {
		return err
	}
	sddl := aclProtectedSDDL(curSID, true)
	if err := aclSetProtectedDACL(path, sddl); err != nil {
		return err
	}
	return checkProtectedDirDACL(path)
}

func validateProtectedDirACL(ownerSID string, control uint32, dacl *windows.ACL, aces []aclAllowEntry, curSID string) error {
	if control&uint32(windows.SE_DACL_PRESENT) == 0 || control&uint32(windows.SE_DACL_PROTECTED) == 0 {
		return errors.New("目录 DACL 未受保护")
	}
	if dacl == nil || int(dacl.AceCount) != aclExpectedACECount(curSID) || len(aces) != aclExpectedACECount(curSID) || !isAllowedOwnerSID(ownerSID, curSID) {
		return errors.New("目录 Owner 或 DACL 数量不合规")
	}
	faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	for _, a := range aces {
		if a.flags != (aclAceFlagOI|aclAceFlagCI) || a.mask != faMask {
			return errors.New("目录 ACE 标志或权限掩码不合规")
		}
	}
	if !aclCheckExactTwoSIDs(aces, curSID) {
		return errors.New("目录 ACE SID 集合不合规")
	}
	return nil
}

func checkProtectedDirDACL(path string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return errors.New("目录不存在或不是普通目录")
	}
	if err := checkNoReparseAncestors(path); err != nil {
		return err
	}
	curSID, err := aclCurrentUserSID()
	if err != nil {
		return err
	}
	ownerSID, control, dacl, aces, err := aclReadAndParse(path)
	if err != nil {
		return err
	}
	return validateProtectedDirACL(ownerSID, control, dacl, aces, curSID)
}

func applyProtectedFileDACL(path string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("目标不是普通文件")
	}
	if attrs, aerr := platformFileAttrs(path); aerr != nil || attrs&fileAttributeReparsePoint != 0 {
		return errors.New("目标包含 reparse point 或属性不可读")
	}
	curSID, err := aclCurrentUserSID()
	if err != nil {
		return err
	}
	sddl := aclProtectedSDDL(curSID, false)
	if err := aclSetProtectedDACL(path, sddl); err != nil {
		return err
	}
	return checkProtectedFileDACL(path)
}

func validateProtectedFileACL(ownerSID string, control uint32, dacl *windows.ACL, aces []aclAllowEntry, curSID string) error {
	if control&uint32(windows.SE_DACL_PRESENT) == 0 || control&uint32(windows.SE_DACL_PROTECTED) == 0 {
		return errors.New("文件 DACL 未受保护")
	}
	if dacl == nil || int(dacl.AceCount) != aclExpectedACECount(curSID) || len(aces) != aclExpectedACECount(curSID) || !isAllowedOwnerSID(ownerSID, curSID) {
		return errors.New("文件 Owner 或 DACL 数量不合规")
	}
	faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	for _, a := range aces {
		if a.flags != 0 || a.mask != faMask {
			return errors.New("文件 ACE 标志或权限掩码不合规")
		}
	}
	if !aclCheckExactTwoSIDs(aces, curSID) {
		return errors.New("文件 ACE SID 集合不合规")
	}
	return nil
}

// checkProtectedFileDACL 只读完整校验文件 DACL/Owner/ACE，绝不修改文件。
func checkProtectedFileDACL(path string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("目标不是普通文件")
	}
	attrs, err := platformFileAttrs(path)
	if err != nil || attrs&fileAttributeReparsePoint != 0 {
		return errors.New("目标包含 reparse point 或属性不可读")
	}
	curSID, err := aclCurrentUserSID()
	if err != nil {
		return err
	}
	ownerSID, control, dacl, aces, err := aclReadAndParse(path)
	if err != nil {
		return err
	}
	return validateProtectedFileACL(ownerSID, control, dacl, aces, curSID)
}

func validateCustomDirACL(ownerSID string, control uint32, dacl *windows.ACL, aces []aclAllowEntry, curSID string) error {
	// D-17：要求 protected（防父级继承漂移）、mask 精确为 FullAccess、
	// 且当前用户 ACE 必须存在（只读 ACE 不再蒙混通过）。
	if control&uint32(windows.SE_DACL_PRESENT) == 0 ||
		control&uint32(windows.SE_DACL_PROTECTED) == 0 ||
		dacl == nil || dacl.AceCount == 0 || len(aces) == 0 {
		return errors.New("自定义目录 DACL 缺失、为空或未受保护")
	}
	// 自定义目录放宽到当前用户+SYSTEM+Administrators（默认库目录仍
	// 精确两 SID 不变）。注意防护降档：Administrators 组成员可读库中
	// 明文密钥，--db 自定义目录前须知情。
	if !isAllowedOwnerSID(ownerSID, curSID) && ownerSID != "S-1-5-32-544" {
		return errors.New("自定义目录 Owner 不在允许白名单（当前用户/SYSTEM/Administrators）: " + ownerSID)
	}
	faMask, err := aclTemplateMask("D:P(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	hasCur := false
	for _, a := range aces {
		if a.sid != "S-1-5-18" && a.sid != curSID && a.sid != "S-1-5-32-544" {
			return errors.New("自定义目录包含白名单外的 Allow SID: " + a.sid)
		}
		if a.sid == curSID {
			hasCur = true
		}
		if a.flags & ^uint8(aclCustomDirFlagMask) != 0 {
			return errors.New("自定义目录包含不允许的 AceFlags")
		}
		if a.mask != faMask {
			return errors.New("自定义目录 ACE 权限掩码不是 FullAccess")
		}
	}
	if !hasCur {
		return errors.New("自定义目录缺少当前用户 ACE")
	}
	return nil
}

// checkCustomDirSecurity 只读校验自定义已存在目录安全属性，绝不修改目录 DACL 或 Owner。
func checkCustomDirSecurity(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errors.New("自定义目录不存在或不是普通目录")
	}
	if err := checkNoReparseAncestors(dir); err != nil {
		return err
	}
	if err := aclCheckAncestorsDangerous(dir); err != nil {
		return err
	}
	curSID, err := aclCurrentUserSID()
	if err != nil {
		return err
	}
	ownerSID, control, dacl, aces, err := aclReadAndParse(dir)
	if err != nil {
		return err
	}
	return validateCustomDirACL(ownerSID, control, dacl, aces, curSID)
}

func moveFileNoReplace(oldPath, newPath string) error {
	from, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}
	// 仅使用写穿透标志（0x8），绝不携带任何替换已有目标的标志。
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}

func isTargetExistsErr(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS)
}
