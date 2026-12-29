package mcp

// ancestorACEDangerous 判断祖先目录上的一条 Allow ACE 是否构成写删替换风险。
//
// 两类系统默认 ACE 不拦（2026-12-28 实测：默认库目录
// AppData\Local\Cormorant\mcp 已存在时，旧检查拦在 C:\ 根默认 ACE 上，
// MCP 拒绝启动，stderr 明文报「祖先目录存在 Everyone/Authenticated Users
// 写删权限」）：
//   - INHERIT_ONLY（IO, 0x08）ACE：不作用于祖先目录本身，只向下继承，
//     C:\ 上 Authenticated Users 的 Modify（子文件夹和文件）即此类；
//   - 卷根上 Authenticated Users 纯 FILE_APPEND_DATA（危险位里只有 0x4）：
//     C:\ 默认「创建文件夹/附加数据（仅此文件夹）」，只能在根目录新建，
//     不能改删已有子项，够不着库目录。
//
// 其余真危险仍拦：Everyone 写删（含卷根）、Authenticated Users 非继承
// 写/删/改 DACL、非卷根祖先的 AppendData。
func ancestorACEDangerous(isVolumeRoot bool, sid string, flags uint8, mask uint32) bool {
	if sid != "S-1-1-0" && sid != "S-1-5-11" {
		return false
	}
	if flags&0x08 != 0 { // INHERIT_ONLY，不作用于目录本身
		return false
	}
	// FILE_WRITE_DATA(0x2)|FILE_APPEND_DATA(0x4)|FILE_DELETE_CHILD(0x40)|DELETE(0x10000)|WRITE_DAC(0x40000)
	hit := mask & (0x2 | 0x4 | 0x40 | 0x10000 | 0x40000)
	if hit == 0 {
		return false
	}
	if isVolumeRoot && sid == "S-1-5-11" && hit == 0x4 {
		return false
	}
	return true
}
