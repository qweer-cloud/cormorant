package mcp

import "testing"

// TestAncestorACEDangerous 覆盖 2026-12-28 实测根因：C:\ 根默认 ACE
// （Authenticated Users 纯 AppendData + IO 继承型 Modify）不得拦默认库目录，
// 真危险权限仍须拒绝。
func TestAncestorACEDangerous(t *testing.T) {
	const (
		everyone = "S-1-1-0"
		authUser = "S-1-5-11"
		io       = 0x08 // INHERIT_ONLY
		oiCiIo   = 0x01 | 0x02 | 0x08
		appendD  = 0x4
		writeD   = 0x2
		delChild = 0x40
		del      = 0x10000
		writeDac = 0x40000
		full     = 0x1f01ff
	)
	cases := []struct {
		name string
		root bool
		sid  string
		flag uint8
		mask uint32
		want bool
	}{
		{"卷根AU纯AppendData不拦", true, authUser, 0, appendD, false},
		{"卷根AU纯AppendData带同步位不拦", true, authUser, 0, appendD | 0x100000, false},
		{"继承型IO的AU全权不拦", false, authUser, oiCiIo, full, false},
		{"卷根继承型IO的AU全权不拦", true, authUser, oiCiIo, full, false},
		{"继承型IO的Everyone写删不拦", false, everyone, io, writeD | del, false},
		{"Everyone写仍拦", false, everyone, 0, writeD, true},
		{"Everyone删子项仍拦", false, everyone, 0, delChild, true},
		{"卷根Everyone写仍拦", true, everyone, 0, writeD, true},
		{"卷根Everyone纯AppendData仍拦", true, everyone, 0, appendD, true},
		{"AU非继承写仍拦", false, authUser, 0, writeD, true},
		{"AU非卷根AppendData仍拦", false, authUser, 0, appendD, true},
		{"卷根AU AppendData加写仍拦", true, authUser, 0, appendD | writeD, true},
		{"卷根AU改DACL仍拦", true, authUser, 0, writeDac, true},
		{"AU只读不拦", false, authUser, 0, 0x1200a9 &^ (writeD | appendD), false},
		{"其他SID全权不拦", false, "S-1-5-32-545", 0, full, false},
	}
	for _, c := range cases {
		if got := ancestorACEDangerous(c.root, c.sid, c.flag, c.mask); got != c.want {
			t.Errorf("%s: ancestorACEDangerous(root=%v sid=%s flags=%#x mask=%#x)=%v, want %v",
				c.name, c.root, c.sid, c.flag, c.mask, got, c.want)
		}
	}
}
