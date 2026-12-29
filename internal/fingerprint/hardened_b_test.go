package fingerprint_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"cormorant/internal/fingerprint"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// C-14：%v/%+v/%#v 不泄钥（Service 与 StaticSecret）。
func TestNoKeyInFormatting(t *testing.T) {
	key := testKey(0xAB)
	svc, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		fmt.Sprintf("%v", svc), fmt.Sprintf("%+v", svc), fmt.Sprintf("%#v", svc),
		fmt.Sprintf("%v", fingerprint.StaticSecret(key)),
		fmt.Sprintf("%#v", fingerprint.StaticSecret(key)),
	} {
		if strings.Contains(s, "\xab") || strings.Contains(strings.ToLower(s), "abab") {
			t.Fatalf("格式化泄钥: %q", s)
		}
	}
}

// C-15：NFC/NFD 合并、零宽/BOM 去除、首尾空白、大小写不合并、
// Compute 与 ComputeRaw 一致。
func TestNormalizeSemantics(t *testing.T) {
	svc, err := fingerprint.New(fingerprint.StaticSecret(testKey(1)))
	if err != nil {
		t.Fatal(err)
	}
	nfc := "caf\u00e9-secret"
	nfd := "cafe\u0301-secret"
	a, _ := svc.Compute("r", nfc)
	b, _ := svc.Compute("r", nfd)
	if a != b {
		t.Fatal("NFC/NFD 应合并")
	}
	c, _ := svc.Compute("r", "  "+nfc+"\u200b\ufeff ")
	if a != c {
		t.Fatal("零宽/BOM/首尾空白应去除")
	}
	d, _ := svc.Compute("r", strings.ToUpper(nfc))
	if a == d {
		t.Fatal("大小写不得合并")
	}
	e, _ := svc.ComputeRaw("r", nfd)
	if a != e {
		t.Fatal("Compute/ComputeRaw 应一致")
	}
	if got := fingerprint.Normalize(" a\u200db "); got != "ab" {
		t.Fatalf("Normalize=%q", got)
	}
}

// C-04：多钥 Candidates、Close 后失败、入参清零、退役钥校验。
func TestMultiKeyCandidates(t *testing.T) {
	cur := testKey(2)
	old := testKey(3)
	svc, err := fingerprint.NewFromKeys(
		fingerprint.KeyMaterial{KeyID: "cur", Key: cur},
		[]fingerprint.KeyMaterial{{KeyID: "old", Key: old}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cur, make([]byte, 32)) || !bytes.Equal(old, make([]byte, 32)) {
		t.Fatal("入参 key 切片应被清零")
	}
	cands, err := svc.Candidates("r", "v")
	if err != nil || len(cands) != 2 || !cands[0].Current || cands[0].KeyID != "cur" || cands[1].KeyID != "old" {
		t.Fatalf("cands=%+v err=%v", cands, err)
	}
	// 退役钥与当前钥同 ID 拒绝。
	if _, err := fingerprint.NewFromKeys(
		fingerprint.KeyMaterial{KeyID: "x", Key: testKey(4)},
		[]fingerprint.KeyMaterial{{KeyID: "x", Key: testKey(5)}},
	); err == nil {
		t.Fatal("重复 key_id 应拒绝")
	}
	svc.Close()
	if _, err := svc.Compute("r", "v"); err == nil {
		t.Fatal("Close 后 Compute 应失败")
	}
}
