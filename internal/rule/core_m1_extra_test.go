package rule

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func m1r2DateAt(t *testing.T, n int, r *rand.Rand) string {
	t.Helper()
	d := time.Date(1990+r.Intn(45), time.Month(1+r.Intn(12)), 1+r.Intn(28), 0, 0, 0, 0, time.UTC).Format("20060102")
	// 62 + 合法日期 + 随机序列 + Luhn 校验位，长度 n（16..19）。
	serialLen := n - 1 - 2 - 8
	if serialLen < 1 {
		t.Fatalf("invalid n=%d", n)
	}
	return testLuhnComplete("62" + d + testRandDigits(r, serialLen))
}

// TestCoreM1R2EmbeddedDateCardsAndAccountContexts 覆盖 CORE-M1 补修：
// 日期特征仅降权不再绝对删除；明确订单/票据上下文排除；卡号/账户字段提升置信且
// account 不等同 card；格式化日期订单号不高置信；同行 order_id 不污染旁边真实银行卡；
// 裸 Luhn/格式化数字保留低置信线索；非 Luhn 不命中。
func TestCoreM1R2EmbeddedDateCardsAndAccountContexts(t *testing.T) {
	r := rand.New(rand.NewSource(2026122599))

	// 1) 原始 400 条订单号：高置信误报为 0；Luhn 偶然成立的模糊样本仅保留低置信。
	histHits, histHigh := 0, 0
	for i := 0; i < 200; i++ {
		for _, o := range []string{
			fmt.Sprintf("62%s%08d", "20261224", 10000000+i*37),
			fmt.Sprintf("24%s%09d", "20261224", 100000000+i*53),
		} {
			for _, m := range scanBankCardHits(o) {
				histHits++
				if m.Confidence >= 60 {
					histHigh++
				}
			}
		}
	}
	t.Logf("M1_R2_HIST400 hits=%d high=%d", histHits, histHigh)
	if histHigh != 0 {
		t.Errorf("原 400 条订单号不应产生高置信 false positive: high=%d", histHigh)
	}

	// 2) 新随机日期/前缀订单号（非 Luhn 样本）：Luhn 过滤后不应高置信误报。
	for i := 0; i < 300; i++ {
		d := time.Date(2023+r.Intn(5), time.Month(1+r.Intn(12)), 1+r.Intn(28), 0, 0, 0, 0, time.UTC).Format("20060102")
		num := []string{"31", "48", "52", "67", "23"}[r.Intn(5)] + d + testRandDigits(r, 9)
		for _, m := range scanBankCardHits(num) {
			if m.Confidence >= 60 {
				t.Errorf("随机日期前缀订单号高置信误报: %s conf=%d", num, m.Confidence)
			}
		}
	}
	// 3) 真实 16-19 位合法卡含日期形态：裸卡低置信保留；账户/卡号上下文高置信。
	for n := 16; n <= 19; n++ {
		for i := 0; i < 40; i++ {
			card := m1r2DateAt(t, n, r)
			// 裸卡：日期特征不能绝对删除，保留低置信（<60）。
			bare := scanBankCardHits(card)
			if len(bare) != 1 {
				t.Fatalf("含日期形态合法卡不应被丢弃: n=%d card=%s hits=%+v", n, card, bare)
			}
			if bare[0].Confidence >= 60 || bare[0].Meta["context"] != "date-like" {
				t.Errorf("裸日期形态卡应低置信 date-like: card=%s conf=%d meta=%v", card, bare[0].Confidence, bare[0].Meta)
			}
			// 账户字段上下文：提高置信但不等同 cardNumber。
			for _, prefix := range []string{"account_no=", "acct=", "account=", "acct_no="} {
				hits := scanBankCardHits(prefix + card)
				if len(hits) != 1 || hits[0].Confidence < 80 || hits[0].Meta["context"] != "account" {
					t.Errorf("账户字段上下文应高置信账户类别: text=%s%s hits=%+v", prefix, card, hits)
				}
			}
			// 明确卡号上下文：高置信。
			cardCtx := scanBankCardHits("卡号: " + card)
			if len(cardCtx) != 1 || cardCtx[0].Confidence < 88 || cardCtx[0].Meta["context"] != "card" {
				t.Errorf("明确卡号上下文应高置信: card=%s hits=%+v", card, cardCtx)
			}
			if len(cardCtx) == 1 && len(scanBankCardHits("account_no="+card)) == 1 {
				acctConf := scanBankCardHits("account_no=" + card)[0].Confidence
				if acctConf >= cardCtx[0].Confidence {
					t.Errorf("account 上下文置信度不应等同 cardNumber: account=%d card=%d", acctConf, cardCtx[0].Confidence)
				}
			}
		}
	}

	// 4) 同行 JSON：order_id 不得误压制旁边真实银行卡/账户卡。
	dateCard := m1r2DateAt(t, 18, r)
	for _, txt := range []string{
		`{"order_id":"ORD1234567890","account":"` + dateCard + `"}`,
		`{"order_id":"ORD1234567890","acct":"` + dateCard + `"}`,
		`{"order_id":"ORD1234567890","银行卡号":"` + dateCard + `"}`,
		`{"银行卡号":"` + dateCard + `","order_id":"ORD1234567890"}`,
		`{"卡号":"` + dateCard + `","订单号":"ORD1234567890"}`,
		`订单号=ORD1234567890 卡号:` + dateCard,
	} {
		hits := scanBankCardHits(txt)
		if len(hits) != 1 || hits[0].Confidence < 80 {
			t.Errorf("同行 order_id 不应压制旁边真实卡: text=%s hits=%+v", txt, hits)
		}
	}
	// 长距离重复“订单”文本不应污染旁边无标签真实卡（非字段性重复词无边界）。
	cleanCard := testLuhnComplete("622" + testRandDigits(r, 14)) // 17 位
	for _, txt := range []string{
		strings.Repeat("订单", 40) + " " + cleanCard,
	} {
		if hits := scanBankCardHits(txt); len(hits) != 1 {
			t.Errorf("远距离重复订单文本不应压制真实卡: hits=%+v", hits)
		}
	}

	// 5) 明确订单/票据/回单/交易码上下文排除（含词表外标签）。
	orderNum := m1r2DateAt(t, 18, r)
	for _, label := range []string{
		"订单号=", "流水号:", "order_no=", "out_trade_no=", "交易流水 ", "商户单号:", "ref_no=", "编号 ",
		"电子回单号=", "票据号:", "交易码=", "bill_no=", "pay_no=", "seq_no=", "voucher_no=", "checkout_ref=",
	} {
		if hits := scanBankCardHits(label + orderNum); len(hits) != 0 {
			t.Errorf("明确订单/票据上下文应排除: text=%s%s hits=%+v", label, orderNum, hits)
		}
	}

	// 6) 格式化（连字符/空格）日期订单号与普通格式化 "6222 0212 3456 7894"（无日期）对比：
	// 日期型格式化低置信；非日期格式化仅格式不给高置信；加卡号上下文高置信。
	c18 := testLuhnComplete("62202603151234567") // 2+8+7+1=18
	hyph18 := c18[:2] + "-" + c18[2:10] + "-" + c18[10:]
	spaced18 := c18[:4] + " " + c18[4:8] + " " + c18[8:12] + " " + c18[12:]
	for _, txt := range []string{hyph18, spaced18} {
		hits := scanBankCardHits(txt)
		if len(hits) != 1 || hits[0].Confidence >= 60 || hits[0].Meta["context"] != "date-like" {
			t.Errorf("格式化日期订单号应低置信而非绕过日期获高置信: %s hits=%+v", txt, hits)
		}
	}
	if hits := scanBankCardHits("票据号=" + hyph18); len(hits) != 0 {
		t.Errorf("票据号+格式化日期订单号应排除: %+v", hits)
	}
	if hits := scanBankCardHits("卡号: " + hyph18); len(hits) != 1 || hits[0].Confidence < 88 {
		t.Errorf("卡号上下文中的日期形态卡应高置信（日期不能绝对删除）: %+v", hits)
	}
	plainGrouped := "6222 0212 3456 7894"
	if hits := scanBankCardHits(plainGrouped); len(hits) != 1 || hits[0].Confidence >= 80 || hits[0].Confidence == 92 {
		t.Errorf("不能只因空格/连字符给 Luhn 数字高置信/92: %+v", hits)
	}
	if hits := scanBankCardHits("卡号 " + plainGrouped); len(hits) != 1 || hits[0].Confidence < 90 {
		t.Errorf("带卡号上下文的分组卡应高置信: %+v", hits)
	}

	// 7) 裸 Luhn 数字（非日期无分组）低置信保留；非 Luhn 负样本不命中。
	for _, bare := range []string{"4111111111111111", "5500000000000004"} {
		hits := scanBankCardHits(bare)
		if len(hits) != 1 || hits[0].Confidence >= 60 || hits[0].Meta["context"] != "luhn-only" {
			t.Errorf("裸 Luhn 数字应低置信保留: %s hits=%+v", bare, hits)
		}
	}
	for i := 0; i < 100; i++ {
		card := testLuhnComplete("622" + testRandDigits(r, 14))
		badLast := byte('0' + (int(card[len(card)-1]-'0')+1)%10)
		bad := card[:len(card)-1] + string(badLast)
		if hits := scanBankCardHits("卡号 " + bad); len(hits) != 0 {
			t.Errorf("非 Luhn 数字不应命中: %s hits=%+v", bad, hits)
		}
	}
}
