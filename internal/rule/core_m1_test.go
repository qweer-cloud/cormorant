package rule

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func testLuhnComplete(base string) string {
	sum := 0
	for i := 0; i < len(base); i++ {
		n := int(base[len(base)-1-i] - '0')
		if i%2 == 0 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return base + fmt.Sprint((10-sum%10)%10)
}

func testRandDigits(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + r.Intn(10))
	}
	return string(b)
}

// scanBankCardHits 直接经内置银行卡规则的正则+Validate 链路命中（与引擎规则校验一致）。
func scanBankCardHits(text string) []*Match {
	var out []*Match
	for _, idx := range ruleBankCard.Pattern.FindAllStringSubmatchIndex(text, -1) {
		if m := ruleBankCard.Validate(text, idx); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// TestCoreM1BankCardOrderFalsePositiveReduction 覆盖 CORE-M1：
// 原审计 400 条合成订单号（62+20261224+8位序号 / 24+20261224+9位序号）不再被误判为银行卡；
// 订单号/流水号/交易号上下文被排除；仅 Luhn 的裸数字不给高置信；
// 合法银行卡正样本（16/17/18/19 位、分组格式/卡号上下文）保持高置信；非 Luhn 负样本不命中。
func TestCoreM1BankCardOrderFalsePositiveReduction(t *testing.T) {
	// 1) 原审计 400 条合成订单号：日期形态不再作为绝对删除条件，但不得产生高置信误报；
	// 仅允许低置信（<60）模糊线索并保留可能真卡的召回。
	var orders []string
	for i := 0; i < 200; i++ {
		orders = append(orders, fmt.Sprintf("62%s%08d", "20261224", 10000000+i*37))
		orders = append(orders, fmt.Sprintf("24%s%09d", "20261224", 100000000+i*53))
	}
	orderHits, orderHigh := 0, 0
	for _, o := range orders {
		for _, m := range scanBankCardHits(o) {
			orderHits++
			if m.Confidence >= 60 {
				orderHigh++
			}
		}
	}
	rate := float64(orderHigh) / float64(len(orders)) * 100
	t.Logf("CORE_M1_AUDIT_ORDERS total=%d bankcardHits=%d highConfHits=%d highFPRate=%.2f%%", len(orders), orderHits, orderHigh, rate)
	if orderHigh != 0 {
		t.Errorf("原审计 400 条日期型合成订单号不应产生高置信银行卡误报: high=%d rate=%.2f%%", orderHigh, rate)
	}
	for _, o := range orders {
		for _, m := range scanBankCardHits(o) {
			if m.Confidence >= 60 {
				t.Errorf("日期型订单号高置信命中: %s conf=%d meta=%v", o, m.Confidence, m.Meta)
			}
		}
	}

	// 2) 明确订单号/流水号/交易号上下文：即使 Luhn 成立也不得报为银行卡。
	r := rand.New(rand.NewSource(20261225))
	var ctxTexts []string
	for _, prefix := range []string{"订单号：", "订单编号 ", "流水号=", "交易号 ", "交易流水 ", "批次号 ", "order_id=", "trade_no=", "serial_no=", "transaction_id "} {
		num := testLuhnComplete("622" + testRandDigits(r, 14)) // 17 位；变换长度由下方覆盖
		for len(num) < 17 {
			num = testLuhnComplete("622" + testRandDigits(r, len(num)))
		}
		ctxTexts = append(ctxTexts, prefix+num)
	}
	for _, txt := range ctxTexts {
		if hits := scanBankCardHits(txt); len(hits) != 0 {
			t.Errorf("订单/流水/交易上下文不应命中银行卡片: %q -> %+v", txt, hits[0])
		}
	}

	// 3) 合法银行卡正样本：16/17/18/19 位，带卡号上下文或分组格式均应高置信命中。
	validLens := []int{16, 17, 18, 19}
	validTotal, validHit, validHigh := 0, 0, 0
	for _, n := range validLens {
		for i := 0; i < 5; i++ {
			base := fmt.Sprintf("%d%s", 3+r.Intn(4), testRandDigits(r, n-2))
			card := testLuhnComplete(base)
			// 必须通过 Luhn；若生成中偶然满足 Luhn 语义校验即测试样本合法。
			text := "卡号 " + card
			validTotal++
			hits := scanBankCardHits(text)
			if len(hits) > 0 {
				validHit++
				if hits[0].Confidence >= 88 {
					validHigh++
				} else {
					t.Errorf("带卡号上下文的合法卡 %s 置信度应>=88，实际 %d", card, hits[0].Confidence)
				}
			} else {
				t.Errorf("带卡号上下文的合法卡未命中: %s len=%d", card, n)
			}
		}
	}
	t.Logf("CORE_M1_VALID_CARDS total=%d hit=%d highConf=%d", validTotal, validHit, validHigh)
	if validHit != validTotal || validHigh != validTotal {
		t.Errorf("合法银行卡漏检或降权: total=%d hit=%d high=%d", validTotal, validHit, validHigh)
	}
	// 仅分组格式（空格/连字符）不再直接给 92/高置信；叠加明确卡号上下文后高置信。
	if hits := scanBankCardHits("6222 0212 3456 7894"); len(hits) == 0 || hits[0].Confidence >= 80 || hits[0].Confidence < 60 {
		t.Errorf("仅分组格式不应给高置信/92，实际=%+v", hits)
	}
	if hits := scanBankCardHits("卡号 6222 0212 3456 7894"); len(hits) == 0 || hits[0].Confidence < 90 {
		t.Errorf("带卡号上下文的分组样本应高置信命中，实际=%+v", hits)
	}
	// 19 位带空格格式：仅格式不给高置信，叠加卡号上下文后高置信。
	card19 := testLuhnComplete("622" + testRandDigits(r, 15))
	spaced19 := card19[:4] + " " + card19[4:8] + " " + card19[8:12] + " " + card19[12:]
	if hits := scanBankCardHits(spaced19); len(hits) == 0 || hits[0].Confidence >= 80 {
		t.Errorf("分组格式 19 位卡仅凭格式不应给高置信，实际=%+v", hits)
	}
	if hits := scanBankCardHits("卡号 " + spaced19); len(hits) == 0 || hits[0].Confidence < 85 {
		t.Errorf("带卡号上下文的分组格式 19 位卡应高置信命中，实际=%+v", hits)
	}

	// 4) 非 Luhn 负样本：改变合法卡末位，Luhn 必然不成立；各种长度均不应命中。
	for _, n := range validLens {
		card := testLuhnComplete(fmt.Sprintf("%d%s", 3+r.Intn(4), testRandDigits(r, n-2)))
		badLast := byte('0' + (int(card[len(card)-1]-'0')+1)%10)
		bad := card[:len(card)-1] + string(badLast)
		if hits := scanBankCardHits("卡号 " + bad); len(hits) != 0 {
			t.Errorf("非 Luhn 数字不应命中 bankcard: %s -> %+v", bad, hits[0])
		}
	}

	// 5) 仅 Luhn 的裸连续数字（无卡号上下文/无分组格式、无日期嵌入）：可保留但不给高置信（<60）。
	bare := "4111111111111111"
	hits := scanBankCardHits(bare)
	if len(hits) != 1 {
		t.Fatalf("裸 Luhn 数字应保留为低置信线索而非漏报: %+v", hits)
	}
	if hits[0].Confidence >= 60 || hits[0].Meta["context"] != "luhn-only" {
		t.Errorf("仅 Luhn 的裸数字不应给高置信: conf=%d meta=%v", hits[0].Confidence, hits[0].Meta)
	}
	if hits := scanBankCardHits("卡号 " + bare); len(hits) != 1 || hits[0].Confidence < 88 {
		t.Errorf("裸数字加卡号上下文应提升为高置信: %+v", hits)
	}

	// 6) 非日期随机 18/19 位连续数字（Luhn 成立）：不得出现高置信银行卡。
	highRandom := 0
	for i := 0; i < 200; i++ {
		nLen := 18
		if i%2 == 1 {
			nLen = 19
		}
		base := fmt.Sprintf("%d%s", 2+r.Intn(5), testRandDigits(r, nLen-2))
		card := testLuhnComplete(base)
		if bankCardLooksLikeOrderDate(card) {
			continue
		}
		for _, m := range scanBankCardHits(card) {
			if m.Confidence >= 60 {
				highRandom++
			}
		}
	}
	t.Logf("CORE_M1_BARE_RANDOM_HIGH_CONF=%d", highRandom)
	if highRandom != 0 {
		t.Errorf("无上下文裸数字仅凭 Luhn 不应产生高置信银行卡: highConf=%d", highRandom)
	}
	_ = strings.TrimSpace
}
