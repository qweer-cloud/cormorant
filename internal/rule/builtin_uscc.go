package rule

import (
	"regexp"
	"strings"
)

// 统一社会信用代码字符集（GB 32100-2015）：不含 I、O、S、V、Z。
const usccCharset = "0123456789ABCDEFGHJKLMNPQRTUWXY"

var usccWeights = [17]int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}

var usccRe = regexp.MustCompile(`(?i)[0-9A-HJ-NPQRTUWXY]{18}`)

var ruleUSCC = &Rule{
	ID:                 "cn_uscc",
	Name:               "统一社会信用代码",
	Tier:               TierA,
	Description:        "18 位统一社会信用代码（GB 32100-2015），校验位与登记管理部门/机构类别双重校验",
	Sensitive:          true,
	Priority:           60,
	Pattern:            usccRe,
	Validate:           validateUSCC,
	InnerConfidenceCap: 60,
}

var usccAuthorities = map[byte]string{
	'1': "机构编制",
	'5': "民政",
	'9': "工商",
	'Y': "其他",
}

func validateUSCC(text string, idx []int) *Match {
	s, e := idx[0], idx[1]
	if isAlnum(prevByte(text, s)) || isAlnum(nextByte(text, e)) {
		return nil
	}
	v := strings.ToUpper(text[s:e])
	if len(v) != 18 {
		return nil
	}
	// 地区段（第 3-8 位）必须是数字行政区划代码且省级代码合法。
	for i := 2; i < 8; i++ {
		if !isDigit(v[i]) {
			return nil
		}
	}
	if !cnProvinceCodes[v[2:4]] {
		return nil
	}
	authority := usccAuthorities[v[0]]
	if authority == "" {
		return nil
	}
	switch v[1] {
	case '1', '2', '3', '9':
	default:
		return nil
	}
	sum := 0
	for i := 0; i < 17; i++ {
		p := indexUSCCChar(v[i])
		if p < 0 {
			return nil
		}
		sum += p * usccWeights[i]
	}
	check := 31 - sum%31
	if check == 31 {
		check = 0
	}
	if indexUSCCChar(v[17]) != check {
		return nil
	}
	return &Match{
		Start: s, End: e,
		Normalized: v,
		Confidence: 92,
		Meta: map[string]string{
			"authority": authority,
			"region":    v[2:8],
		},
	}
}

func indexUSCCChar(c byte) int {
	for i := 0; i < len(usccCharset); i++ {
		if usccCharset[i] == c {
			return i
		}
	}
	return -1
}
