package rule

// All 返回全部内置规则的拷贝。顺序与优先级无关，引擎内部按 Priority 决策重叠区间。
// 返回拷贝而非全局指针：调用方改动 Priority/Pattern 等字段不得污染全局规则（A-H6）。
func All() []*Rule {
	src := []*Rule{
		rulePrivateKey,
		ruleJWT,
		ruleCloudAK,
		ruleDSN,
		ruleOSSURL,
		ruleCookie,
		ruleCred,
		ruleAuthHeader,
		ruleTokenPrefix,
		ruleCredHTML,
		ruleUSCC,
		ruleIDCard,
		ruleBankCard,
		ruleEmail,
		ruleMobile,
		rulePrivateIP,
		ruleInternalDomain,
		ruleServerPath,
		ruleStack,
		ruleJSAPI,
	}
	out := make([]*Rule, len(src))
	for i, r := range src {
		cp := *r
		out[i] = &cp
	}
	return out
}
