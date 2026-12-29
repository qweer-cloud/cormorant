package rule

// JS API 端点规则由 JS Analyzer（internal/jsanalyzer）产生匹配，不使用正则 Pattern；
// 保留在统一规则注册表中，使 CLI --rule/--skip-rule/rules、报告分类与持久化沿用
// 现有 Finding/Evidence 体系。
var ruleJSAPI = &Rule{
	ID:          "js_api_endpoint",
	Name:        "JS API 端点",
	Tier:        TierB,
	Description: "JavaScript 静态分析提取的 API 端点、请求方法、Query/Body 参数名、Header 名称与源码位置",
	Sensitive:   false,
	Priority:    50,
}
