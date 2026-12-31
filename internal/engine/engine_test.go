package engine_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/rule"
)

func scanText(text string) []*engine.Finding {
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	return col.Findings()
}

func findRule(fs []*engine.Finding, id string) *engine.Finding {
	for _, f := range fs {
		if f.RuleID == id {
			return f
		}
	}
	return nil
}

func TestPositiveCases(t *testing.T) {
	cases := []struct {
		rule    string
		text    string
		minConf int
	}{
		{"cn_idcard", "身份证号 11010519491231002X", 95},
		{"cn_idcard", `{"idcard":"440524199001010018"}`, 95},
		{"cn_uscc", "统一社会信用代码 91350100M000100Y43", 90},
		{"cn_uscc", "credit code: 91110000710934000B", 90},
		{"cn_mobile", "联系电话：13800138000。", 88},
		{"cn_mobile", "tel +8613987654321", 88},
		{"email", "联系 admin@corp-mail.cn 处理", 88},
		{"bankcard", "卡号 6222 0212 3456 7894", 90},
		{"jwt", "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", 95},
		{"cloud_ak", "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", 90},
		{"cloud_ak", "aliyun ak LTAI5tAbCdEfGhIjKlMn used", 80},
		{"cloud_ak", "AKIDAbCdEfGhIjKlMnOpQrStUvWxYz012345", 80},
		{"private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF5x5\n-----END RSA PRIVATE KEY-----", 98},
		{"db_dsn", "mysql://root:S3cretPass@10.20.30.40:3306/appdb", 90},
		{"hardcoded_cred", `password = "S3cr3t!Passw0rd"`, 70},
		{"api_token", `"api_key": "sk_live_51Habcdefghij123"`, 90},
		{"session_cookie", "Cookie: PHPSESSID=abc123def456ghi789jkl; theme=dark", 65},
		{"session_cookie", "Set-Cookie: JSESSIONID=8F3A2C1B9D0E7F6A5B4C3D2E1F0A9B8C; Path=/", 75},
		{"private_ip", "DB 内网地址 10.20.30.40:3306", 65},
		{"private_ip", "gateway 192.168.1.100", 60},
		{"private_ip", "vpc 172.16.5.5", 60},
		{"internal_domain", "访问 http://oa.corp 登录", 40},
		{"internal_domain", "redis 主机 db.internal 端口 6379", 40},
		{"oss_url", "https://static-demo.oss-cn-hangzhou.aliyuncs.com/avatar/a.png?OSSAccessKeyId=LTAI5tAbCdEfGhIjKlMn&Signature=abc", 85},
		{"oss_url", "https://s3.amazonaws.com/my-bucket/report.pdf", 70},
		{"server_path", "配置文件位于 /home/deploy/app/config.yml", 40},
		{"server_path", `路径 C:\Users\admin\Desktop\config.ini`, 50},
		{"server_path", "document root /var/www/html/index.php", 40},
		{"stack_trace", "java.lang.NullPointerException: null\n\tat com.demo.service.UserService.find(UserService.java:42)\n\tat com.demo.api.UserController.get(UserController.java:18)", 50},
		{"stack_trace", "Traceback (most recent call last):\n  File \"/app/main.py\", line 12, in <module>", 50},
	}
	for _, tc := range cases {
		fs := scanText(tc.text)
		f := findRule(fs, tc.rule)
		if f == nil {
			t.Errorf("[%s] 未命中: %q", tc.rule, tc.text)
			continue
		}
		if f.Confidence < tc.minConf {
			t.Errorf("[%s] 置信度 %d 低于预期 %d: %q", tc.rule, f.Confidence, tc.minConf, tc.text)
		}
	}
}

func TestNegativeCases(t *testing.T) {
	cases := []struct {
		rule string
		text string
	}{
		{"cn_idcard", "证件号 110101199003071234 校验不过"},
		{"cn_idcard", "订单号 202312150001234567890"},
		{"cn_uscc", "信用代码 91350100M000100Y44 校验位不过"},
		{"cn_uscc", "信用代码 22350100M000100Y43 登记部门非法"},
		{"cn_uscc", "订单号 91350100M000100Y4 少一位"},
		{"cn_mobile", "客户编号 138001380001"},
		{"cn_mobile", "电话 1380013800 少一位"},
		{"email", "图标 sprite@2x.png 与 logo@3x.svg"},
		{"bankcard", "批次号 6222021234567890 Luhn 不过"},
		{"jwt", "eyJhbGciOiJSUzI1NiJ9.notbase64@@"},
		{"private_key", "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJB\n-----END PUBLIC KEY-----"},
		{"session_cookie", "Cookie: theme=dark; lang=zh-CN"},
		{"private_ip", "版本号 v1.2.3.4 和 172.15.1.1"},
		{"private_ip", "错误码 10.0.0.1.2"},
		{"private_ip", "坏地址 192.168.1"},
		{"server_path", "https://www.example.com/home/index.html"},
		{"internal_domain", "mail 发送到 user@example.internal"},
		{"hardcoded_cred", `password = "***"`},
		{"hardcoded_cred", `token: "${TOKEN}"`},
		{"hardcoded_cred", `Authorization: Bearer abcdef123456`},
	}
	for _, tc := range cases {
		fs := scanText(tc.text)
		if f := findRule(fs, tc.rule); f != nil {
			t.Errorf("[%s] 不应命中却命中: %q (value=%q conf=%d)", tc.rule, tc.text, f.Value, f.Confidence)
		}
	}
}

func TestDedupMaskingAndLocation(t *testing.T) {
	text := "用户A admin@corp-mail.cn 和 用户B ADMIN@corp-mail.cn\n再次 admin@corp-mail.cn"
	fs := scanText(text)
	f := findRule(fs, "email")
	if f == nil {
		t.Fatal("email 未命中")
	}
	if f.Count != 3 {
		t.Errorf("去重后 count 应为 3，实际 %d", f.Count)
	}
	if len(f.Locations) != 3 {
		t.Errorf("位置数应为 3，实际 %d", len(f.Locations))
	}
	if f.Locations[0].Line != 1 || f.Locations[0].Column != 5 {
		t.Errorf("首个位置应为 1:5，实际 %d:%d", f.Locations[0].Line, f.Locations[0].Column)
	}
	if f.Locations[2].Line != 2 {
		t.Errorf("第三个位置应在第 2 行，实际 %d", f.Locations[2].Line)
	}
	if f.Value != "admin@corp-mail.cn" {
		t.Errorf("Raw-First 邮箱 Value 应保留完整原始值，实际 %q", f.Value)
	}
}

func TestDedupMetaFollowsHigherConfidence(t *testing.T) {
	// 同一 AK 先出现无关键词（conf 84），再出现带关键词（conf 95）。
	// 去重合并后 Meta 必须跟随高置信条目，否则 hint 证据会丢失（D1 回归）。
	ak := "AKIAIOSFODNN7EXAMPLE"
	text := ak + " " + strings.Repeat("noise ", 60) + "\n aws accesskey id = " + ak + " here\n"
	fs := scanText(text)
	f := findRule(fs, "cloud_ak")
	if f == nil {
		t.Fatal("cloud_ak 未命中")
	}
	if f.Count != 2 {
		t.Errorf("应合并 2 次命中，实际 count=%d", f.Count)
	}
	if f.Confidence != 95 {
		t.Errorf("应保留高置信度 95，实际 %d", f.Confidence)
	}
	if f.Meta == nil || f.Meta["hint"] == "" {
		t.Errorf("Meta 应含高置信条目的 hint，实际 %v", f.Meta)
	}
	if f.Meta["provider"] != "aws" {
		t.Errorf("provider 应为 aws，实际 %v", f.Meta)
	}
}

func TestSecretIsRawByDefault(t *testing.T) {
	text := `{"password":"S3cr3t!Passw0rd"}`
	fs := scanText(text)
	f := findRule(fs, "hardcoded_cred")
	if f == nil {
		t.Fatal("hardcoded_cred 未命中")
	}
	if f.Value != "S3cr3t!Passw0rd" {
		t.Errorf("Raw-First 默认 Value 应为完整原始密码：%q", f.Value)
	}
	if len(f.Locations) == 0 || !strings.Contains(f.Locations[0].Context, "S3cr3t!Passw0rd") || !strings.Contains(f.Locations[0].Context, `"password"`) {
		t.Errorf("Raw-First 上下文应包含完整原始 JSON 行：%+v", f.Locations)
	}
}

func TestOverlapPriority(t *testing.T) {
	// jdbc:mysql:// 整体归 db_dsn，内部的 10.20.30.40 不应再单独成为 private_ip
	fs := scanText("jdbc:mysql://root:R00tPass@10.20.30.40:3306/demo")
	if findRule(fs, "db_dsn") == nil {
		t.Error("db_dsn 未命中")
	}
	if findRule(fs, "private_ip") != nil {
		t.Error("连接串内部的 IP 不应单独上报")
	}
	// access_token=eyJ... 归 jwt（更高优先级），不重复报 cookie / cred
	fs = scanText("access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
	if findRule(fs, "jwt") == nil {
		t.Error("jwt 未命中")
	}
	if findRule(fs, "session_cookie") != nil {
		t.Error("JWT 已整体命中，不应再报 session_cookie")
	}
}

func TestPlaceholderEmailDowngraded(t *testing.T) {
	fs := scanText("联系 test@example.com")
	f := findRule(fs, "email")
	if f == nil {
		t.Fatal("占位邮箱应以降级形式保留")
	}
	if !f.Placeholder || f.Tentative || f.Confidence >= 60 {
		t.Errorf("占位邮箱应标记 placeholder 并降级，实际 conf=%d placeholder=%v", f.Confidence, f.Placeholder)
	}
}

func TestTierCIsTentativeAndHideable(t *testing.T) {
	text := "注册中心 nacos.internal，配置 /home/deploy/app/config.yml"
	fs := scanText(text)
	for _, id := range []string{"internal_domain", "server_path"} {
		f := findRule(fs, id)
		if f == nil {
			t.Fatalf("%s 未命中", id)
		}
		if !f.Tentative {
			t.Errorf("%s 应标记待确认", id)
		}
	}
	opt := engine.Options{HideTentative: true}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	for _, f := range col.Findings() {
		if f.RuleID == "internal_domain" || f.RuleID == "server_path" {
			t.Errorf("HideTentative 下不应出现 %s", f.RuleID)
		}
	}
}

func TestJSONPath(t *testing.T) {
	text := `{"data":{"list":[{"phone":"13912345678","idcard":"440524199001010018"}],"page":1},"contact":{"email":"ops@corp-mail.cn"}}`
	fs := scanText(text)

	cases := map[string]string{
		"cn_mobile": "$.data.list[0].phone",
		"cn_idcard": "$.data.list[0].idcard",
		"email":     "$.contact.email",
	}
	for id, want := range cases {
		f := findRule(fs, id)
		if f == nil {
			t.Fatalf("%s 未命中", id)
		}
		if len(f.Locations) == 0 || f.Locations[0].JSONPath != want {
			t.Errorf("%s 的 json_path 应为 %s，实际 %+v", id, want, f.Locations)
		}
	}

	// 非 JSON / 尾随垃圾文本不应产生 json_path
	plain := scanText("联系 13912345678 谢谢")
	if f := findRule(plain, "cn_mobile"); f == nil || f.Locations[0].JSONPath != "" {
		t.Errorf("纯文本不应有 json_path: %+v", f)
	}
	broken := scanText(`{"phone":"13912345678"} trailing`)
	if f := findRule(broken, "cn_mobile"); f == nil || f.Locations[0].JSONPath != "" {
		t.Errorf("带尾随内容的 JSON 不应有 json_path: %+v", f)
	}

	// 非标识符键（中文 / 带连字符）走 ["key"] 形式
	zh := scanText(`{"用户":{"手机号":"13912345678"},"x-key":"13912345678"}`)
	if f := findRule(zh, "cn_mobile"); f == nil || f.Locations[0].JSONPath != `$["用户"]["手机号"]` {
		t.Errorf("中文键 json_path 不对: %+v", f)
	}
}

func TestUSCCMeta(t *testing.T) {
	fs := scanText("统一社会信用代码：91350100M000100Y43")
	f := findRule(fs, "cn_uscc")
	if f == nil {
		t.Fatal("cn_uscc 未命中")
	}
	if f.Meta["authority"] != "工商" || f.Meta["region"] != "350100" {
		t.Errorf("USCC Meta 不对: %v", f.Meta)
	}
	if f.Value != "91350100M000100Y43" {
		t.Errorf("USCC Raw-First 默认应为原始值: %q", f.Value)
	}
}

func TestTestdataDirs(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)

	scanDir := func(dir string) []*engine.Finding {
		requireSample(t, dir)
		col := newTestCollector(opt)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			chunks, err := input.LoadPath(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatalf("load %s: %v", e.Name(), err)
			}
			for _, ch := range chunks {
				eng.ScanChunk(col, ch.Source, ch.Path, ch.Text)
			}
		}
		return col.Findings()
	}

	// 正例目录：全部规则应被覆盖
	pos := scanDir(filepath.Join(root, "pos"))
	seen := map[string]bool{}
	for _, f := range pos {
		seen[f.RuleID] = true
	}
	for _, rr := range rule.All() {
		if !seen[rr.ID] {
			t.Errorf("正例目录未覆盖规则 %s", rr.ID)
		}
	}

	// 反例目录：只允许占位项或低置信项（Tier C / placeholder）
	noise := scanDir(filepath.Join(root, "noise"))
	for _, f := range noise {
		if !f.Tentative && !f.Placeholder && f.Confidence >= 60 {
			t.Errorf("反例目录出现高置信命中: %s value=%q conf=%d 位置=%+v", f.RuleID, f.Value, f.Confidence, f.Locations)
		}
	}
}
