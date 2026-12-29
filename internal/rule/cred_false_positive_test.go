package rule

import (
	"strings"
	"testing"
	"time"
)

func credMatches(text string) []*Match {
	return validateCredAll(text, credRe.FindAllStringSubmatchIndex(text, -1))
}

func credValues(text string) []string {
	var out []string
	for _, m := range credMatches(text) {
		out = append(out, m.Normalized)
	}
	return out
}

func TestCredQueryTemplateConcatNotReported(t *testing.T) {
	text := `e = a.api_url + "?appid=" + a.appid + "&return_url=" + encodeURIComponent(a.return_url) + "&rand_token=" + a.rand_token + "&embed_flag=1";`
	if got := credMatches(text); len(got) != 0 {
		t.Fatalf("query 模板拼接不应报 hardcoded_cred: %+v", got)
	}
	for _, s := range []string{
		`u = "https://x/login?password=" + pwd + "&next=/home";`,
		`u = '?token=' + tokenValue + '&x=1';`,
	} {
		if got := credMatches(s); len(got) != 0 {
			t.Errorf("拼接表达式不应报: %q -> %v", s, credValues(s))
		}
	}
}

func TestCredJSIdentifierAssignmentNotReported(t *testing.T) {
	cases := []string{
		"function validatedogLogin(dogpwd) {\n var pwd = dogpwd;\n if (pwd.length < 6) {}\n}",
		"<html><script>function f(dogpwd){ var pwd = dogpwd; }</script></html>",
		"function f(dogpwd) {\n pwd = dogpwd;\n}",
		"const cfg = {password: dogpwd};",
		"let token = sessionValue;",
		"var secret = configSecret;",
	}
	for _, s := range cases {
		if got := credMatches(s); len(got) != 0 {
			t.Errorf("JS 变量引用不应报: %q -> %v", s, credValues(s))
		}
	}
}

func TestCredTruePositivesKept(t *testing.T) {
	cases := map[string]string{
		`password = "RealPass123"`:                 "RealPass123",
		`{"password":"RealPass123"}`:               "RealPass123",
		`https://x/login?password=RealPass123&x=1`: "RealPass123",
		`password="Ab+cd 123!"`:                    "Ab+cd 123!",
		`token='x+y+z'`:                            "x+y+z",
		"password: admin":                          "admin",
		"password=admin123":                        "admin123",
		"password: correcthorse":                   "correcthorse",
		`api_key = "AKIAIOSFODNN7EXAMPLE"`:         "AKIAIOSFODNN7EXAMPLE",
	}
	for text, want := range cases {
		found := false
		for _, v := range credValues(text) {
			if v == want {
				found = true
			}
		}
		if !found {
			t.Errorf("真阳性漏检: %q want %q got %v", text, want, credValues(text))
		}
	}
}

// 病理输入守卫：大量被拒候选不得递归爆炸。阈值留足 CI 余量，
// 主要防回归到几十秒量级（修复前同构造 jsonish 约14s、jsish 约25s）。
func TestCredPathologicalInputBounded(t *testing.T) {
	jsonish := strings.Repeat(`{"password":12345,"token":false,"secret":null,"api_key":"x","user":"abc"},`, 900)
	jsish := strings.Repeat(`var password=someVariable; var token=otherVariable; var secret=getSecret();`, 14000)
	for name, s := range map[string]string{"jsonish": jsonish, "jsish": jsish} {
		start := time.Now()
		_ = credMatches(s)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("%s 病理输入耗时 %s，疑似递归退化", name, elapsed)
		} else {
			t.Logf("%s bytes=%d elapsed=%s", name, len(s), elapsed)
		}
	}
}
