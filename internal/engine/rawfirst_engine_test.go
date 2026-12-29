package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// TestEngineRawFirstSecretVariantsAndPositions 覆盖引擎层原始内容完整性：
// API Token / Refresh / Access Token / Cookie / 手机号 / 邮箱 / AK / 非标准凭据值 /
// 数字敏感值 / 含特殊字符密码，Finding.Value、Context、ReqURL、ByteOffset 全部原样保留。
func TestEngineRawFirstSecretVariantsAndPositions(t *testing.T) {
	const (
		apiTok     = "ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5F6g7H8i9J0"
		refreshTok = "Rf%eshTok$2026!x"
		accessJWT  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		sessVal    = "r7ngyjimat1vtg1advrtjojp"
		phone      = "13912345678"
		mail       = "audit.user+raw@corp-mail.cn"
		ak         = "AKIAIOSFODNN7EXAMPLE"
		specialPw  = `R$iv%er&St;one,99!`
	)
	reqURL := "https://api.example.com/v1/users?token=" + apiTok + "&phone=" + phone + "#frag"
	text := strings.Join([]string{
		`{"password":"` + specialPw + `","refresh_token":"` + refreshTok + `","access_token":"` + accessJWT + `"}`,
		`Cookie: sessionid=` + sessVal,
		`mobile=` + phone + ` email=` + mail + ` aws_access_key_id=` + ak + ` standalone ` + apiTok + ` nonStdNote="contact ` + mail + `"`,
	}, "\n")

	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	base := int64(1000)
	eng.ScanChunkMeta(col, "app.log", "", text, engine.ChunkMeta{
		Part:      string(domain.PartRespBody),
		ReqMethod: "POST",
		ReqURL:    reqURL,
		MimeType:  "application/json",
		ByteBase:  &base,
	})
	if col.Err() != nil {
		t.Fatal(col.Err())
	}
	fs := col.Findings()
	if len(fs) == 0 {
		t.Fatal("未产生 Finding")
	}

	wantValues := []string{specialPw, refreshTok, accessJWT, sessVal, phone, mail, ak, apiTok}
	for _, w := range wantValues {
		found := false
		for _, f := range fs {
			if f.Value == w {
				found = true
			}
			// 任意 Finding 的值和上下文都不得被掩码星号替换掉其中的原文片段。
			if strings.Contains(f.Value, "***") {
				t.Errorf("Finding.Value 不应含掩码星号: %q", f.Value)
			}
			for _, loc := range f.Locations {
				if loc.ReqURL != reqURL {
					t.Errorf("Location.ReqURL 被脱敏改写: got %q want %q", loc.ReqURL, reqURL)
				}
				if loc.ByteOffset == nil || *loc.ByteOffset < base || *loc.ByteOffset > base+int64(len(text)) {
					t.Errorf("ByteOffset 越界或未保留: %v", loc.ByteOffset)
				}
				if loc.Line < 1 || loc.Column < 1 {
					t.Errorf("行列号缺失: %d:%d", loc.Line, loc.Column)
				}
			}
		}
		if !found {
			t.Errorf("原始值未完整出现在 Finding.Value: %q\nfindings=%+v", w, fs)
		}
	}

	// PartReqURL 片段上下文为 METHOD + 原始 URL，不掩码查询参数。
	col2 := newTestCollector(opt)
	eng.ScanChunkMeta(col2, "cap.har", "entries[0].request.url", reqURL, engine.ChunkMeta{
		Part: string(domain.PartReqURL), ReqMethod: "GET", ReqURL: reqURL,
	})
	if col2.Err() != nil {
		t.Fatal(col2.Err())
	}
	for _, f := range col2.Findings() {
		for _, loc := range f.Locations {
			if loc.Context == "" || !strings.Contains(loc.Context, apiTok) {
				t.Errorf("PartReqURL 上下文应包含完整原始 URL token: %q", loc.Context)
			}
		}
	}
}
