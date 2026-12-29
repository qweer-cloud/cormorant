package input

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coreA1FindChunk(chunks []Chunk, path string) *Chunk {
	for i := range chunks {
		if chunks[i].Path == path {
			return &chunks[i]
		}
	}
	return nil
}

func coreA1CountInChunks(chunks []Chunk, needle string) int {
	n := 0
	for _, c := range chunks {
		n += strings.Count(c.Text, needle)
	}
	return n
}

// TestCoreA1HARFieldsScannedAndDeduped 覆盖 request.cookies / request.queryString /
// response.cookies 漏扫字段、合法 Part、ByteBase=nil 及与 Header/URL 镜像去重。
func TestCoreA1HARFieldsScannedAndDeduped(t *testing.T) {
	hdrCookieVal := "HdrSess8Kx9mP2vL8qR"
	arrCookieVal := "ArrPHPSessKx9mP2vL8"
	respHdrCookieVal := "RespHdrJSessionKx9m2"
	respArrCookieVal := "RespArrSessionidKx9m"

	// 单独构造以精确控制 JSON 字段
	har := `{"log":{"entries":[{` +
		`"request":{"method":"GET","url":"https://h.test/api?a=1&b=hello%20world&b=second",` +
		`"headers":[{"name":"Cookie","value":"sessionid=` + hdrCookieVal + `; other=1"}],` +
		`"cookies":[{"name":"sessionid","value":"` + hdrCookieVal + `"},{"name":"PHPSESSID","value":"` + arrCookieVal + `"},{"name":"PHPSESSID","value":"` + arrCookieVal + `"}],` +
		`"queryString":[{"name":"a","value":"1"},{"name":"b","value":"hello world"},{"name":"b","value":"second"},{"name":"token","value":"QsOnlyTokKx9mP2vL"}]},` +
		`"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"JSESSIONID=` + respHdrCookieVal + `; Path=/; HttpOnly"}],` +
		`"cookies":[{"name":"JSESSIONID","value":"` + respHdrCookieVal + `"},{"name":"sessionid","value":"` + respArrCookieVal + `"}],` +
		`"content":{"mimeType":"text/plain","text":"ok"}}},` +
		// 只有 request.cookies 没有其他字段的 entry 也不能被空 entry 检查跳过
		`{"request":{"method":"","url":"","cookies":[{"name":"SESSION","value":"OnlyCookieValKx9mP2vL"}]},"response":{"status":0}}` +
		`]}}`

	chunks, warns, err := ParseHARReaderWarn("fields.har", strings.NewReader(har))
	if err != nil {
		t.Fatalf("ParseHARReaderWarn: %v (warns=%v)", err, warns)
	}
	reqCookies := coreA1FindChunk(chunks, "entries[0].request.cookies")
	if reqCookies == nil {
		t.Fatalf("缺少 request.cookies chunk: %+v", chunks)
	}
	if reqCookies.HTTP == nil || reqCookies.HTTP.Part != PartReqHeaders || reqCookies.HTTP.EntryIndex != 0 {
		t.Fatalf("request.cookies HTTP 归属异常: %+v", reqCookies.HTTP)
	}
	if reqCookies.ByteBase != nil {
		t.Fatalf("HAR 解码字段 ByteBase 应为 nil")
	}
	if !strings.Contains(reqCookies.Text, arrCookieVal) {
		t.Errorf("request.cookies 独有 Cookie 未进入 chunk: %q", reqCookies.Text)
	}
	if strings.Count(reqCookies.Text, arrCookieVal) != 1 {
		t.Errorf("request.cookies 数组内部重复项未去重: %q", reqCookies.Text)
	}
	if got := coreA1CountInChunks(chunks, hdrCookieVal); got != 1 {
		t.Errorf("Cookie 头已包含的同名同值 cookie 不应重复扫描，跨 chunk 出现 %d 次（期望 1）", got)
	}

	qsChunk := coreA1FindChunk(chunks, "entries[0].request.queryString")
	if qsChunk == nil {
		t.Fatalf("queryString 独有参数未产生 chunk: %+v", chunks)
	}
	if qsChunk.HTTP == nil || qsChunk.HTTP.Part != PartReqURL || qsChunk.HTTP.EntryIndex != 0 || qsChunk.ByteBase != nil {
		t.Fatalf("queryString chunk 元数据异常: HTTP=%+v ByteBase=%v", qsChunk.HTTP, qsChunk.ByteBase)
	}
	if !strings.Contains(qsChunk.Text, "token=QsOnlyTokKx9mP2vL") {
		t.Errorf("queryString 独有参数值缺失: %q", qsChunk.Text)
	}
	// URL 已含 a=1 与 b 的两个值：b=hello world（编码为 hello%20world）与 b=second 均不重复补发
	if strings.Contains(qsChunk.Text, "a=1") || strings.Contains(qsChunk.Text, "second") || strings.Contains(qsChunk.Text, "hello") {
		t.Errorf("URL 已含 query 参数被重复补发: %q", qsChunk.Text)
	}
	if got := coreA1CountInChunks(chunks, "QsOnlyTokKx9mP2vL"); got != 1 {
		t.Errorf("queryString 独有值跨 chunk 计数=%d（期望 1）", got)
	}

	respCookies := coreA1FindChunk(chunks, "entries[0].response.cookies")
	if respCookies == nil {
		t.Fatalf("缺少 response.cookies chunk")
	}
	if respCookies.HTTP == nil || respCookies.HTTP.Part != PartRespHeaders || respCookies.ByteBase != nil {
		t.Fatalf("response.cookies HTTP 归属异常: %+v", respCookies.HTTP)
	}
	if strings.Contains(respCookies.Text, respHdrCookieVal) {
		t.Errorf("Set-Cookie 头已含的响应 Cookie 不应重复补发: %q", respCookies.Text)
	}
	if got := coreA1CountInChunks(chunks, respHdrCookieVal); got != 1 {
		t.Errorf("Set-Cookie 镜像值跨 chunk 计数=%d（期望 1）", got)
	}
	if !strings.Contains(respCookies.Text, respArrCookieVal) {
		t.Errorf("response.cookies 独有 Cookie 未补发: %q", respCookies.Text)
	}

	onlyCookie := coreA1FindChunk(chunks, "entries[1].request.cookies")
	if onlyCookie == nil || !strings.Contains(onlyCookie.Text, "OnlyCookieValKx9mP2vL") {
		t.Errorf("仅含 request.cookies 的 entry 不应被当空 entry 跳过: %+v", chunks)
	}
}

// TestCoreA1PostDataBase64AndParams 验证 postData.encoding=base64 解码、坏 base64 告警跳过、
// text 与 params 镜像去重及额外参数不丢。
func TestCoreA1PostDataBase64AndParams(t *testing.T) {
	bodySecret := `password="PostB64PassKx9mP2!vL8"`
	b64Std := base64.StdEncoding.EncodeToString([]byte(bodySecret))
	b64Spaced := "  " + b64Std[:8] + "\r\n" + b64Std[8:] + "\n"
	rawURLSafeStd := base64.StdEncoding.EncodeToString([]byte("token=RawNoPadKx9mP2vL8q"))
	b64Raw := strings.TrimRight(rawURLSafeStd, "=")

	har := fmt.Sprintf(`{"log":{"entries":[
{"request":{"method":"POST","url":"https://h.test/one","postData":{"mimeType":"application/json","encoding":"base64","text":%q}},"response":{"status":200,"content":{"text":"ok1"}}},
{"request":{"method":"POST","url":"https://h.test/two","postData":{"mimeType":"application/x-www-form-urlencoded","text":"user=alice&password=MirrorPassKx9mP2","params":[{"name":"password","value":"MirrorPassKx9mP2"},{"name":"api_key","value":"ExtraParamKeyKx9mP2vL"}]}},"response":{"status":200}},
{"request":{"method":"POST","url":"https://h.test/three","postData":{"encoding":"base64","text":%q}},"response":{"status":200,"content":{"text":"resp-three-kept"}}},
{"request":{"method":"POST","url":"https://h.test/four","postData":{"encoding":"base64","text":%q}},"response":{"status":200}}
]}}`, b64Spaced, "!!!not-base64!!!", b64Raw)

	chunks, warns, err := ParseHARReaderWarn("post.har", strings.NewReader(har))
	if err != nil {
		t.Fatalf("ParseHARReaderWarn: %v", err)
	}
	pd0 := coreA1FindChunk(chunks, "entries[0].request.post_data")
	if pd0 == nil || !strings.Contains(pd0.Text, "PostB64PassKx9mP2!vL8") {
		t.Fatalf("base64 postData 未解码扫描: %+v", pd0)
	}
	if pd0.HTTP == nil || pd0.HTTP.Part != PartReqBody || pd0.ByteBase != nil {
		t.Fatalf("base64 postData Part/ByteBase 异常: %+v", pd0)
	}

	pd1 := coreA1FindChunk(chunks, "entries[1].request.post_data")
	if pd1 == nil {
		t.Fatal("缺少 entry1 post_data chunk")
	}
	if strings.Count(pd1.Text, "MirrorPassKx9mP2") != 1 {
		t.Errorf("text 与 params 镜像密码应只出现一次: %q", pd1.Text)
	}
	if !strings.Contains(pd1.Text, "ExtraParamKeyKx9mP2vL") {
		t.Errorf("text 非空时 params 中的额外参数被忽略: %q", pd1.Text)
	}

	pd2 := coreA1FindChunk(chunks, "entries[2].request.post_data")
	if pd2 != nil {
		t.Errorf("坏 base64 请求体必须跳过，不得拿原始 base64 文本扫描: %q", pd2.Text)
	}
	if coreA1CountInChunks(chunks, "!!!not-base64!!!") != 0 {
		t.Error("坏 base64 原文不得出现在任何 chunk")
	}
	// 同 entry 未出错的其他部分保留
	if coreA1FindChunk(chunks, "entries[2].request.url") == nil || coreA1FindChunk(chunks, "entries[2].response.body") == nil {
		t.Error("坏 base64 请求体不应连累同 entry 的 URL 与响应体")
	}
	pd3 := coreA1FindChunk(chunks, "entries[3].request.post_data")
	if pd3 == nil || !strings.Contains(pd3.Text, "RawNoPadKx9mP2vL8q") {
		t.Errorf("无 padding RawStdEncoding base64 请求体未解码: %+v", pd3)
	}

	joinedWarns := strings.Join(warns, "\n")
	if !strings.Contains(joinedWarns, "entries[2].request.post_data") || !strings.Contains(joinedWarns, "base64 解码失败") || !strings.Contains(joinedWarns, "，已跳过该消息体") {
		t.Errorf("坏 base64 请求体缺少明确告警: %v", warns)
	}

	// 无 postData.text 时 params 单独扫描且自身重复项去重
	var en harEntry
	en.Request.Method = "POST"
	en.Request.URL = "https://h.test/params"
	en.Request.PostData.Params = []harNameValue{{Name: "password", Value: "OnlyParamsKx9mP2"}, {Name: "password", Value: "OnlyParamsKx9mP2"}}
	pcs, pws := entryChunks("params.har", 5, en)
	if len(pws) != 0 {
		t.Fatalf("params entry 不应告警: %v", pws)
	}
	pdOnly := coreA1FindChunk(pcs, "entries[5].request.post_data")
	if pdOnly == nil || strings.Count(pdOnly.Text, "OnlyParamsKx9mP2") != 1 {
		t.Errorf("params-only 请求体异常: %+v", pdOnly)
	}
}

// TestCoreA1ResponseBadBase64AndEncodingPolicy 响应坏 base64 告警跳过，且响应与请求策略拒绝
// 均隔离到单消息体，不影响本条其余片段及前后 entry。
func TestCoreA1ResponseBadBase64AndEncodingPolicy(t *testing.T) {
	gzMagicBad := base64.StdEncoding.EncodeToString([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0xff, 0xff})
	har := `{"log":{"entries":[
{"request":{"method":"GET","url":"https://h.test/0"},"response":{"status":200,"content":{"text":"firstRespKx9mP2vL8"}}},
{"request":{"method":"GET","url":"https://h.test/1"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],"content":{"encoding":"base64","text":"` + gzMagicBad + `"}}},
{"request":{"method":"GET","url":"https://h.test/2","postData":{"encoding":"base64","text":"not*base64@at@all"}},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip,gzip"}],"content":{"text":"policyBodyShouldBeSkipped"}}},
{"request":{"method":"GET","url":"https://h.test/3"},"response":{"status":200,"content":{"encoding":"base64","text":"!!!not-base64!!!"}}},
{"request":{"method":"GET","url":"https://h.test/4"},"response":{"status":200,"content":{"text":"lastRespKx9mP2vL8"}}}
]}}`
	chunks, warns, err := ParseHARReaderWarn("mix.har", strings.NewReader(har))
	if err != nil {
		t.Fatalf("单条消息体损坏/策略拒绝不应中止 HAR: err=%v", err)
	}
	if !strings.Contains(coreA1MustChunkText(t, chunks, "entries[0].response.body"), "firstRespKx9mP2vL8") {
		t.Error("entries[0] 响应体丢失")
	}
	if !strings.Contains(coreA1MustChunkText(t, chunks, "entries[4].response.body"), "lastRespKx9mP2vL8") {
		t.Error("entries[4] 响应体丢失")
	}
	for _, badPath := range []string{
		"entries[1].response.body",
		"entries[2].request.post_data",
		"entries[2].response.body",
		"entries[3].response.body",
	} {
		if c := coreA1FindChunk(chunks, badPath); c != nil {
			t.Errorf("坏消息体应被跳过但仍产生 chunk %s: %q", badPath, c.Text)
		}
	}
	// 坏 entry 内未出错的其余片段保留
	for _, keepPath := range []string{
		"entries[1].request.url", "entries[2].request.url", "entries[2].response.headers", "entries[3].request.url",
	} {
		if coreA1FindChunk(chunks, keepPath) == nil {
			t.Errorf("坏 entry 内正常片段被连带丢弃: %s", keepPath)
		}
	}
	jw := strings.Join(warns, "\n")
	for _, wantSub := range []string{"entries[1]", "entries[2]", "entries[3]", "已跳过该消息体", "base64 解码失败", "Content-Encoding 策略拒绝"} {
		if !strings.Contains(jw, wantSub) {
			t.Errorf("告警缺少关键信息 %q: %v", wantSub, warns)
		}
	}
	// 策略拒绝告警恰好输出一次，不重复告警
	if got := strings.Count(jw, "entries[2].response.body: Content-Encoding 策略拒绝"); got != 1 {
		t.Errorf("entries[2] 策略拒绝告警次数=%d（期望恰好 1 次）: %v", got, warns)
	}
	if strings.Contains(jw, "Content-Encoding=gzip 但数据不是压缩流") && coreA1FindChunk(chunks, "entries[1].response.body") != nil {
		t.Error("带 gzip 魔数的损坏流不得按明文降级扫描")
	}

	// ctx 取消不被吞掉，仍向上传递
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := ParseHARReaderWarnContext(ctx, "cancel.har", strings.NewReader(har)); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx 取消应返回 context.Canceled，实际 %v", err)
	}
}

func coreA1MustChunkText(t *testing.T, chunks []Chunk, path string) string {
	t.Helper()
	c := coreA1FindChunk(chunks, path)
	if c == nil {
		t.Fatalf("缺少预期 chunk %s", path)
	}
	return c.Text
}

// TestCoreEInputDirectoryFileFaultIsolation 目录中单坏 .har、坏策略 .har、超大单文件
// 均不拖垮其余正常文件；单独扫描不存在路径或彻底损坏 HAR 仍明确报错。
func TestCoreEInputDirectoryFileFaultIsolation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("a_good.txt", `password = "DirGoodAKx9mP2!vL8"`)
	write("b_broken.har", `{"log":`)
	// policy.har：第 0 条响应 Content-Encoding 策略拒绝（gzip,gzip），第 1 条正常——C1 后该文件自身也能部分恢复
	write("c_policy.har", `{"log":{"entries":[
{"request":{"method":"GET","url":"https://p.test/0"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip,gzip"}],"content":{"text":"skip"}}},
{"request":{"method":"GET","url":"https://p.test/1"},"response":{"status":200,"content":{"text":"policyFileGoodPass=Kx9mP2vL8q"}}}
]}}`)
	bigPath := write("d_oversize.txt", "x")
	if err := os.Truncate(bigPath, maxFileSize+1); err != nil {
		t.Fatalf("os.Truncate 构造超大稀疏文件失败: %v", err)
	}
	write("z_good.txt", `apiKey = "DirGoodZKx9mP2!vL8"`)

	srcs, err := LoadPathSources(dir)
	if err != nil {
		t.Fatalf("目录含单文件损坏/超限不应整体失败: %v", err)
	}
	var allText string
	var allWarns []string
	for _, s := range srcs {
		for _, ch := range s.Chunks {
			allText += ch.Text + "\n"
		}
		allWarns = append(allWarns, s.Warnings...)
	}
	for _, want := range []string{"DirGoodAKx9mP2!vL8", "DirGoodZKx9mP2!vL8", "Kx9mP2vL8q"} {
		if !strings.Contains(allText, want) {
			t.Errorf("目录内正常文件内容未被扫描，缺失值 %q", want)
		}
	}
	wstr := strings.Join(allWarns, "\n")
	if !strings.Contains(wstr, "b_broken.har") {
		t.Errorf("坏 .har 文件应有可见告警: %v", wstr)
	}
	if !strings.Contains(wstr, "读取失败/不可读文件 2 个") {
		t.Errorf("坏 .har 与超大文件应计入 readErrorFiles（期望 2 个）: %s", wstr)
	}
	// 坏 .har 文件内不得产生任何 chunk
	for _, s := range srcs {
		if strings.HasSuffix(s.Path, "b_broken.har") && len(s.Chunks) != 0 {
			t.Errorf("彻底损坏 HAR 不应产生 chunk: %+v", s.Chunks)
		}
	}

	// 单独扫描彻底损坏的 HAR 作为唯一根路径：保持明确失败语义
	brokenOnly := filepath.Join(dir, "single_bad.har")
	if err := os.WriteFile(brokenOnly, []byte(`{"log":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if singleSrc, serr := LoadPathSources(brokenOnly); serr == nil {
		t.Errorf("单独扫描彻底损坏 HAR 应保持明确报错，实际成功 srcs=%d", len(singleSrc))
	}
	// 单独扫描不存在路径明确报错
	if _, serr := LoadPathSources(filepath.Join(dir, "nope_missing.har")); serr == nil {
		t.Error("单独扫描不存在路径应返回明确错误")
	}
}
