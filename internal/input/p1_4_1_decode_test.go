package input

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func gzipBytesT(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zlibBytesT(t *testing.T, data []byte) []byte {
	t.Helper()
	return zlibBytes(t, string(data))
}

func brBytesT(t *testing.T, data []byte) []byte {
	t.Helper()
	return brBytes(t, string(data))
}

// TestDecodeSingleLayerGzip 单层 gzip 正常解压（保留既有 HAR 行为）。
func TestDecodeSingleLayerGzip(t *testing.T) {
	const plain = "单层 gzip 正文 password=S3cr3t! 13800138000"
	out, skip, warns, err := decodeContentStrict(context.Background(),
		gzipBytesT(t, []byte(plain)), "gzip", 1<<20)
	if err != nil || skip {
		t.Fatalf("单层 gzip 解码失败: skip=%v warns=%v err=%v", skip, warns, err)
	}
	if string(out) != plain {
		t.Fatalf("解压结果不正确: %q", out)
	}
	if len(warns) != 0 {
		t.Fatalf("正常解压不应有警告: %v", warns)
	}
	// x-gzip 别名同样支持；identity 直接透传。
	out2, skip2, _, err2 := decodeContentStrict(context.Background(),
		gzipBytesT(t, []byte(plain)), "x-gzip", 1<<20)
	if err2 != nil || skip2 || string(out2) != plain {
		t.Fatalf("x-gzip 解码失败: %q skip=%v err=%v", out2, skip2, err2)
	}
	raw := []byte("plain")
	out3, skip3, _, err3 := decodeContentStrict(context.Background(), raw, "identity", 1<<20)
	if err3 != nil || skip3 || !bytes.Equal(out3, raw) {
		t.Fatalf("identity 应透传: %q skip=%v err=%v", out3, skip3, err3)
	}
}

// TestDecodeMultiLayerGzip 多层链式解码（gzip/x-gzip 别名两层、四层混合链）结果正确。
func TestDecodeMultiLayerGzip(t *testing.T) {
	const plain = "多层链式压缩正文 S3cr3t!Passw0rd 13800138000"
	// 两层 gzip（内层 gzip，外层 x-gzip），声明顺序 "gzip, x-gzip"。
	two := gzipBytesT(t, gzipBytesT(t, []byte(plain)))
	out, skip, warns, err := decodeContentStrict(context.Background(), two, "gzip, x-gzip", 1<<20)
	if err != nil || skip {
		t.Fatalf("两层 gzip 解码失败: skip=%v warns=%v err=%v", skip, warns, err)
	}
	if string(out) != plain {
		t.Fatalf("两层 gzip 结果不正确: %q", out)
	}
	// 四层混合链：应用顺序 gzip → x-gzip → deflate → br；声明 "gzip, x-gzip, deflate, br"。
	data := []byte(plain)
	data = gzipBytesT(t, data)
	data = gzipBytesT(t, data) // x-gzip 别名（同一 gzip 算法）
	data = zlibBytesT(t, data)
	data = brBytesT(t, data)
	out4, skip4, warns4, err4 := decodeContentStrict(context.Background(), data, "gzip, x-gzip, deflate, br", 1<<20)
	if err4 != nil || skip4 {
		t.Fatalf("四层链式解码失败: skip=%v warns=%v err=%v", skip4, warns4, err4)
	}
	if string(out4) != plain {
		t.Fatalf("四层链式解码结果不正确: %q", out4)
	}
}

// TestDecodeTooManyEncodingLayers 超过最大层数明确错误（不进入解码循环）。
func TestDecodeTooManyEncodingLayers(t *testing.T) {
	okTokens := "gzip,x-gzip,deflate,br,a,b,c,d"
	toks, err := parseContentEncodingTokens(okTokens)
	if err != nil || len(toks) != maxEncodingLayers {
		t.Fatalf("合法层数解析异常: toks=%v err=%v", toks, err)
	}
	tooMany := "gzip,x-gzip,deflate,br,a,b,c,d,e"
	_, err = parseContentEncodingTokens(tooMany)
	if !errors.Is(err, errEncodingPolicy) || !errors.Is(err, errEncodingTooMany) {
		t.Fatalf("超层数应为策略错误 errEncodingTooMany，实际 %v", err)
	}
	out, skip, warns, derr := decodeContentStrict(context.Background(),
		[]byte("payload"), tooMany, 1<<20)
	if derr == nil || !errors.Is(derr, errEncodingTooMany) {
		t.Fatalf("超层数应返回明确错误，实际 err=%v", derr)
	}
	if out != nil || !skip || len(warns) == 0 || !strings.Contains(warns[0], "层数") {
		t.Fatalf("超层数结果异常: out=%q skip=%v warns=%v", out, skip, warns)
	}
	// HAR 生产入口：C1 单条 entry 编码策略隔离——消息体仍严格拒绝扫描（不进入 chunks），
	// 但不得让单条策略拒绝拖垮整份 HAR；必须返回明确的“层数...已跳过该消息体”告警（非静默）。
	har := harRespBody(tooMany, "base64", "AAAA")
	chunks, hwarns, herr := ParseHARReaderWarnContext(context.Background(), "many.har", strings.NewReader(har))
	if herr != nil {
		t.Fatalf("单条 entry 超层数不应中止整份 HAR，实际 err=%v", herr)
	}
	if hasPath(chunks, "entries[0].response.body") {
		t.Fatalf("超层数消息体仍须跳过，不得扫描: %+v", chunks)
	}
	joined := strings.Join(hwarns, "\n")
	if !strings.Contains(joined, "层数") || !strings.Contains(joined, "已跳过该消息体") {
		t.Fatalf("超层数跳过必须产生明确非静默告警，实际 %v", hwarns)
	}
}

// TestDecodeInvalidTokenRejected 无效/超长 token 与极长 Content-Encoding 明确拒绝且快速返回。
func TestDecodeInvalidTokenRejected(t *testing.T) {
	cases := []struct {
		name string
		enc  string
	}{
		{"非法字符", "gzip, gp@zip"},
		{"含空格", "gp zip"},
		{"超长 token", strings.Repeat("a", maxEncodingTokenLen+1)},
		{"控制字符", "gzip, \x01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, skip, warns, err := decodeContentStrict(context.Background(), []byte("x"), tc.enc, 1<<20)
			if err == nil || !errors.Is(err, errEncodingPolicy) || !errors.Is(err, errEncodingInvalid) {
				t.Fatalf("应返回 errEncodingPolicy/Invalid，实际 %v", err)
			}
			if !skip || len(warns) == 0 {
				t.Fatalf("应标记 skip 并给出警告: skip=%v warns=%v", skip, warns)
			}
		})
	}
	// 极长 Content-Encoding（单 token 1MB）与大量 token 都必须快速拒绝，不分配巨型结构。
	longSingle := strings.Repeat("x", 1<<20)
	manyTokens := strings.Repeat("gzip,", 1<<16)
	for _, enc := range []string{longSingle, manyTokens} {
		start := time.Now()
		_, skip, _, err := decodeContentStrict(context.Background(), []byte("x"), enc, 1<<20)
		if err == nil || !errors.Is(err, errEncodingPolicy) {
			t.Fatalf("极长头应策略拒绝，实际 err=%v", err)
		}
		if !skip {
			t.Fatal("策略拒绝应 skip=true")
		}
		limit := 2 * time.Second
		if raceBuildInput {
			limit = 10 * time.Second
		}
		if d := time.Since(start); d > limit {
			t.Fatalf("极长 Content-Encoding 拒绝耗时过长: %v（阈值 %v）", d, limit)
		}
	}
}

// TestDecodeDuplicateEncodingRejected 重复编码是合法多层声明（A-M19 修复后）：
// 明文数据配多层声明不得按明文回退，跳过+告警；真双层压缩可正常解码
// （见 TestHardenedDoubleGzip）。
func TestDecodeDuplicateEncodingRejected(t *testing.T) {
	for _, enc := range []string{"gzip, gzip", "gzip, GZIP", "br,br"} {
		out, skip, warns, err := decodeContentStrict(context.Background(), []byte("x"), enc, 1<<20)
		if err != nil {
			t.Fatalf("enc=%q 多层声明不应再返回策略错误，实际 %v", enc, err)
		}
		if out != nil || !skip || len(warns) == 0 {
			t.Fatalf("enc=%q 明文数据应跳过+告警: out=%q skip=%v warns=%v", enc, out, skip, warns)
		}
	}
}

// TestDecodeOutputExceededLimit 单条消息体解压输出超限：放弃消息体、告警、不返回超大输出。
func TestDecodeOutputExceededLimit(t *testing.T) {
	bomb := gzipBytesT(t, bytes.Repeat([]byte("A"), 1<<20))
	out, skip, warns, err := decodeContentStrict(context.Background(), bomb, "gzip", 1024)
	if err != nil {
		t.Fatalf("输出超限应为跳过+告警而非策略错误: %v", err)
	}
	if out != nil || !skip {
		t.Fatalf("超限输出必须被丢弃: out len=%d skip=%v", len(out), skip)
	}
	if len(warns) == 0 || !strings.Contains(strings.Join(warns, "\n"), "超过上限") {
		t.Fatalf("超限应有明确告警: %v", warns)
	}
}

// TestDecodeChainCumulativeBudget 每层输出都不超过 limit，但整链累计超过 limit 时必须拒绝：
// 证明预算不是“每层独立重置”，不能通过嵌套层数放大总输出。
func TestDecodeChainCumulativeBudget(t *testing.T) {
	// 构造：内层 gzip(P)，外层 x-gzip(内层)，声明 "gzip, x-gzip"。
	inner := gzipBytesT(t, []byte(strings.Repeat("C", 4096)))
	outer := gzipBytesT(t, inner)
	// limit 恰好等于最终明文长度：单看任一层输出（inner 长度 / 4096）都 <= limit，
	// 但累计输出 len(inner)+4096 > limit，必须在第二层被拒绝。
	limit := int64(4096)
	if limit <= int64(len(inner)) {
		t.Fatalf("测试前提失败: inner=%d limit=%d", len(inner), limit)
	}
	out, skip, warns, err := decodeContentStrict(context.Background(), outer, "gzip, x-gzip", limit)
	if err != nil {
		t.Fatalf("累计预算超限应为跳过+告警: %v", err)
	}
	if out != nil || !skip {
		t.Fatalf("累计输出超限必须丢弃: out len=%d skip=%v", len(out), skip)
	}
	if len(warns) == 0 || !strings.Contains(strings.Join(warns, "\n"), "超过上限") {
		t.Fatalf("累计预算超限应有明确告警: %v", warns)
	}
	// 对照：limit 足够大（>= len(inner)+4096）时同一数据能成功解出。
	okOut, okSkip, okWarns, okErr := decodeContentStrict(context.Background(), outer, "gzip, x-gzip", int64(len(inner)+4096+10))
	if okErr != nil || okSkip || string(okOut) != strings.Repeat("C", 4096) {
		t.Fatalf("预算充足时应解码成功: err=%v skip=%v warns=%v outlen=%d", okErr, okSkip, okWarns, len(okOut))
	}
}

type cancelOnRead struct {
	cancel context.CancelFunc
	done   bool
}

func (c *cancelOnRead) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		c.cancel()
		return copy(p, "chunk"), nil
	}
	return 0, nil
}

// TestDecodeContextCancellation 取消上下文：解码入口与逐层/逐块读取都能及时返回取消错误。
func TestDecodeContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, skip, _, err := decodeContentStrict(ctx, gzipBytesT(t, []byte("hello")), "gzip", 1<<20)
	if !errors.Is(err, context.Canceled) || out != nil || !skip {
		t.Fatalf("取消后应立即返回 context.Canceled: out=%v skip=%v err=%v", out, skip, err)
	}
	// 读取过程中取消：readLimitedCtx 在下一块读取前检查 ctx。
	ctx2, cancel2 := context.WithCancel(context.Background())
	r := &cancelOnRead{cancel: cancel2}
	_, rerr := readLimitedCtx(ctx2, r, 1<<20)
	if !errors.Is(rerr, context.Canceled) {
		t.Fatalf("读取中取消应返回 context.Canceled，实际 %v", rerr)
	}
	// HAR 解析入口已取消 ctx 立即返回。
	har := harRespBody("gzip", "base64", "AAAA")
	if _, _, herr := ParseHARReaderWarnContext(ctx, "c.har", strings.NewReader(har)); !errors.Is(herr, context.Canceled) {
		t.Fatalf("HAR 解析取消应返回 context.Canceled，实际 %v", herr)
	}
}

// TestDecodeNestedBombBounded 恶意嵌套压缩（4 层）在严格输出预算下快速终止，不产生
// 平方级 CPU 消耗或超限输出。
func TestDecodeNestedBombBounded(t *testing.T) {
	plain := bytes.Repeat([]byte("Z"), 256<<10)
	data := gzipBytesT(t, plain)
	data = gzipBytesT(t, data)
	data = zlibBytesT(t, data)
	data = brBytesT(t, data)
	const enc = "gzip, x-gzip, deflate, br"
	start := time.Now()
	for i := 0; i < 50; i++ {
		out, skip, _, err := decodeContentStrict(context.Background(), data, enc, 32<<10)
		if err != nil {
			t.Fatalf("第 %d 次解码报错: %v", i, err)
		}
		if out != nil || !skip {
			t.Fatalf("嵌套炸弹应被预算拦截: outlen=%d skip=%v", len(out), skip)
		}
	}
	limit := 3 * time.Second
	if raceBuildInput {
		limit = 20 * time.Second
	}
	if d := time.Since(start); d > limit {
		t.Fatalf("嵌套压缩解毒耗时过长（疑似超线性）: %v（阈值 %v）", d, limit)
	}
}
