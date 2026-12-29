package input

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
)

// maxDecompressedBytes 单个消息体解码链的累计输出上限（防解压炸弹）。
var maxDecompressedBytes int64 = 64 << 20

// maxTotalDecodedBytes 单次 HAR 解析累计送入扫描 chunks 的文本总字节上限（SEC-3）。
// 单条消息体 64MB 上限无法阻止「多条 entry 累加」的解压放大：64MB HAR 可放大到
// 数 GB。超过总预算的后续消息体跳过并给出一次显式警告。
var maxTotalDecodedBytes int64 = 256 << 20

// maxEncodingLayers Content-Encoding 允许的最大编码层数（P1.4.1）。
// 正常 HAR 最多 1-2 层（如 gzip、gzip+br）；超过即视为异常并明确拒绝，
// 防止大量编码 token 将链式解码放大为 CPU 耗尽。
const maxEncodingLayers = 8

const maxEncodingTokenLen = 32

var (
	errDecodeOutputLimit = errors.New("解压结果超过上限")
	errEncodingTooMany   = errors.New("Content-Encoding 层数超过上限")
	// errEncodingDuplicate 历史错误值保留（重复编码现按合法多层处理，不再返回）。
	errEncodingDuplicate = errors.New("Content-Encoding 含重复编码")
	errEncodingInvalid   = errors.New("Content-Encoding 含非法编码名")
)

// decodeContent 按 HTTP Content-Encoding 解压消息体（gzip / deflate / br，支持链式声明）。
// 链式编码按声明顺序应用，解码顺序与之相反（HTTP 语义）。
//
// 明确处理策略——绝不把压缩/损坏字节当文本扫描（不产生错误检测结果），也不静默丢数据：
//   - 解压成功 → 返回解压结果；
//   - 解压失败且数据带压缩特征或是二进制 → 放弃该消息体（skip=true）并给出警告；
//   - 单层编码解压失败但数据是普通文本（导出工具常把已解码文本连同
//     Content-Encoding 一起存档）→ 按明文处理并给出警告（兼容，不回退成漏报）；
//     多层编码（含 gzip,gzip 等重复声明）解压失败不做明文回退，跳过+告警；
//   - 解压超出上限 → 放弃该消息体并给出警告。
//
// 不支持的编码（如 zstd）按“解压失败”路径处理，行为同上。
func decodeContent(raw []byte, contentEncoding string) (out []byte, skip bool, warns []string) {
	out, skip, warns, _, _ = decodeContentBudget(context.Background(), raw, contentEncoding, maxDecompressedBytes)
	return out, skip, warns
}

// decodeContentLimit 与 decodeContent 相同，但可指定本次解码链的累计输出上限（SEC-3）。
func decodeContentLimit(raw []byte, contentEncoding string, limit int64) (out []byte, skip bool, warns []string) {
	out, skip, warns, _, _ = decodeContentBudget(context.Background(), raw, contentEncoding, limit)
	return out, skip, warns
}

// decodeContentStrict 内部严格版本：额外返回策略/取消错误（层数超限、重复/非法编码、
// ctx 取消）。limit 为整条解码链的累计输出预算（不是每层独立预算）。
func decodeContentStrict(ctx context.Context, raw []byte, contentEncoding string, limit int64) (out []byte, skip bool, warns []string, err error) {
	out, skip, warns, _, err = decodeContentBudget(ctx, raw, contentEncoding, limit)
	return out, skip, warns, err
}

// decodeContentBudget 与 decodeContentStrict 相同，并额外返回 limited：解码是否因
// 输出上限被截断/跳过（供调用方区分单消息体上限与任务级预算耗尽）。
func decodeContentBudget(ctx context.Context, raw []byte, contentEncoding string, limit int64) (out []byte, skip bool, warns []string, limited bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, true, []string{"内容解码已取消"}, false, err
	}
	if limit <= 0 {
		// 解码预算为 0 表示已耗尽，绝不回退到单消息体默认上限（否则任务预算
		// 耗尽后仍可再解出 64MB）；空内容无可解码，直接放行空结果。
		if len(raw) == 0 {
			return raw, false, nil, false, nil
		}
		return nil, true, []string{"解码预算为 0，已跳过该消息体"}, true, nil
	}
	encs, perr := parseContentEncodingTokens(contentEncoding)
	if perr != nil {
		warn := perr.Error() + "，已跳过该消息体"
		if errors.Is(perr, context.Canceled) || errors.Is(perr, context.DeadlineExceeded) {
			return nil, true, []string{warn}, false, perr
		}
		return nil, true, []string{warn}, false, perr
	}
	if len(encs) == 0 {
		return raw, false, nil, false, nil
	}
	// 重复编码（如 gzip,gzip）是合法的多层压缩声明，不再整表拒绝（A-M19）；
	// 层数上限 maxEncodingLayers 与累计输出预算仍约束解码放大。
	// 但多层声明下禁用明文回退：数据若真是明文，声明与内容矛盾的程度
	// 远超单层导出工具误标，按明文扫描只会产生误报，改为跳过+告警。
	remaining := limit
	cur := raw
	for i := len(encs) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, true, []string{"内容解码已取消"}, false, err
		}
		enc := encs[i]
		if remaining <= 0 {
			warn := fmt.Sprintf("解码链累计输出超过上限 %d 字节", limit)
			return nil, true, []string{warn}, true, nil
		}
		decoded, derr := decompressOnceLimitCtx(ctx, cur, enc, remaining)
		if derr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, true, []string{"内容解码已取消"}, false, ctxErr
			}
			if errors.Is(derr, errEncodingPolicy) {
				return nil, true, []string{derr.Error() + "，已跳过该消息体"}, false, derr
			}
			limitHit := errors.Is(derr, errDecodeOutputLimit)
			if len(encs) > 1 || looksCompressed(cur) || isBinary(cur) {
				if len(encs) > 1 {
					warns = append(warns, fmt.Sprintf("Content-Encoding 策略拒绝：多层编码 %s 解压失败且不做明文回退，已跳过该消息体: %v", strings.Join(encs, ","), derr))
				} else {
					warns = append(warns, fmt.Sprintf("Content-Encoding=%s 解压失败，已跳过该消息体: %v", enc, derr))
				}
				return nil, true, warns, limitHit, nil
			}
			warns = append(warns, fmt.Sprintf("Content-Encoding=%s 但数据不是压缩流，已按明文处理: %v", enc, derr))
			return cur, false, warns, false, nil
		}
		remaining -= int64(len(decoded))
		cur = decoded
	}
	return cur, false, nil, false, nil
}

// errEncodingPolicy 编码策略错误（非法/超大 token 等），用于区分普通解压失败。
var errEncodingPolicy = errors.New("Content-Encoding 策略拒绝")

// decompressOnce 解压单层编码（默认单消息体上限）。
func decompressOnce(data []byte, enc string) ([]byte, error) {
	return decompressOnceLimit(data, enc, maxDecompressedBytes)
}

// decompressOnceLimit 解压单层编码，输出不超过 limit 字节。
func decompressOnceLimit(data []byte, enc string, limit int64) ([]byte, error) {
	out, err := decompressOnceLimitCtx(context.Background(), data, enc, limit)
	if errors.Is(err, errEncodingPolicy) {
		return nil, fmt.Errorf("%w: %v", errEncodingPolicy, err)
	}
	return out, err
}

func decompressOnceLimitCtx(ctx context.Context, data []byte, enc string, limit int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("%w（上限 %d 字节）", errDecodeOutputLimit, limit)
		}
		return data, nil
	case "gzip", "x-gzip":
		return gunzipBytesCtx(ctx, data, limit)
	case "deflate":
		return inflateBytesCtx(ctx, data, limit)
	case "br":
		return unbrotliBytesCtx(ctx, data, limit)
	default:
		return nil, fmt.Errorf("不支持的 Content-Encoding: %s", enc)
	}
}

// readLimited 读取解压流并施加大小上限。
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	return readLimitedCtx(context.Background(), r, limit)
}

// readLimitedCtx 逐块读取并检查取消；总输出不超过 limit。
func readLimitedCtx(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		limit = 0
	}
	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return nil, fmt.Errorf("%w（上限 %d 字节）", errDecodeOutputLimit, limit)
			}
			out.Write(buf[:n])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return out.Bytes(), nil
			}
			return nil, rerr
		}
		if n == 0 {
			// 防止异常 Reader 无限返回 0,nil。
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
		}
	}
}

func gunzipBytesCtx(ctx context.Context, data []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return readLimitedCtx(ctx, zr, limit)
}

func gunzipBytes(data []byte, limit int64) ([]byte, error) {
	return gunzipBytesCtx(context.Background(), data, limit)
}

// inflateBytesCtx 处理 "deflate"：zlib 头有效即认定 zlib；否则回退裸 DEFLATE。
func inflateBytesCtx(ctx context.Context, data []byte, limit int64) ([]byte, error) {
	zr, zerr := zlib.NewReader(bytes.NewReader(data))
	if zerr == nil {
		out, err := readLimitedCtx(ctx, zr, limit)
		cerr := zr.Close()
		if err == nil && cerr != nil {
			return nil, cerr
		}
		return out, err
	}
	fr := flate.NewReader(bytes.NewReader(data))
	out, err := readLimitedCtx(ctx, fr, limit)
	cerr := fr.Close()
	if err == nil && cerr != nil {
		return nil, cerr
	}
	return out, err
}

func inflateBytes(data []byte, limit int64) ([]byte, error) {
	return inflateBytesCtx(context.Background(), data, limit)
}

func unbrotliBytesCtx(ctx context.Context, data []byte, limit int64) ([]byte, error) {
	return readLimitedCtx(ctx, brotli.NewReader(bytes.NewReader(data)), limit)
}

func unbrotliBytes(data []byte, limit int64) ([]byte, error) {
	return unbrotliBytesCtx(context.Background(), data, limit)
}

// looksCompressed 判断字节是否带压缩流魔数特征（gzip / zlib）。
func looksCompressed(b []byte) bool {
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		return true // gzip
	}
	if len(b) >= 2 && b[0] == 0x78 && (b[1] == 0x01 || b[1] == 0x5e || b[1] == 0x9c || b[1] == 0xda) {
		return true // zlib
	}
	return false
}

// isEncodingTokenChar 判断是否为 HTTP token 合法字符（RFC 7230 tchar）。
// Content-Encoding 编码名必须是 token，含 @ / 空格 / 控制字符等一律视为非法。
func isEncodingTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// parseContentEncodingTokens 流式解析 Content-Encoding（逗号分隔、去空白、小写、
// 跳过空项与 identity），最多解析 maxEncodingLayers 个 token；超限/非法立即返回
// 明确错误，不对超长头部做全量切分分配。结果按 HTTP 声明顺序。
func parseContentEncodingTokens(v string) ([]string, error) {
	var out []string
	start := 0
	for {
		part := v[start:]
		idx := strings.IndexByte(part, ',')
		var seg string
		if idx >= 0 {
			seg = part[:idx]
			start += idx + 1
		} else {
			seg = part
			start = -1
		}
		tok := strings.ToLower(strings.TrimSpace(seg))
		if tok != "" && tok != "identity" {
			if len(tok) > maxEncodingTokenLen {
				return nil, fmt.Errorf("%w: %w", errEncodingPolicy, errEncodingInvalid)
			}
			for i := 0; i < len(tok); i++ {
				if !isEncodingTokenChar(tok[i]) {
					return nil, fmt.Errorf("%w: %w", errEncodingPolicy, errEncodingInvalid)
				}
			}
			if len(out) >= maxEncodingLayers {
				return nil, fmt.Errorf("%w: %w（最多 %d 层）", errEncodingPolicy, errEncodingTooMany, maxEncodingLayers)
			}
			out = append(out, tok)
		}
		if idx < 0 {
			break
		}
	}
	return out, nil
}

// parseContentEncoding 兼容旧调用：返回去掉 identity 的编码列表（不设层数上限）。
func parseContentEncoding(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "identity" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// hasContentEncoding 判断头部是否存在非 identity 的编码项（不分配切片）。
func hasContentEncoding(v string) bool {
	for _, p := range strings.Split(v, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && p != "identity" {
			return true
		}
	}
	return false
}

// joinHeaderValue 拼接同名 HTTP 头的全部取值（头可重复出现），用于 Content-Encoding 链式编码。
func joinHeaderValue(hs []harNameValue, name string) string {
	var parts []string
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			parts = append(parts, h.Value)
		}
	}
	return strings.Join(parts, ",")
}
