package input

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// maxHARDetectBytes 是内容结构探测的最大扫描字节数（与单文件上限一致）。
// 超过该上限且无法判定格式时返回可解释错误，而不是静默当作非 HAR。
// 变量形式便于测试验证检测边界行为。
var maxHARDetectBytes int64 = maxFileSize

var errHARDetectLimit = errors.New("HAR 结构检测超过最大扫描上限")

// harProbeResult 是内容结构探测结果。
type harProbeResult struct {
	isHAR     bool
	ambiguous bool
	reason    string
}

// isHARPath 检查显式 HAR 扩展名（大小写不敏感）。
func isHARPath(source string) bool {
	return strings.EqualFold(filepath.Ext(source), ".har")
}

type countingReader struct {
	r     io.Reader
	n     int64
	limit int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n > c.limit {
		return 0, errHARDetectLimit
	}
	if rem := c.limit - c.n + 1; int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return n, errHARDetectLimit
	}
	return n, err
}

// probeHARReader 以流式 JSON 结构探测判断输入是否 HAR，不依赖固定前缀窗口。
// 只有同时满足 log 对象 + entries 数组，且具备 HAR 结构特征（log.version/
// creator/browser/pages 或 entry 含 request/response）时才判定为 HAR；
// 普通 JSON 配置即使出现 log/entries 字段也不会被误判。
func probeHARReader(r io.Reader) (harProbeResult, error) {
	cr := &countingReader{r: r, limit: maxHARDetectBytes}
	br := bufio.NewReaderSize(cr, 32*1024)
	if p, err := br.Peek(3); err == nil && bytes.Equal(p, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, errHARDetectLimit) {
			return harProbeResult{}, fmt.Errorf("无法识别输入格式: %w", errHARDetectLimit)
		}
		return harProbeResult{}, nil // 非 JSON/纯文本：走普通文本路径
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return harProbeResult{}, nil
	}
	sawLog := false
	ambiguous := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			if errors.Is(err, errHARDetectLimit) {
				return harProbeResult{}, fmt.Errorf("无法识别输入格式: %w", errHARDetectLimit)
			}
			if sawLog {
				return harProbeResult{}, fmt.Errorf("HAR 解析失败: %v", err)
			}
			return harProbeResult{}, nil
		}
		key, _ := kt.(string)
		if key != "log" {
			if err := skipJSONValue(dec); err != nil {
				if errors.Is(err, errHARDetectLimit) {
					return harProbeResult{}, fmt.Errorf("无法识别输入格式: %w", errHARDetectLimit)
				}
				return harProbeResult{}, nil
			}
			continue
		}
		sawLog = true
		res, err := probeHARLog(dec)
		if err != nil {
			if errors.Is(err, errHARDetectLimit) {
				return harProbeResult{}, fmt.Errorf("无法识别输入格式: %w", errHARDetectLimit)
			}
			return harProbeResult{}, fmt.Errorf("HAR 解析失败: %v", err)
		}
		if res.sawEntriesArray && (res.hasHAREntry || res.hasVersion || res.hasLogMeta) {
			return harProbeResult{isHAR: true}, nil
		}
		if res.sawEntriesArray {
			ambiguous = true
		}
		// 重复 log 键：第一个 log 不构成 HAR 时继续看后续 log，
		// 不得只看第一个就判定非 HAR（A-M15）。
	}
	if ambiguous {
		return harProbeResult{
			ambiguous: true,
			reason:    "检测到 log/entries 字段但缺少 HAR 结构特征（version/creator/browser/pages 或 request/response），按普通文本扫描",
		}, nil
	}
	return harProbeResult{}, nil
}

type logProbe struct {
	sawEntriesArray bool
	hasHAREntry     bool
	hasVersion      bool
	hasLogMeta      bool
}

func probeHARLog(dec *json.Decoder) (logProbe, error) {
	var out logProbe
	tok, err := dec.Token()
	if err != nil {
		return out, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		// log 不是对象：跳过其容器内容保持流同步（重复 log 仍可继续探测）。
		if err := skipValueRest(dec, tok); err != nil {
			return out, err
		}
		return out, nil
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return out, err
		}
		key, _ := kt.(string)
		switch key {
		case "version":
			vt, err := dec.Token()
			if err != nil {
				return out, err
			}
			if s, ok := vt.(string); ok && strings.TrimSpace(s) != "" {
				out.hasVersion = true
			} else if err := skipValueRest(dec, vt); err != nil {
				// version 为对象/数组时必须跳过其内容，否则内层键被当作
				// log 键解析导致结构失步（A-M15）。
				return out, err
			}
		case "creator", "browser", "pages":
			if err := skipJSONValue(dec); err != nil {
				return out, err
			}
			out.hasLogMeta = true
		case "entries":
			et, err := dec.Token()
			if err != nil {
				return out, err
			}
			if d, ok := et.(json.Delim); !ok || d != '[' {
				// entries 为对象等非数组容器时跳过其内容再继续，
				// 后续重复 entries 键仍可被识别（A-M15）。
				if err := skipValueRest(dec, et); err != nil {
					return out, err
				}
				continue
			}
			out.sawEntriesArray = true
			for dec.More() {
				item, err := dec.Token()
				if err != nil {
					return out, err
				}
				if d, ok := item.(json.Delim); ok {
					switch d {
					case '{':
						harLike, err := probeEntryObject(dec)
						if err != nil {
							return out, err
						}
						if harLike {
							out.hasHAREntry = true
						}
					case '[':
						if err := skipUntilClose(dec, ']'); err != nil {
							return out, err
						}
					}
					continue
				}
				// scalar entry（损坏/非 HAR 配置）：已消费。
			}
			// 消费 entries 数组结束符 ']'。
			if _, err := dec.Token(); err != nil {
				return out, err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return out, err
			}
		}
	}
	// 消费 log 对象结束符 '}'。
	if _, err := dec.Token(); err != nil {
		return out, err
	}
	return out, nil
}

func probeEntryObject(dec *json.Decoder) (bool, error) {
	harLike := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, _ := kt.(string)
		if key == "request" || key == "response" {
			harLike = true
		}
		if err := skipJSONValue(dec); err != nil {
			return false, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return false, err
	}
	return harLike, nil
}

func skipUntilClose(dec *json.Decoder, closeDelim json.Delim) error {
	for dec.More() {
		if err := skipJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	if err != nil {
		return err
	}
	_ = closeDelim
	return nil
}

// skipValueRest 在已消费某 JSON 值的首个 token 后，跳过该值剩余内容。
// 标量无剩余；容器递归跳过至对应闭合符。防止容器型字段使探测失步。
func skipValueRest(dec *json.Decoder, first json.Token) error {
	d, ok := first.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil { // key
				return err
			}
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}
