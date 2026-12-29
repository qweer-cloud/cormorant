package mcp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"cormorant/internal/service"
)

// cursorTimeLayout 与 SQLite 落库时间格式一致：UTC 固定 9 位纳秒定宽文本。
const cursorTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string {
	return t.UTC().Format(cursorTimeLayout)
}

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := formatTime(*t)
	return &s
}

// computeFilterHash 计算规范化过滤条件的完整 SHA-256 hex（D-11，不再 64 位截断）。
func computeFilterHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// cursorKey 进程随机游标签名密钥（D-11）：客户端无法自造游标跳页。
var cursorKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("mcp: 生成游标签名密钥失败")
	}
	return k
}()

func cursorMAC(p cursorPayload) string {
	mac := hmac.New(sha256.New, cursorKey)
	mac.Write([]byte(p.T + "\x00" + p.H + "\x00" + p.NS + "\x00" + p.ID))
	return hex.EncodeToString(mac.Sum(nil))
}

type cursorPayload struct {
	V   int    `json:"v"`
	T   string `json:"t"`
	H   string `json:"h"`
	NS  string `json:"ns"`
	ID  string `json:"id"`
	MAC string `json:"mac"`
}

// encodeCursor 编码不透明 keyset 游标（base64.RawURLEncoding 紧凑 JSON，无 padding）。
func encodeCursor(tool string, hash string, t time.Time, id string) string {
	p := cursorPayload{V: 2, T: tool, H: hash, NS: formatTime(t), ID: id}
	p.MAC = cursorMAC(p)
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func invalidCursorErr(reason string, cause error) *toolError {
	return newToolError("INVALID_CURSOR", map[string]any{"reason": reason}, cause)
}

// decodeCursor 解码并校验游标的版本、工具归属与过滤条件哈希绑定。
func decodeCursor(raw string, wantTool string, wantHash string) (time.Time, string, *toolError) {
	if raw == "" || len(raw) > 1024 {
		return time.Time{}, "", invalidCursorErr("malformed", nil)
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		b, err = base64.URLEncoding.DecodeString(raw)
		if err != nil {
			return time.Time{}, "", invalidCursorErr("malformed", err)
		}
	}
	var p cursorPayload
	if err := json.Unmarshal(b, &p); err != nil {
		return time.Time{}, "", invalidCursorErr("malformed", err)
	}
	if p.V != 2 || p.ID == "" {
		return time.Time{}, "", invalidCursorErr("malformed", nil)
	}
	if !hmac.Equal([]byte(p.MAC), []byte(cursorMAC(p))) {
		return time.Time{}, "", invalidCursorErr("bad_signature", nil)
	}
	t, err := time.Parse(cursorTimeLayout, p.NS)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, p.NS)
		if err != nil {
			return time.Time{}, "", invalidCursorErr("malformed", err)
		}
	}
	if p.T != wantTool {
		return time.Time{}, "", invalidCursorErr("wrong_tool", nil)
	}
	if p.H != wantHash {
		return time.Time{}, "", invalidCursorErr("filter_changed", nil)
	}
	return t, p.ID, nil
}

// keysetStartIndexTasks 在已按 (CreatedAt DESC, ID DESC) 排序的 buf 上定位第一个严格后继元素。
func keysetStartIndexTasks(buf []service.TaskSummary, t time.Time, id string) int {
	return sort.Search(len(buf), func(i int) bool {
		item := buf[i]
		return item.CreatedAt.Before(t) || (item.CreatedAt.Equal(t) && string(item.ID) < id)
	})
}

// keysetStartIndexFindings 在已按 (FoundAt ASC, ID ASC) 排序的 buf 上定位第一个严格后继元素。
func keysetStartIndexFindings(buf []service.FindingDTO, t time.Time, id string) int {
	return sort.Search(len(buf), func(i int) bool {
		item := buf[i]
		return item.FoundAt.After(t) || (item.FoundAt.Equal(t) && string(item.ID) > id)
	})
}
