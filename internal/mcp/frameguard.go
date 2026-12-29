package mcp

// stdio frame guard：夹在真实 stdin/stdout 与 SDK IOTransport 之间。
// SDK 的 ioConn 对畸形帧/超大帧直接断连且不回错误帧；guard 逐行限长、
// 校验最小 JSON-RPC 信封，畸形行回明确错误帧后继续下一行，合法帧
// 原样转发 SDK。guard 错误帧与 SDK 出站帧共用同一把写锁，整帧写出，
// 不会交错串扰。范围刻意收窄：不做工具参数预校验（schema 校验仍由
// SDK 执行，出站时把其 validating 文本改写为既有错误信封），不拦截
// batch 数组（保留 SDK 对旧协议版本的 batch 语义）。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	mcpgo "github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxStdioFrameBytes 是入站单行帧上限（不含行尾 \n 与可选 \r）。
const maxStdioFrameBytes = 32 << 20

// guardShutdownWait 是 Server.Run 返回后等 guard 协程收尾的上限；
// stdout 被客户端堵死时 guard 可能卡在错误帧写出，此时不无限等，
// 进程退出路径不受影响。
const guardShutdownWait = 2 * time.Second

var mcpLoggingLevels = []string{
	"debug", "info", "notice", "warning",
	"error", "critical", "alert", "emergency",
}

// lockedFrameWriter 串行化全部出站帧（guard 错误帧 + SDK 帧）。
type lockedFrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedFrameWriter) writeFrame(frame []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(frame) > 0 {
		n, err := l.w.Write(frame)
		if n > 0 {
			frame = frame[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// guardedStdout 是 SDK 的 Writer：整帧经共享写锁写出，并把
// tools/call 参数 schema 校验失败的 SDK 文本改写为错误信封。
// Close 不关闭真实 stdout，与 StdioTransport 的 nopCloserWriter 一致。
type guardedStdout struct {
	out *lockedFrameWriter
}

func (g guardedStdout) Write(p []byte) (int, error) {
	if err := g.out.writeFrame(rewriteSchemaErrorFrame(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (guardedStdout) Close() error { return nil }

type frameGuard struct {
	in       io.Reader
	toSDK    *io.PipeWriter
	out      *lockedFrameWriter
	limit    int
	done     chan struct{}
	finished chan struct{}
}

func (g *frameGuard) stopped() bool {
	select {
	case <-g.done:
		return true
	default:
		return false
	}
}

// runGuardedServer 以 frame guard 包裹的 IOTransport 运行 Server。
// stdin 若为 io.ReadCloser，Run 返回后会被关闭以解除 guard 读阻塞，
// 与原 StdioTransport/IOTransport 由 SDK 关闭 Reader 的语义一致；
// stdout 永不关闭。
func runGuardedServer(ctx context.Context, srv *mcpgo.Server, stdin io.Reader, stdout io.Writer) error {
	return runGuardedServerLimit(ctx, srv, stdin, stdout, maxStdioFrameBytes)
}

func runGuardedServerLimit(ctx context.Context, srv *mcpgo.Server, stdin io.Reader, stdout io.Writer, limit int) error {
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	if stdout == nil {
		stdout = io.Discard
	}
	sdkR, sdkW := io.Pipe()
	out := &lockedFrameWriter{w: stdout}
	g := &frameGuard{
		in:       stdin,
		toSDK:    sdkW,
		out:      out,
		limit:    limit,
		done:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	go g.pump()
	// guard 已逐行限长，SDK 上限只作第二道防线并留行尾/读前余量，
	// 避免恰在上限的合法帧被 SDK 误杀断连。
	tr := &mcpgo.IOTransport{
		Reader:        sdkR,
		Writer:        guardedStdout{out: out},
		MaxLineLength: limit + (64 << 10),
	}
	err := srv.Run(ctx, tr)
	close(g.done)
	_ = sdkR.Close() // 解除 guard 向 SDK 转发时的阻塞
	if rc, ok := stdin.(io.ReadCloser); ok {
		_ = rc.Close() // 解除 guard 读 stdin 的阻塞（context 取消路径）
	}
	select {
	case <-g.finished:
	case <-time.After(guardShutdownWait):
	}
	return err
}

func (g *frameGuard) pump() {
	defer close(g.finished)
	var closeErr error
	defer func() {
		if closeErr != nil {
			_ = g.toSDK.CloseWithError(closeErr)
		} else {
			_ = g.toSDK.Close()
		}
	}()
	br := bufio.NewReaderSize(g.in, 64<<10)
	for {
		line, oversize, err := g.readLine(br)
		if err != nil && err != io.EOF {
			// 读错误（非 EOF）：丢弃半行，把错误传给 SDK 使 Run 返回。
			if !g.stopped() {
				closeErr = err
			}
			return
		}
		switch {
		case oversize:
			// 超长行剩余部分已在 readLine 内丢弃到行尾，此处回错误帧。
			if !g.stopped() {
				_ = g.out.writeFrame(rpcErrorFrame(nil, -32600,
					fmt.Sprintf("Invalid Request: frame exceeds %d byte limit", g.limit),
					map[string]any{"reason": "frame_too_large", "limit_bytes": g.limit}))
			}
		case len(bytes.TrimSpace(line)) == 0:
			// 空行/空白行跳过，无响应。
		default:
			if resp := guardCheckFrame(line); resp != nil {
				if !g.stopped() {
					_ = g.out.writeFrame(resp)
				}
			} else if _, werr := g.toSDK.Write(append(line, '\n')); werr != nil {
				return // SDK 已关闭（EOF/context 取消），静默收尾
			}
		}
		if err == io.EOF {
			// 半行 EOF 已按完整一行处理（合法转发/畸形回错误帧），
			// 随后关闭管道让 SDK 正常 EOF 退出。
			return
		}
	}
}

// readLine 读一整行（不含 \n 与可选尾随 \r）。超限行只保留判定所需
// 字节、其余丢弃到行尾，内存有界。返回 err=io.EOF 表示 line 是
// EOF 前的最后半行（可能为空）；其他 err 表示读失败。
func (g *frameGuard) readLine(br *bufio.Reader) (line []byte, oversize bool, err error) {
	var buf []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		content := frag
		if rerr == nil {
			content = frag[:len(frag)-1] // 去掉 \n
		}
		if !oversize {
			// 多留 1 字节容纳尾随 \r，strip 后再判限长。
			if room := g.limit + 1 - len(buf); len(content) > room {
				oversize = true
				buf = nil
			} else {
				buf = append(buf, content...)
			}
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if oversize {
			return nil, true, rerr
		}
		line = bytes.TrimSuffix(buf, []byte{'\r'})
		if len(line) > g.limit {
			return nil, true, rerr
		}
		return line, false, rerr
	}
}

// rpcErrorFrame 构造 JSON-RPC 错误帧（固定文案，绝不回显入站内容）。
func rpcErrorFrame(id json.RawMessage, code int, message string, data map[string]any) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	frame := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int            `json:"code"`
			Message string         `json:"message"`
			Data    map[string]any `json:"data,omitempty"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id}
	frame.Error.Code = code
	frame.Error.Message = message
	frame.Error.Data = data
	b, err := json.Marshal(frame)
	if err != nil { // 只含受控类型，不会失败；兜底固定帧
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}` + "\n")
	}
	return append(b, '\n')
}

// guardCheckFrame 校验单行帧：返回非 nil 表示 guard 直接回错误帧、
// 不转发 SDK；返回 nil 表示原样转发。
func guardCheckFrame(line []byte) []byte {
	trimmed := bytes.TrimSpace(line)
	if !json.Valid(trimmed) {
		return rpcErrorFrame(nil, -32700, "Parse error: invalid JSON frame",
			map[string]any{"reason": "invalid_json"})
	}
	switch trimmed[0] {
	case '[':
		if rest := bytes.TrimSpace(trimmed[1:]); len(rest) > 0 && rest[0] == ']' {
			return rpcErrorFrame(nil, -32600, "Invalid Request: empty batch",
				map[string]any{"reason": "invalid_request"})
		}
		return nil // 非空 batch 交 SDK（旧协议支持、新协议由 SDK 拒绝）
	case '{':
	default:
		return rpcErrorFrame(nil, -32600, "Invalid Request: frame must be a JSON-RPC object",
			map[string]any{"reason": "invalid_request"})
	}
	var env struct {
		JSONRPC json.RawMessage `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  json.RawMessage `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return rpcErrorFrame(nil, -32700, "Parse error: invalid JSON frame",
			map[string]any{"reason": "invalid_json"})
	}
	id, idValid, isCall := guardID(env.ID)
	if v, ok := rawString(env.JSONRPC); !ok || v != "2.0" {
		return rpcErrorFrame(id, -32600, "Invalid Request: jsonrpc must be \"2.0\"",
			map[string]any{"reason": "invalid_request"})
	}
	if env.ID != nil && !idValid {
		return rpcErrorFrame(nil, -32600, "Invalid Request: id must be a string, number or null",
			map[string]any{"reason": "invalid_request"})
	}
	if env.Method == nil {
		return nil // 响应帧/缺 method 帧交 SDK（既有行为：忽略）
	}
	method, ok := rawString(env.Method)
	if !ok {
		return rpcErrorFrame(id, -32600, "Invalid Request: method must be a string",
			map[string]any{"reason": "invalid_request"})
	}
	if !isCall {
		return nil // 通知不回响应，交 SDK 丢弃/处理
	}
	switch method {
	case "initialize":
		if field := checkInitializeParams(env.Params); field != "" {
			return rpcErrorFrame(env.ID, -32602,
				"Invalid params: initialize field has wrong type",
				map[string]any{"reason": "invalid_params", "field": field})
		}
	case "logging/setLevel":
		if field := checkSetLevelParams(env.Params); field != "" {
			data := map[string]any{"reason": "invalid_params", "field": field}
			if field == "level" {
				data["allowed_values"] = mcpLoggingLevels
			}
			message := "Invalid params: logging/setLevel level must be a valid MCP logging level"
			if field == "params" {
				message = "Invalid params: logging/setLevel params must be an object"
			}
			return rpcErrorFrame(env.ID, -32602, message, data)
		}
	}
	return nil
}

// guardID 判定 id：返回可回显的 id（无效/缺失为 null）、是否合法、
// 是否为请求（id 为字符串或数字；缺失/null 视为通知）。
func guardID(raw json.RawMessage) (id json.RawMessage, valid, isCall bool) {
	if raw == nil {
		return nil, true, false
	}
	trimmed := bytes.TrimSpace(raw)
	switch {
	case string(trimmed) == "null":
		return nil, true, false
	case len(trimmed) > 0 && trimmed[0] == '"':
		if _, ok := rawString(raw); ok {
			return raw, true, true
		}
	case len(trimmed) > 0 && (trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')):
		return raw, true, true
	}
	return nil, false, false
}

func rawString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func rawObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, false
	}
	return obj, true
}

func isRawArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

// metaProtocolVersion 取 params._meta 中的协议版本（2026 无状态协议
// 标记）；无则返回空串。initialize/setLevel 是旧协议方法，带新版
// _meta 时交 SDK 按新协议语义处理，guard 不抢答。
func metaProtocolVersion(params map[string]json.RawMessage) string {
	meta, ok := rawObject(params["_meta"])
	if !ok {
		return ""
	}
	v, _ := rawString(meta["io.modelcontextprotocol/protocolVersion"])
	return v
}

// checkInitializeParams 返回类型错误的字段名；空串表示放行。
// params 缺失放行（SDK 回 -32600 既有行为）；字段缺失放行（SDK
// 协商成功既有行为），只拦类型错（SDK 原回 code 0 并回显 params）。
func checkInitializeParams(params json.RawMessage) string {
	if params == nil {
		return ""
	}
	obj, ok := rawObject(params)
	if !ok {
		return "params"
	}
	if metaProtocolVersion(obj) >= "2026-07-28" {
		return ""
	}
	if v, present := obj["protocolVersion"]; present {
		if _, ok := rawString(v); !ok {
			return "protocolVersion"
		}
	}
	if v, present := obj["capabilities"]; present {
		if _, ok := rawObject(v); !ok {
			return "capabilities"
		}
	}
	if v, present := obj["clientInfo"]; present {
		ci, ok := rawObject(v)
		if !ok {
			return "clientInfo"
		}
		for _, f := range []string{"name", "version", "title", "websiteUrl"} {
			if fv, present := ci[f]; present {
				if _, ok := rawString(fv); !ok {
					return "clientInfo." + f
				}
			}
		}
		if fv, present := ci["icons"]; present && !isRawArray(fv) {
			return "clientInfo.icons"
		}
	}
	return ""
}

// checkSetLevelParams 返回类型/取值错误的字段名；空串表示放行。
// params 缺失放行（SDK 既有错误）；level 缺失/非字符串/非枚举拦截
// （SDK 原样接受任意 level 并存入会话状态）。
func checkSetLevelParams(params json.RawMessage) string {
	if params == nil {
		return ""
	}
	obj, ok := rawObject(params)
	if !ok {
		return "params"
	}
	if metaProtocolVersion(obj) >= "2026-07-28" {
		return ""
	}
	level, ok := rawString(obj["level"])
	if !ok {
		return "level"
	}
	for _, allowed := range mcpLoggingLevels {
		if level == allowed {
			return ""
		}
	}
	return "level"
}

// rewriteSchemaErrorFrame 把 SDK 出站帧中 tools/call 参数校验失败
// （isError=true + validating "arguments" 文本）改写为既有错误信封
// code=INVALID_ARGUMENT，保留 id 与 result 的其他字段，details 只含
// 固定 reason，不透传校验文本（可能含客户端提供的字段名/值）。
// SDK 每帧单次 Write（ioConn.Write），此处只处理单行帧；形态不符
// 一律原样返回，改写失败不影响原帧送达。
func rewriteSchemaErrorFrame(p []byte) []byte {
	trimmed := bytes.TrimRight(p, "\n")
	if len(trimmed) == 0 || bytes.Contains(trimmed, []byte{'\n'}) {
		return p
	}
	// 快速路径：无校验失败标记的大帧（tools/list、raw 结果）不做解析。
	if !bytes.Contains(trimmed, []byte(`validating \"arguments\":`)) &&
		!bytes.Contains(trimmed, []byte("json: cannot unmarshal")) {
		return p
	}
	if trimmed[0] == '[' { // 旧协议 batch 响应数组，逐元素改写
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return p
		}
		changed := false
		for i, elem := range elems {
			if rewritten := rewriteSchemaErrorSingle(elem); rewritten != nil {
				elems[i] = rewritten
				changed = true
			}
		}
		if !changed {
			return p
		}
		b, err := json.Marshal(elems)
		if err != nil {
			return p
		}
		return append(b, '\n')
	}
	if rewritten := rewriteSchemaErrorSingle(trimmed); rewritten != nil {
		return append(rewritten, '\n')
	}
	return p
}

// rewriteSchemaErrorSingle 改写单个响应帧；不匹配返回 nil。
func rewriteSchemaErrorSingle(frame []byte) []byte {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(frame, &top); err != nil {
		return nil
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(top["result"], &result); err != nil {
		return nil
	}
	if string(bytes.TrimSpace(result["isError"])) != "true" {
		return nil
	}
	var content []map[string]json.RawMessage
	if err := json.Unmarshal(result["content"], &content); err != nil || len(content) != 1 {
		return nil
	}
	text, ok := rawString(content[0]["text"])
	if !ok || (!strings.HasPrefix(text, `validating "arguments":`) &&
		!strings.HasPrefix(text, "json: cannot unmarshal")) {
		return nil
	}
	te := newToolError(errCodeInvalidArgument,
		map[string]any{"reason": "schema_validation"}, nil)
	envText := toolErrorResult(te).Content[0].(*mcpgo.TextContent).Text
	encoded, err := json.Marshal(envText)
	if err != nil {
		return nil
	}
	content[0]["text"] = encoded
	newContent, err := json.Marshal(content)
	if err != nil {
		return nil
	}
	result["content"] = newContent
	delete(result, "structuredContent")
	newResult, err := json.Marshal(result)
	if err != nil {
		return nil
	}
	top["result"] = newResult
	b, err := json.Marshal(top)
	if err != nil {
		return nil
	}
	return b
}
