package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// auditSink 是 Backend 依赖的审计器接口（*fileAuditSink 实现它）。
type auditSink interface {
	// AppendAndSync 接收完整 JSON 对象字节，内部统一保证恰好一个结尾换行。
	// 仅当该行完整写入、Sync 成功、数据句柄关闭且文件锁正常释放时返回 nil。
	AppendAndSync(line []byte) error
}

// auditRecord 是零秘密的放行审计 JSONL 记录（字段名严格对应设计契约）。
type auditRecord struct {
	Ts                   string   `json:"ts"`
	RequestID            string   `json:"request_id"`
	Tool                 string   `json:"tool"`
	GrantedScope         string   `json:"granted_scope"`
	Decision             string   `json:"decision"`
	TargetTaskID         string   `json:"target_task_id"`
	TargetFindingID      string   `json:"target_finding_id"`
	TargetEvidenceID     string   `json:"target_evidence_id"`
	FieldsReturned       []string `json:"fields_returned"`
	ItemCount            int      `json:"item_count"`
	ContextCharsReturned int      `json:"context_chars_returned"`
	ContextTruncated     bool     `json:"context_truncated"`
	ErrorCode            string   `json:"error_code"`
	// D-08 可追溯扩展（omitempty，旧记录兼容）：披露对象集合哈希、
	// req_url 字符数、哈希链（prev_hash/record_hash 由 sink 填充）。
	TargetIDsHash string `json:"target_ids_hash,omitempty"`
	ReqURLChars   int    `json:"req_url_chars,omitempty"`
	PrevHash      string `json:"prev_hash,omitempty"`
	RecordHash    string `json:"record_hash,omitempty"`
}

const (
	auditTailChunkSize   = 64 * 1024
	maxAuditLineBytes    = 64 * 1024 // 单行硬上限，防无换行填充内存膨胀（D-06）
	// 多实例共库后审计锁竞争更常见：退避重试约 3s 再报 AUDIT_UNAVAILABLE。
	auditLockRetryMax    = 60
	auditLockRetryWait   = 50 * time.Millisecond
	auditStartupLockWait = 2 * time.Second
	maxSeqMoveAttempts   = 16
	maxArchiveSeq        = 999999
)

// fileAuditSink 严格实现模型 B：auditMu 与长驻 lockF 配对，每次临界期由单一所有者收尾。
// 结构体中仅允许下列 11 个私有函数值注入字段，不得再新增第 12 个函数字段。
type fileAuditSink struct {
	auditMu           sync.Mutex
	lockF             *os.File
	lockPath          string
	activePath        string
	auditDir          string
	activeBase        string
	ext               string
	maxAuditBytes     int64
	keepAuditFiles    int
	archiveRe         *regexp.Regexp
	customExistingDir bool
	poisoned          bool
	closed            bool
	lockFirstFail     int64
	lockRetries       int64
	stderr            io.Writer
	// D-06 增量校验缓存：已校验前缀长度与其尾行哈希；追加只校验新增部分。
	verifiedSize int64
	verifiedHash string
	lastHash     string // 哈希链尾（D-08）

	openAppendFn          func(string) (*os.File, error)
	openCreateExclusiveFn func(string) (*os.File, error)
	writeFn               func(*os.File, []byte) (int, error)
	readAtFn              func(*os.File, []byte, int64) (int, error)
	syncFn                func(*os.File) error
	truncateFn            func(*os.File, int64) error
	moveNoReplaceFn       func(string, string) error
	setFileDACLFn         func(string) error
	verifyFileDACLFn      func(string) error
	removeFn              func(string) error
	unlockFn              func(*os.File) error
}

func defaultAuditFunctions(s *fileAuditSink) {
	s.openAppendFn = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR, 0o600)
	}
	s.openCreateExclusiveFn = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	}
	s.writeFn = func(f *os.File, b []byte) (int, error) { return f.Write(b) }
	s.readAtFn = func(f *os.File, b []byte, off int64) (int, error) { return f.ReadAt(b, off) }
	s.syncFn = func(f *os.File) error { return f.Sync() }
	s.truncateFn = func(f *os.File, size int64) error { return f.Truncate(size) }
	s.moveNoReplaceFn = moveFileNoReplace
	s.setFileDACLFn = applyProtectedFileDACL
	s.verifyFileDACLFn = checkProtectedFileDACL
	s.removeFn = os.Remove
	s.unlockFn = unlockAuditHandle
}

func newFileAuditSink(activePath string, maxAuditBytes int64, keepAuditFiles int, customExistingDir bool) (*fileAuditSink, error) {
	if strings.TrimSpace(activePath) == "" {
		return nil, errors.New("audit active path is empty")
	}
	if maxAuditBytes <= 0 {
		return nil, errors.New("audit max bytes must be positive")
	}
	absPath, err := filepath.Abs(activePath)
	if err != nil {
		return nil, err
	}
	absPath = filepath.Clean(absPath)
	if keepAuditFiles < 0 {
		keepAuditFiles = 0
	}
	activeName := filepath.Base(absPath)
	ext := filepath.Ext(activeName)
	if ext == "" {
		ext = ".jsonl"
	}
	activeBase := strings.TrimSuffix(activeName, filepath.Ext(activeName))
	s := &fileAuditSink{
		activePath:        absPath,
		auditDir:          filepath.Dir(absPath),
		activeBase:        activeBase,
		ext:               ext,
		maxAuditBytes:     maxAuditBytes,
		keepAuditFiles:    keepAuditFiles,
		archiveRe:         regexp.MustCompile("^" + regexp.QuoteMeta(activeBase) + "-\\d{8}T\\d{6}\\.(\\d{6,})" + regexp.QuoteMeta(ext) + "$"),
		customExistingDir: customExistingDir,
	}
	s.lockPath = filepath.Join(s.auditDir, ".audit.lock")
	defaultAuditFunctions(s)
	if err := s.initAndRecover(); err != nil {
		return nil, err
	}
	return s, nil
}

func isRegularFileInfo(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	m := fi.Mode()
	return m.IsRegular() && m&os.ModeSymlink == 0 && m&os.ModeIrregular == 0
}

func isRealDirInfo(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	m := fi.Mode()
	return m.IsDir() && m&os.ModeSymlink == 0 && m&os.ModeIrregular == 0
}

func (s *fileAuditSink) prepareAuditDir() error {
	fi, err := os.Lstat(s.auditDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(s.auditDir, 0o700); err != nil {
			return err
		}
		return applyProtectedDirDACL(s.auditDir)
	}
	if !isRealDirInfo(fi) {
		return errors.New("audit directory is not a regular directory")
	}
	if s.customExistingDir {
		return checkCustomDirSecurity(s.auditDir)
	}
	return applyProtectedDirDACL(s.auditDir)
}

func (s *fileAuditSink) closeStartupLockFile() {
	if s.lockF != nil {
		_ = s.lockF.Close()
		s.lockF = nil
	}
}

// initAndRecover 执行启动目录/锁文件准备、启动独占锁与锁内完整恢复。
func (s *fileAuditSink) initAndRecover() error {
	if s.archiveRe == nil {
		activeName := filepath.Base(s.activePath)
		ext := s.ext
		if ext == "" {
			ext = filepath.Ext(activeName)
			if ext == "" {
				ext = ".jsonl"
			}
			s.ext = ext
		}
		s.activeBase = strings.TrimSuffix(activeName, filepath.Ext(activeName))
		s.archiveRe = regexp.MustCompile("^" + regexp.QuoteMeta(s.activeBase) + "-\\d{8}T\\d{6}\\.(\\d{6,})" + regexp.QuoteMeta(ext) + "$")
	}
	if s.auditDir == "" {
		s.auditDir = filepath.Dir(s.activePath)
	}
	if s.lockPath == "" {
		s.lockPath = filepath.Join(s.auditDir, ".audit.lock")
	}
	if err := s.prepareAuditDir(); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.lockPath); err == nil {
		if !isRegularFileInfo(fi) {
			return errors.New("audit lock path is not a regular file")
		}
		if err := applyProtectedFileDACL(s.lockPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	lockF, err := os.OpenFile(s.lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	s.lockF = lockF
	fiAfter, err := os.Lstat(s.lockPath)
	if err != nil || !isRegularFileInfo(fiAfter) {
		s.closeStartupLockFile()
		if err != nil {
			return err
		}
		return errors.New("audit lock file changed type during open")
	}
	if err := applyProtectedFileDACL(s.lockPath); err != nil {
		s.closeStartupLockFile()
		return err
	}
	if err := lockAuditStartupHandle(s.lockF, auditStartupLockWait); err != nil {
		s.closeStartupLockFile()
		return err
	}

	abortStartup := func(stage string, cause error) error {
		_ = s.unlockFn(s.lockF)
		s.closeStartupLockFile()
		return newAuditError(stage, cause)
	}

	activeExists := false
	fiActive, errActive := os.Lstat(s.activePath)
	switch {
	case errActive == nil:
		if !isRegularFileInfo(fiActive) {
			return abortStartup("open", errors.New("active audit path is not a regular file"))
		}
		activeExists = true
		if err := s.setFileDACLFn(s.activePath); err != nil {
			return abortStartup("acl", err)
		}
		if err := s.verifyFileDACLFn(s.activePath); err != nil {
			return abortStartup("acl", err)
		}
	case errors.Is(errActive, os.ErrNotExist):
		activeExists = false
	default:
		return abortStartup("open", errActive)
	}

	entries, errRead := os.ReadDir(s.auditDir)
	if errRead != nil {
		return abortStartup("open", errRead)
	}
	for _, ent := range entries {
		name := ent.Name()
		if !s.archiveRe.MatchString(name) {
			continue
		}
		p := filepath.Join(s.auditDir, name)
		fi, errL := os.Lstat(p)
		if errL != nil || !isRegularFileInfo(fi) {
			if errL == nil {
				errL = errors.New("archive path is not a regular file")
			}
			return abortStartup("acl", errL)
		}
		if err := s.setFileDACLFn(p); err != nil {
			return abortStartup("acl", err)
		}
		if err := s.verifyFileDACLFn(p); err != nil {
			return abortStartup("acl", err)
		}
	}

	if activeExists {
		f, errO := s.openAppendFn(s.activePath)
		if errO != nil || f == nil {
			if errO == nil {
				errO = errors.New("open active file returned nil handle")
			}
			return abortStartup("open", errO)
		}
		st, errSt := f.Stat()
		if errSt != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			if errSt == nil {
				errSt = errors.New("active file handle stat not regular")
			}
			return abortStartup("open", errSt)
		}
		_, errTail := s.checkAndRepairTailLocked(f, st.Size())
		clErr := f.Close()
		if errTail != nil {
			return abortStartup("tail", errTail)
		}
		if clErr != nil {
			return abortStartup("close", clErr)
		}
	}

	if uErr := s.unlockFn(s.lockF); uErr != nil {
		s.closeStartupLockFile()
		return newAuditError("lock", uErr)
	}
	s.poisoned = false
	return nil
}

// checkAndRepairTailLocked 只能在调用方已持有 auditMu 与 .audit.lock 时调用。
//
// D-06 增量校验：已校验前缀（verifiedSize + 尾哈希）未变时只校验新增字节，
// 避免每次追加 O(n) 全文件扫描形成 O(n²)；文件变小或前缀哈希不符时全量校验。
// 单行超过 maxAuditLineBytes 直接报错（防无换行填充无界内存）。
func (s *fileAuditSink) checkAndRepairTailLocked(f *os.File, curSize int64) (int64, error) {
	if curSize < 0 {
		return 0, errors.New("negative audit file size")
	}
	if curSize == 0 {
		s.verifiedSize = 0
		s.verifiedHash = ""
		return 0, nil
	}
	start := int64(0)
	if s.verifiedSize > 0 && s.verifiedSize <= curSize {
		// 复核已校验前缀的尾行哈希未被外部改写。
		if h, err := s.tailHashLocked(f, s.verifiedSize); err == nil && h == s.verifiedHash {
			start = s.verifiedSize
		}
	}
	if start == curSize {
		return curSize, nil
	}
	buf := make([]byte, auditTailChunkSize)
	lineBuf := make([]byte, 0, 1024)
	lastNL := start - 1
	var bLast byte
	var lastLine []byte
	for off := start; off < curSize; {
		want := int64(len(buf))
		if rem := curSize - off; rem < want {
			want = rem
		}
		n, rerr := s.readAtFn(f, buf[:int(want)], off)
		if n < 0 || int64(n) > want {
			return 0, errors.New("invalid readAt count during tail check")
		}
		if rerr != nil && !(errors.Is(rerr, io.EOF) && int64(n) == want) {
			return 0, rerr
		}
		if int64(n) != want {
			return 0, io.ErrUnexpectedEOF
		}
		for i := 0; i < n; i++ {
			b := buf[i]
			bLast = b
			if b == '\n' {
				raw := bytes.TrimSpace(lineBuf)
				var m map[string]any
				if len(raw) == 0 || json.Unmarshal(raw, &m) != nil || m == nil {
					return 0, errors.New("non-tail audit line is not a valid JSON object")
				}
				lastLine = append(lastLine[:0], raw...)
				lineBuf = lineBuf[:0]
				lastNL = off + int64(i)
			} else {
				lineBuf = append(lineBuf, b)
				if len(lineBuf) > maxAuditLineBytes {
					return 0, errors.New("audit line exceeds maximum length")
				}
			}
		}
		off += int64(n)
	}
	if bLast == '\n' {
		s.verifiedSize = curSize
		if len(lastLine) > 0 {
			sum := sha256.Sum256(lastLine)
			s.verifiedHash = hex.EncodeToString(sum[:])
			s.lastHash = s.verifiedHash
		}
		return curSize, nil
	}
	targetSize := lastNL + 1
	if err := s.truncateFn(f, targetSize); err != nil {
		return 0, err
	}
	if err := s.syncFn(f); err != nil {
		return 0, err
	}
	s.verifiedSize = targetSize
	if len(lastLine) > 0 {
		sum := sha256.Sum256(lastLine)
		s.verifiedHash = hex.EncodeToString(sum[:])
		s.lastHash = s.verifiedHash
	}
	return targetSize, nil
}

// tailHashLocked 读取已校验前缀最后一行并返回其 SHA-256（只读尾部窗口）。
func (s *fileAuditSink) tailHashLocked(f *os.File, size int64) (string, error) {
	if size == 0 {
		return "", nil
	}
	window := int64(maxAuditLineBytes + 1)
	if window > size {
		window = size
	}
	buf := make([]byte, window)
	n, err := s.readAtFn(f, buf, size-window)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	buf = buf[:n]
	// 最后一行：去掉结尾换行后取最后一个换行之后内容。
	trimmed := bytes.TrimRight(buf, "\n")
	if idx := bytes.LastIndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	sum := sha256.Sum256(bytes.TrimSpace(trimmed))
	return hex.EncodeToString(sum[:]), nil
}

func (s *fileAuditSink) AppendAndSync(line []byte) error {
	return s.AppendAndSyncContext(context.Background(), line)
}

// Available 预检审计可用性（D-09：副作用前调用）。
func (s *fileAuditSink) Available() error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.poisoned {
		return newAuditError("tail", errors.New("audit sink is poisoned"))
	}
	if s.closed || s.lockF == nil {
		return newAuditError("open", errors.New("audit sink is closed"))
	}
	return nil
}

// AppendAndSyncContext 带上下文的审计追加（D-06）：锁重试等待尊重 ctx，
// 入口与加锁后均检查 ctx，超时不写半行。
func (s *fileAuditSink) AppendAndSyncContext(ctx context.Context, line []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return newAuditError("lock", err)
	}
	if len(line) > maxAuditLineBytes {
		return newAuditError("write", errors.New("audit line exceeds maximum length"))
	}
	trimmed := bytes.TrimRight(line, "\n")
	fullLine := make([]byte, 0, len(trimmed)+1)
	fullLine = append(fullLine, trimmed...)
	fullLine = append(fullLine, '\n')

	s.auditMu.Lock()
	if s.poisoned {
		s.auditMu.Unlock()
		return newAuditError("tail", errors.New("audit sink is poisoned"))
	}
	if s.closed || s.lockF == nil {
		s.auditMu.Unlock()
		return newAuditError("open", errors.New("audit sink is closed"))
	}

	lockErr := lockAuditHandle(s.lockF)
	if lockErr != nil {
		s.lockFirstFail++
		for retry := 0; retry < auditLockRetryMax && isLockConflictErr(lockErr); retry++ {
			select {
			case <-ctx.Done():
				s.auditMu.Unlock()
				return newAuditError("lock", ctx.Err())
			case <-time.After(auditLockRetryWait):
			}
			s.lockRetries++
			lockErr = lockAuditHandle(s.lockF)
			if lockErr == nil {
				break
			}
		}
		if lockErr != nil {
			s.auditMu.Unlock()
			return newAuditError("lock", lockErr)
		}
	}

	// finishOwned 是普通路径唯一收尾块：先关数据句柄，再一次 unlockFn、一次 auditMu.Unlock。
	finishOwned := func(f *os.File, fClosed bool, resStage string, needPoison bool, cause error) error {
		if f != nil && !fClosed {
			if clErr := f.Close(); clErr != nil && resStage == "" {
				resStage = "close"
				cause = clErr
			}
		}
		if uErr := s.unlockFn(s.lockF); uErr != nil {
			needPoison = true
			resStage = "lock"
			cause = uErr
		}
		if needPoison {
			s.poisoned = true
		}
		s.auditMu.Unlock()
		if resStage == "" {
			return nil
		}
		return newAuditError(resStage, cause)
	}

	// 步骤 1：锁内存在性、普通文件与 reparse 检查，缺失时排他新建并设 DACL。
	fi, errStat := os.Lstat(s.activePath)
	if errStat == nil {
		if !isRegularFileInfo(fi) {
			return finishOwned(nil, false, "open", false, errors.New("active audit path is not a regular file"))
		}
	} else if errors.Is(errStat, os.ErrNotExist) {
		fCreate, errC := s.openCreateExclusiveFn(s.activePath)
		if errC != nil || fCreate == nil {
			if errC == nil {
				errC = errors.New("exclusive create returned nil file")
			}
			return finishOwned(nil, false, "open", false, errC)
		}
		if errD := s.setFileDACLFn(s.activePath); errD != nil {
			_ = fCreate.Close()
			needPoison := true
			if fiNew, lerr := os.Lstat(s.activePath); lerr == nil && isRegularFileInfo(fiNew) && fiNew.Size() == 0 {
				if rerr := s.removeFn(s.activePath); rerr == nil {
					if _, lerr2 := os.Lstat(s.activePath); errors.Is(lerr2, os.ErrNotExist) {
						needPoison = false
					}
				}
			}
			return finishOwned(nil, true, "acl", needPoison, errD)
		}
		if clErr := fCreate.Close(); clErr != nil {
			return finishOwned(nil, true, "open", false, clErr)
		}
	} else {
		return finishOwned(nil, false, "open", false, errStat)
	}

	// D-17：每次追加前复查审计目录 DACL（启动后漂移可检出）。
	if s.customExistingDir {
		if err := checkCustomDirSecurity(s.auditDir); err != nil {
			return finishOwned(nil, false, "acl", false, err)
		}
	}
	// 步骤 2：每次追加前只读 DACL 验证，不合规则重设并回读一次。
	if errV := s.verifyFileDACLFn(s.activePath); errV != nil {
		if errS := s.setFileDACLFn(s.activePath); errS != nil {
			return finishOwned(nil, false, "acl", false, errS)
		}
	}

	// 步骤 3：以可读写非追加方式打开活跃句柄并取实时大小。
	f, errO := s.openAppendFn(s.activePath)
	if errO != nil || f == nil {
		if errO == nil {
			errO = errors.New("open append returned nil file")
		}
		return finishOwned(nil, false, "open", false, errO)
	}
	st, errSt := f.Stat()
	if errSt != nil || !st.Mode().IsRegular() {
		if errSt == nil {
			errSt = errors.New("opened active handle is not a regular file")
		}
		return finishOwned(f, false, "open", false, errSt)
	}
	curSize := st.Size()

	// 步骤 4：尾部完整性与半行修复。
	newSize, errTail := s.checkAndRepairTailLocked(f, curSize)
	if errTail != nil {
		return finishOwned(f, false, "tail", true, errTail)
	}
	curSize = newSize

	// D-08 哈希链：注入 prev_hash 与 record_hash（同用户改写可检出）。
	fullLine = s.injectHashChainLocked(fullLine)

	// 步骤 5：互斥分叉——轮转所有权完整移交 rotateLocked，调用方直接返回。
	if curSize+int64(len(fullLine)) > s.maxAuditBytes {
		return s.rotateLocked(f, fullLine)
	}

	// 普通非轮转分支：Seek -> Write（失败同句柄回滚）-> Sync -> finishOwned。
	pos, errS := f.Seek(0, io.SeekEnd)
	if errS != nil || pos < 0 {
		if errS == nil {
			errS = errors.New("seek end returned negative offset")
		}
		return finishOwned(f, false, "seek", false, errS)
	}
	writeStart := pos
	n, errW := s.writeFn(f, fullLine)
	if errW != nil || n != len(fullLine) {
		if errW == nil {
			errW = io.ErrShortWrite
		}
		errTr := s.truncateFn(f, writeStart)
		var errSy error
		if errTr == nil {
			errSy = s.syncFn(f)
		}
		needPoison := errTr != nil || errSy != nil
		cause := errW
		if errTr != nil {
			cause = errTr
		} else if errSy != nil {
			cause = errSy
		}
		return finishOwned(f, false, "write", needPoison, cause)
	}
	if syErr := s.syncFn(f); syErr != nil {
		// D-27：Sync 失败回滚已写行，避免“已放行但未披露”记录与重试重复。
		errTr := s.truncateFn(f, writeStart)
		var errSy error
		if errTr == nil {
			errSy = s.syncFn(f)
		}
		needPoison := errTr != nil || errSy != nil
		return finishOwned(f, false, "sync", needPoison, syErr)
	}
	s.verifiedSize = writeStart + int64(len(fullLine))
	{
		sum := sha256.Sum256(bytes.TrimSpace(fullLine))
		s.verifiedHash = hex.EncodeToString(sum[:])
		s.lastHash = s.verifiedHash
	}
	return finishOwned(f, false, "", false, nil)
}

// injectHashChainLocked 为审计行注入哈希链字段；解析失败时原样返回
// （上层已保证 JSON 对象）。调用方持有 auditMu 与文件锁。
func (s *fileAuditSink) injectHashChainLocked(line []byte) []byte {
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil || m == nil {
		return line
	}
	if _, ok := m["prev_hash"]; !ok && s.lastHash != "" {
		m["prev_hash"] = s.lastHash
	}
	delete(m, "record_hash")
	canon, err := json.Marshal(m)
	if err != nil {
		return line
	}
	sum := sha256.Sum256(canon)
	m["record_hash"] = hex.EncodeToString(sum[:])
	out, err := json.Marshal(m)
	if err != nil {
		return line
	}
	return append(out, '\n')
}

// SetStderr 设置诊断输出（D-21：不再直写 os.Stderr）。
func (s *fileAuditSink) SetStderr(w io.Writer) {
	s.auditMu.Lock()
	s.stderr = w
	s.auditMu.Unlock()
}

func (s *fileAuditSink) diagWriter() io.Writer {
	if s.stderr != nil {
		return s.stderr
	}
	return os.Stderr
}

func (s *fileAuditSink) scanMaxArchiveSeq() (int, error) {
	entries, err := os.ReadDir(s.auditDir)
	if err != nil {
		return 0, err
	}
	maxSeq := 0
	for _, ent := range entries {
		m := s.archiveRe.FindStringSubmatch(ent.Name())
		if m == nil {
			continue
		}
		seq, errA := strconv.Atoi(m[1])
		if errA != nil {
			continue
		}
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	return maxSeq, nil
}

func (s *fileAuditSink) cleanupExpiredArchives() {
	type archiveItem struct {
		name string
		seq  int
	}
	entries, err := os.ReadDir(s.auditDir)
	if err != nil {
		fmt.Fprintln(s.diagWriter(), "mcp-audit: expired archive cleanup failed")
		return
	}
	items := make([]archiveItem, 0, len(entries))
	for _, ent := range entries {
		m := s.archiveRe.FindStringSubmatch(ent.Name())
		if m == nil {
			continue
		}
		p := filepath.Join(s.auditDir, ent.Name())
		fi, errL := os.Lstat(p)
		if errL != nil || !isRegularFileInfo(fi) {
			continue
		}
		seq, errA := strconv.Atoi(m[1])
		if errA != nil {
			continue
		}
		items = append(items, archiveItem{name: ent.Name(), seq: seq})
	}
	if len(items) <= s.keepAuditFiles {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].seq != items[j].seq {
			return items[i].seq < items[j].seq
		}
		return items[i].name < items[j].name
	})
	removeN := len(items) - s.keepAuditFiles
	for i := 0; i < removeN; i++ {
		p := filepath.Join(s.auditDir, items[i].name)
		if p == s.activePath || p == s.lockPath || filepath.Dir(p) != s.auditDir || !s.archiveRe.MatchString(items[i].name) {
			continue
		}
		if err := s.removeFn(p); err != nil {
			fmt.Fprintln(s.diagWriter(), "mcp-audit: expired archive cleanup failed")
		}
	}
}

// rotateLocked 接管 oldF、auditMu 与 .audit.lock 的全部所有权；仅通过 finishRotate 收尾。
func (s *fileAuditSink) rotateLocked(oldF *os.File, line []byte) error {
	oldOpen := oldF != nil
	newF := (*os.File)(nil)
	newOpen := false
	finalStage := ""
	needPoison := false
	finished := false
	var cause error
	var result error

	finishRotate := func() error {
		if finished {
			return result
		}
		finished = true
		if newOpen && newF != nil {
			clErr := newF.Close()
			newOpen = false
			newF = nil
			if clErr != nil && finalStage == "" {
				finalStage = "close"
				cause = clErr
			}
		}
		if oldOpen && oldF != nil {
			clErr := oldF.Close()
			oldOpen = false
			if clErr != nil && finalStage == "" {
				finalStage = "close"
				cause = clErr
			}
		}
		uErr := s.unlockFn(s.lockF)
		if uErr != nil {
			needPoison = true
			finalStage = "lock"
			cause = uErr
		}
		if needPoison {
			s.poisoned = true
		}
		s.auditMu.Unlock()
		if finalStage == "" {
			result = nil
		} else {
			result = newAuditError(finalStage, cause)
		}
		return result
	}

	// 1. 轮转前旧句柄尾部完整性检查与修复。
	st, errStat := oldF.Stat()
	if errStat != nil {
		needPoison = true
		finalStage = "tail"
		cause = errStat
		return finishRotate()
	}
	if _, errTail := s.checkAndRepairTailLocked(oldF, st.Size()); errTail != nil {
		needPoison = true
		finalStage = "tail"
		cause = errTail
		return finishRotate()
	}

	// 2. 归档前源活跃文件 DACL 只读复核。
	if errV := s.verifyFileDACLFn(s.activePath); errV != nil {
		finalStage = "acl"
		cause = errV
		return finishRotate()
	}

	// 3. 唯一一次关闭旧数据句柄。
	clOld := oldF.Close()
	oldOpen = false
	if clOld != nil {
		finalStage = "close"
		cause = clOld
		return finishRotate()
	}

	// 4. 锁内扫描序号并以 moveNoReplaceFn 防覆盖移动。
	maxSeq, errScan := s.scanMaxArchiveSeq()
	if errScan != nil {
		finalStage = "rotate_rename"
		cause = errScan
		return finishRotate()
	}
	seq := maxSeq + 1
	moved := false
	for attempt := 0; attempt < maxSeqMoveAttempts; attempt++ { // D-20：序号可超过 999999（%06d 自然扩宽）
		ts := time.Now().UTC().Format("20060102T150405")
		candidate := filepath.Join(s.auditDir, fmt.Sprintf("%s-%s.%06d%s", s.activeBase, ts, seq, s.ext))
		errM := s.moveNoReplaceFn(s.activePath, candidate)
		if errM == nil {
			moved = true
			break
		}
		if isTargetExistsErr(errM) {
			seq++
			continue
		}
		if isSharingViolationErr(errM) {
			for retry := 0; retry < 2; retry++ {
				time.Sleep(auditLockRetryWait)
				errM = s.moveNoReplaceFn(s.activePath, candidate)
				if errM == nil {
					break
				}
				if isTargetExistsErr(errM) {
					break
				}
			}
			if errM == nil {
				moved = true
				break
			}
			if isTargetExistsErr(errM) {
				seq++
				continue
			}
		}
		break
	}
	if !moved {
		finalStage = "rotate_rename"
		if cause == nil {
			cause = errors.New("archive move failed")
		}
		return finishRotate()
	}

	// 5. 新建活跃文件、设置 DACL、关闭创建句柄并重开 O_RDWR 句柄。
	fCreate, errC := s.openCreateExclusiveFn(s.activePath)
	if errC != nil || fCreate == nil {
		if errC == nil {
			errC = errors.New("exclusive create returned nil file")
		}
		finalStage = "rotate_create"
		cause = errC
		return finishRotate()
	}
	if errD := s.setFileDACLFn(s.activePath); errD != nil {
		_ = fCreate.Close()
		fCreate = nil
		needPoison = true
		if fiNew, lerr := os.Lstat(s.activePath); lerr == nil && isRegularFileInfo(fiNew) && fiNew.Size() == 0 {
			if rerr := s.removeFn(s.activePath); rerr == nil {
				if _, lerr2 := os.Lstat(s.activePath); errors.Is(lerr2, os.ErrNotExist) {
					needPoison = false
				}
			}
		}
		finalStage = "acl"
		cause = errD
		return finishRotate()
	}
	if clErr := fCreate.Close(); clErr != nil {
		fCreate = nil
		finalStage = "rotate_create"
		cause = clErr
		return finishRotate()
	}
	fCreate = nil

	fNewOpened, errO := s.openAppendFn(s.activePath)
	if errO == nil && fNewOpened != nil {
		newF = fNewOpened
		newOpen = true
	} else {
		if errO == nil {
			errO = errors.New("reopen returned nil file")
		}
		finalStage = "rotate_reopen"
		cause = errO
		return finishRotate()
	}
	stNew, errStN := newF.Stat()
	fiNewL, errLNew := os.Lstat(s.activePath)
	if errStN != nil || !stNew.Mode().IsRegular() || stNew.Size() != 0 || errLNew != nil || !isRegularFileInfo(fiNewL) {
		finalStage = "rotate_reopen"
		if errStN != nil {
			cause = errStN
		} else if errLNew != nil {
			cause = errLNew
		} else {
			cause = errors.New("reopened active file check failed")
		}
		return finishRotate()
	}
	if errV2 := s.verifyFileDACLFn(s.activePath); errV2 != nil {
		finalStage = "rotate_reopen"
		cause = errV2
		return finishRotate()
	}

	// 6. 超龄归档清理失败仅 stderr 告警，不阻断当前行写入。
	s.cleanupExpiredArchives()

	// 7. 在 rotateLocked 内对当前行唯一一次 Seek/Write/Sync/Close。
	pos, errS := newF.Seek(0, io.SeekEnd)
	if errS != nil || pos < 0 {
		if errS == nil {
			errS = errors.New("seek end on new active file returned negative offset")
		}
		finalStage = "seek"
		cause = errS
		return finishRotate()
	}
	writeStart := pos
	n, errW := s.writeFn(newF, line)
	if errW != nil || n != len(line) {
		if errW == nil {
			errW = io.ErrShortWrite
		}
		errTr := s.truncateFn(newF, writeStart)
		var errSy error
		if errTr == nil {
			errSy = s.syncFn(newF)
		}
		if errTr != nil || errSy != nil {
			needPoison = true
			if errTr != nil {
				cause = errTr
			} else {
				cause = errSy
			}
		} else {
			cause = errW
		}
		finalStage = "write"
		return finishRotate()
	}
	if syErr := s.syncFn(newF); syErr != nil {
		// D-27：回滚已写行，失败则 poison。
		if errTr := s.truncateFn(newF, writeStart); errTr != nil {
			needPoison = true
		} else if errSy := s.syncFn(newF); errSy != nil {
			needPoison = true
		}
		finalStage = "sync"
		cause = syErr
		return finishRotate()
	}
	s.verifiedSize = writeStart + int64(len(line))
	{
		sum := sha256.Sum256(bytes.TrimSpace(line))
		s.verifiedHash = hex.EncodeToString(sum[:])
		s.lastHash = s.verifiedHash
	}
	clNew := newF.Close()
	newOpen = false
	newF = nil
	if clNew != nil {
		finalStage = "close"
		cause = clNew
		return finishRotate()
	}
	return finishRotate()
}

func (s *fileAuditSink) Close() error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.lockF != nil {
		err := s.lockF.Close()
		return err
	}
	return nil
}

func (s *fileAuditSink) AuditStats() (lockFirstFail int64, lockRetries int64) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return s.lockFirstFail, s.lockRetries
}

// disabledAuditSink 审计不可用时的降级 sink（D-20）：无 raw scope 时审计
// 故障不阻断元数据工具启动；任何明文披露尝试仍 fail-closed。
type disabledAuditSink struct{ cause error }

func (d *disabledAuditSink) AppendAndSync(line []byte) error {
	return newAuditError("open", d.cause)
}
func (d *disabledAuditSink) AppendAndSyncContext(ctx context.Context, line []byte) error {
	return newAuditError("open", d.cause)
}
func (d *disabledAuditSink) Available() error { return newAuditError("open", d.cause) }
func (d *disabledAuditSink) Close() error     { return nil }
func (d *disabledAuditSink) AuditStats() (int64, int64) {
	return 0, 0
}
func (d *disabledAuditSink) SetStderr(w io.Writer) {}
