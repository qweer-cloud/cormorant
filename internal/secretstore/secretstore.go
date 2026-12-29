// Package secretstore 提供生产用 local_secret 密钥存储与平台保护。
//
// 安全契约：
//   - 密钥为 32 字节，由 crypto/rand 生成，无硬编码/默认密钥；
//   - Windows 使用 DPAPI（CryptProtectData，当前用户范围）保护，落盘仅有密文；
//     POSIX（平台外）为 0600 明文文件，目录 0700，宽权限自动修复而非砖化；
//   - 文件格式 v2：一个文件内含当前密钥 + 退役密钥（轮换并存），v1 单钥
//     文件兼容读取；未知版本/算法一律 fail closed；
//   - 仅能证明为「全新数据目录」时才生成新密钥；任何初始化痕迹存在而
//     密钥不可用时 fail closed，绝不静默生成新密钥（静默换钥会使全部
//     历史指纹失效且无告警）；
//   - 追加账本（secret.ledger）记录初始化/轮换/退役销毁状态机，严格语法
//     与序列校验；账本与密钥文件不一致（key_id 对不上、退役密钥丢失、
//     未知密钥材料）一律明确报错；账本过大/冗余时在密钥有效前提下
//     原子压缩重写，不因账本撑爆而砖化；
//   - 轮换：BeginRotation 生成新钥写入 secret.bin.next 并记账，
//     Commit 原子替换 secret.bin（旧钥转为退役并存，旧指纹仍可经
//     Candidates 查找并迁移）；崩溃留下的 pending 状态由 Open 明确报
//     ErrRotationPending，经 CommitPendingRotation/AbortPendingRotation
//     收尾，绝不静默用旧钥或新钥继续；
//   - 崩溃残留临时文件（secret.bin.tmp.* 等）在密钥有效时安全清理
//     （覆写后删除），不留第二份密钥；
//   - 跨进程排他锁覆盖状态读取与初始化/轮换；
//   - 密钥字节不进入错误信息、日志或任何字符串化输出。
package secretstore

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
)

const (
	secretFileName  = "secret.bin"
	nextFileName    = "secret.bin.next"
	markerFileName  = "secret.initialized"
	ledgerFileName  = "secret.ledger"
	lockFileName    = "secret.lock"
	secretTmpPrefix = "secret.bin.tmp."
	ledgerTmpPrefix = "secret.ledger.tmp."

	formatVersion   byte = 2 // 当前写入版本（多钥并存）
	formatVersionV1 byte = 1 // 兼容读取的旧单钥版本

	keySize = 32
	idSize  = 8
	// plainLenV1 = key || keyID（v1 整体受平台保护）。
	plainLenV1 = keySize + idSize
	// headerLen = magic(8) + version(1) + alg(1) + reserved(2) + keyID(8) + payloadLen(4)
	headerLen = 8 + 1 + 1 + 2 + idSize + 4

	maxSecretFileSize = 64 << 10
	maxRetiredKeys    = fingerprint.MaxRetiredKeys

	lockWaitTimeout  = 10 * time.Second
	lockPollInterval = 20 * time.Millisecond
	// ledgerMaxReadSize 账本读取上限；超过即视为篡改/异常（正常账本经
	// 压缩后只有数行）。ledgerCompactThreshold 触发压缩重写的阈值。
	ledgerMaxReadSize      = 4 << 20
	ledgerCompactThreshold = 8 << 10
	ledgerCompactLines     = 16
)

var magic = [8]byte{'C', 'O', 'R', 'M', 'S', 'E', 'C', '1'}

var (
	// ErrSecretUnavailable 密钥缺失、损坏、权限异常或平台解密失败（fail closed）。
	ErrSecretUnavailable = errors.New("secretstore: 密钥不可用（失败关闭）")
	// ErrInitIncomplete 初始化事务已开始但未提交，且密钥不可用。
	ErrInitIncomplete = errors.New("secretstore: 初始化未完成（失败关闭，禁止自动生成新密钥）")
	// ErrNotFreshWithTraces 存在初始化痕迹但无法证明为全新目录。
	ErrNotFreshWithTraces = errors.New("secretstore: 存在初始化痕迹，拒绝自动生成新密钥")
	// ErrRotationPending 密钥轮换已开始但未提交/未中止；须显式收尾，
	// 在此之前 Open 拒绝用任一密钥继续（防 DB 与密钥状态撕裂）。
	ErrRotationPending = errors.New("secretstore: 密钥轮换未完成（须提交或中止轮换）")
	// ErrKeyMismatch 账本/数据库期望的 key_id 与实际密钥不一致。
	ErrKeyMismatch   = errors.New("secretstore: key_id 不一致（失败关闭，禁止静默换钥）")
	errLockTimeout   = errors.New("secretstore: 获取密钥目录锁超时")
	errSecretExists  = errors.New("secretstore: 密钥已存在")
	errLedgerCorrupt = errors.New("secretstore: 初始化账本损坏或不一致")
)

// 故障注入钩子（仅测试使用；生产保持 nil）。
var (
	testHookAfterKeyPublish  func()
	testHookBeforeCommit     func() error
	testHookFailLedgerAppend bool
	testHookFailMarkerWrite  bool
)

type retiredKey struct {
	id  [idSize]byte
	key []byte
}

// Provider 是已解密到内存的 local_secret 提供器（当前钥 + 退役钥）。
type Provider struct {
	mu      sync.Mutex
	key     []byte
	keyID   [idSize]byte
	retired []retiredKey
	closed  bool
}

var _ domain.SecretProvider = (*Provider)(nil)

// Secret 返回当前密钥副本。
func (p *Provider) Secret() ([]byte, error) {
	if p == nil {
		return nil, ErrSecretUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.key) != keySize {
		return nil, ErrSecretUnavailable
	}
	out := make([]byte, keySize)
	copy(out, p.key)
	return out, nil
}

// KeyID 返回当前密钥标识（16 位 hex）。非秘密。
func (p *Provider) KeyID() string {
	if p == nil {
		return ""
	}
	return hex.EncodeToString(p.keyID[:])
}

// RetiredKeyIDs 返回退役密钥标识列表。非秘密。
func (p *Provider) RetiredKeyIDs() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.retired))
	for _, r := range p.retired {
		out = append(out, hex.EncodeToString(r.id[:]))
	}
	return out
}

// Close 清零全部密钥材料。可重复调用。
func (p *Provider) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.key)
	for i := range p.retired {
		clear(p.retired[i].key)
	}
	p.closed = true
}

// String 防止 fmt 打印密钥内容。
func (p *Provider) String() string { return "secretstore.Provider{key=<redacted>}" }

// GoString 防止 fmt %#v 打印密钥内容。
func (p *Provider) GoString() string { return p.String() }

// keyMaterials 返回当前+退役密钥材料副本（供构造 fingerprint.Service；
// NewFromKeys 会清零这些副本）。
func (p *Provider) keyMaterials() (fingerprint.KeyMaterial, []fingerprint.KeyMaterial, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.key) != keySize {
		return fingerprint.KeyMaterial{}, nil, ErrSecretUnavailable
	}
	cur := fingerprint.KeyMaterial{KeyID: p.KeyID(), Key: append([]byte(nil), p.key...)}
	var ret []fingerprint.KeyMaterial
	for _, r := range p.retired {
		ret = append(ret, fingerprint.KeyMaterial{
			KeyID: hex.EncodeToString(r.id[:]),
			Key:   append([]byte(nil), r.key...),
		})
	}
	return cur, ret, nil
}

// LoadFingerprintService 打开默认密钥存储并构造指纹服务（当前+退役并存）。
// 任何密钥读取/解封失败都返回错误，不降级为测试实现或固定密钥。
func LoadFingerprintService() (*fingerprint.Service, error) {
	svc, _, _, err := LoadFingerprintServiceWithIDs()
	return svc, err
}

// LoadFingerprintServiceWithIDs 同 LoadFingerprintService，并返回当前/退役
// key_id，供调用方与数据库绑定校验（store.BindFingerprintKeys）。
func LoadFingerprintServiceWithIDs() (svc *fingerprint.Service, currentID string, retiredIDs []string, err error) {
	p, err := Open()
	if err != nil {
		return nil, "", nil, err
	}
	defer p.Close()
	cur, ret, err := p.keyMaterials()
	if err != nil {
		return nil, "", nil, err
	}
	svc, err = fingerprint.NewFromKeys(cur, ret)
	if err != nil {
		return nil, "", nil, fmt.Errorf("%w: 构造指纹服务失败", ErrSecretUnavailable)
	}
	return svc, p.KeyID(), p.RetiredKeyIDs(), nil
}

// Open 打开（必要时首次创建）默认目录下的密钥存储。
func Open() (*Provider, error) {
	dir, err := dataDir()
	if err != nil {
		return nil, fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	return openDir(dir)
}

var openMu sync.Mutex

type dirPaths struct {
	dir      string
	secret   string
	next     string
	marker   string
	ledger   string
	lockPath string
}

func pathsFor(dir string) dirPaths {
	return dirPaths{
		dir:      dir,
		secret:   filepath.Join(dir, secretFileName),
		next:     filepath.Join(dir, nextFileName),
		marker:   filepath.Join(dir, markerFileName),
		ledger:   filepath.Join(dir, ledgerFileName),
		lockPath: filepath.Join(dir, lockFileName),
	}
}

// prepareDir 校验/创建密钥目录并返回规范化（解符号链接）后的目录。
// 目录本身是符号链接时先解析到真实目录再收紧，避免收紧链接目标的
// 不确定语义；解析后路径用于全部后续操作。
func prepareDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("密钥目录必须是绝对路径: %q", dir)
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink == 0 && !fi.IsDir() {
			return "", fmt.Errorf("密钥目录路径不是目录")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if err := hardenDir(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// withLockedDir 串行化进程内操作并持有跨进程目录锁执行 fn。
func withLockedDir(dir string, fn func(p dirPaths) error) error {
	resolved, err := prepareDir(dir)
	if err != nil {
		return fmt.Errorf("%w: 初始化密钥目录失败: %v", ErrSecretUnavailable, err)
	}
	p := pathsFor(resolved)
	openMu.Lock()
	defer openMu.Unlock()
	_, unlock, lerr := acquireDirLock(p.lockPath)
	if lerr != nil {
		return fmt.Errorf("%w: 获取密钥目录锁失败: %v", ErrSecretUnavailable, lerr)
	}
	defer unlock()
	return fn(p)
}

func openDir(dir string) (*Provider, error) {
	var prov *Provider
	err := withLockedDir(dir, func(p dirPaths) error {
		var err error
		prov, err = openLocked(p)
		return err
	})
	if err != nil {
		return nil, err
	}
	return prov, nil
}

// dirState 锁内读取的目录状态。
type dirState struct {
	ledgerExists bool
	ledger       ledgerState
	ledgerBytes  int
	hasMarker    bool
	tmpLeftovers []string // secret.bin.tmp.* / secret.ledger.tmp.* 文件名
	nextExists   bool
}

func inspectDir(p dirPaths) (dirState, error) {
	var st dirState
	raw, err := readLedger(p.ledger)
	switch {
	case err == nil:
		st.ledgerExists = true
		st.ledgerBytes = len(raw)
		st.ledger = parseLedger(raw)
	case errors.Is(err, os.ErrNotExist):
		// 无账本：旧布局或全新目录，由调用方结合其他痕迹判定。
	default:
		return st, fmt.Errorf("%w: 读取初始化账本失败", ErrSecretUnavailable)
	}
	if _, err := os.Lstat(p.marker); err == nil {
		st.hasMarker = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return st, fmt.Errorf("%w: 检查初始化标记失败", ErrSecretUnavailable)
	}
	if _, err := os.Lstat(p.next); err == nil {
		st.nextExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return st, fmt.Errorf("%w: 检查轮换文件失败", ErrSecretUnavailable)
	}
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		return st, fmt.Errorf("%w: 读取密钥目录失败", ErrSecretUnavailable)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), secretTmpPrefix) || strings.HasPrefix(e.Name(), ledgerTmpPrefix) {
			st.tmpLeftovers = append(st.tmpLeftovers, e.Name())
		}
	}
	return st, nil
}

// openLocked 在已持锁前提下打开密钥（Open 的核心状态机）。
func openLocked(p dirPaths) (*Provider, error) {
	st, err := inspectDir(p)
	if err != nil {
		return nil, err
	}
	raw, rerr := readSmallFile(p.secret)
	keyExists := rerr == nil
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: 读取密钥文件失败", ErrSecretUnavailable)
	}

	if !keyExists {
		return openWithoutKey(p, st)
	}

	if err := hardenExistingFile(p.secret); err != nil {
		return nil, fmt.Errorf("%w: 密钥文件权限修复失败", ErrSecretUnavailable)
	}
	prov, derr := decodeProvider(raw)
	if derr != nil {
		return nil, derr
	}
	prov, err = reconcileWithLedger(p, st, prov)
	if err != nil {
		prov.Close()
		return nil, err
	}
	// 清理崩溃残留临时文件（第二份密钥材料），失败明确报错不静默。
	for _, name := range st.tmpLeftovers {
		if err := secureRemoveLeftover(filepath.Join(p.dir, name), p.secret, p.next); err != nil {
			prov.Close()
			return nil, fmt.Errorf("%w: 清理残留临时文件 %s 失败（可能含密钥材料，请手动删除）", ErrSecretUnavailable, name)
		}
	}
	if err := ensureCommitRecord(p, prov, st); err != nil {
		prov.Close()
		return nil, err
	}
	return prov, nil
}

// openWithoutKey 无密钥文件分支：任何痕迹都禁止当首次初始化。
func openWithoutKey(p dirPaths, st dirState) (*Provider, error) {
	lg := st.ledger
	switch {
	case st.nextExists || lg.pending != nil:
		return nil, fmt.Errorf("%w: %w（密钥文件缺失但轮换未完成）", ErrSecretUnavailable, ErrRotationPending)
	case st.hasMarker:
		return nil, fmt.Errorf("%w: 密钥文件缺失且已初始化标记存在，拒绝自动生成新密钥", ErrSecretUnavailable)
	case lg.corrupt:
		return nil, fmt.Errorf("%w: %w，拒绝自动生成新密钥", ErrNotFreshWithTraces, errLedgerCorrupt)
	case lg.committed:
		return nil, fmt.Errorf("%w: 密钥文件缺失但账本已有提交记录（keyID=%s），拒绝自动生成新密钥",
			ErrSecretUnavailable, hex.EncodeToString(lg.currentID[:]))
	case lg.started:
		return nil, fmt.Errorf("%w: 初始化账本显示事务未完成且密钥缺失", ErrInitIncomplete)
	case len(st.tmpLeftovers) > 0:
		return nil, fmt.Errorf("%w: 发现初始化临时文件残留 %s", ErrNotFreshWithTraces, st.tmpLeftovers[0])
	case st.ledgerExists:
		return nil, fmt.Errorf("%w: 初始化账本存在但无有效记录", ErrNotFreshWithTraces)
	}
	// 可证明为全新目录：允许首次初始化。
	return createInitial(p)
}

// reconcileWithLedger 校验账本状态与密钥文件一致性，处理可派生的
// 崩溃收尾（轮换提交补记、退役销毁补完、账本部分尾行修复）。
// 返回的 Provider 可能因销毁补完而被替换（旧的已 Close）。
func reconcileWithLedger(p dirPaths, st dirState, prov *Provider) (*Provider, error) {
	lg := st.ledger
	if lg.corrupt && !lg.partialTail {
		return nil, fmt.Errorf("%w: %w", ErrNotFreshWithTraces, errLedgerCorrupt)
	}
	// 轮换 pending：文件已是新钥且 next 已消失 = 提交完成仅账本未补记，
	// 可派生补记；其余情况一律 ErrRotationPending，禁止静默继续。
	if lg.pending != nil {
		if prov.keyID == lg.pending.newID && !st.nextExists {
			if err := appendLedger(p.ledger, ledgerRotateCommitLine(lg.pending.newID)); err != nil {
				return nil, fmt.Errorf("%w: 补记轮换提交失败", ErrSecretUnavailable)
			}
			return prov, nil
		}
		return nil, fmt.Errorf("%w: %w（old=%s new=%s，须提交或中止轮换）",
			ErrSecretUnavailable, ErrRotationPending,
			hex.EncodeToString(lg.pending.oldID[:]), hex.EncodeToString(lg.pending.newID[:]))
	}
	if st.nextExists {
		// next 存在但账本无 pending：轮换在记账前崩溃，同样须显式收尾。
		return nil, fmt.Errorf("%w: %w（发现未记账的轮换文件）", ErrSecretUnavailable, ErrRotationPending)
	}
	if lg.committed && lg.currentID != prov.keyID {
		return nil, fmt.Errorf("%w: %w: 账本提交的 keyID=%s 与密钥文件 keyID=%s 不一致",
			ErrSecretUnavailable, ErrKeyMismatch, hex.EncodeToString(lg.currentID[:]), prov.KeyID())
	}
	if lg.committed {
		// 退役集一致性：账本退役必须在文件中（丢失即报错）；
		// 文件中多出的退役若已记销毁则补完销毁，否则未知密钥材料报错。
		fileRetired := map[[idSize]byte]bool{}
		for _, r := range prov.retired {
			fileRetired[r.id] = true
		}
		for id := range lg.retired {
			if !fileRetired[id] {
				return nil, fmt.Errorf("%w: 退役密钥 %s 已丢失（账本有记录但密钥文件缺失），拒绝静默继续",
					ErrSecretUnavailable, hex.EncodeToString(id[:]))
			}
		}
		var extraDestroyed [][idSize]byte
		for _, r := range prov.retired {
			if lg.retired[r.id] {
				continue
			}
			if lg.destroyed[r.id] {
				extraDestroyed = append(extraDestroyed, r.id)
				continue
			}
			return nil, fmt.Errorf("%w: %w: 密钥文件含账本未记录的退役密钥 %s",
				ErrSecretUnavailable, ErrKeyMismatch, hex.EncodeToString(r.id[:]))
		}
		if len(extraDestroyed) > 0 {
			// 销毁已记账但文件未重写（崩溃窗口）：补完重写。
			np, err := rewriteSecretWithout(p, prov, extraDestroyed)
			if err != nil {
				return nil, err
			}
			prov.Close()
			return np, nil
		}
	}
	return prov, nil
}

// ensureCommitRecord 确保账本 COMMIT 与 keyID 一致、标记存在、账本不过大。
// 只做可派生簿记，不生成/覆盖密钥；失败明确返回错误（不吞 marker 失败）。
func ensureCommitRecord(p dirPaths, prov *Provider, st dirState) error {
	lg := st.ledger
	needCompact := st.ledgerBytes > ledgerCompactThreshold || lg.lines > ledgerCompactLines || lg.partialTail
	if lg.committed && lg.currentID == prov.keyID && st.hasMarker && !needCompact {
		return nil
	}
	if needCompact && (lg.committed || lg.partialTail) {
		// 原子压缩重写为规范账本（同时修复部分尾行、补齐 RETIRED 记录）。
		if err := rewriteLedgerCanonical(p, prov); err != nil {
			return fmt.Errorf("%w: 压缩初始化账本失败", ErrSecretUnavailable)
		}
	} else {
		if !lg.started {
			line, err := ledgerStartLine()
			if err != nil {
				return fmt.Errorf("%w: 生成账本记录失败", ErrSecretUnavailable)
			}
			if err := appendLedger(p.ledger, line); err != nil {
				return fmt.Errorf("%w: 补记初始化账本失败", ErrSecretUnavailable)
			}
		}
		if !lg.committed {
			if err := appendLedger(p.ledger, ledgerCommitLine(prov.keyID)); err != nil {
				return fmt.Errorf("%w: 补记初始化账本提交失败", ErrSecretUnavailable)
			}
			// 旧布局文件可能含退役钥（账本被删）：补记 RETIRED 以免下次误判。
			for _, r := range prov.retired {
				if err := appendLedger(p.ledger, ledgerRetiredLine(r.id)); err != nil {
					return fmt.Errorf("%w: 补记退役密钥账本失败", ErrSecretUnavailable)
				}
			}
		}
	}
	if !st.hasMarker {
		if err := writeMarker(p.marker); err != nil {
			return fmt.Errorf("%w: 写入初始化标记失败", ErrSecretUnavailable)
		}
	}
	if err := syncDir(p.dir); err != nil {
		return fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
	}
	return nil
}

// createInitial 首次生成密钥并事务化发布（v2 格式）。
func createInitial(p dirPaths) (*Provider, error) {
	line, err := ledgerStartLine()
	if err != nil {
		return nil, fmt.Errorf("%w: 生成账本记录失败", ErrSecretUnavailable)
	}
	if err := appendLedger(p.ledger, line); err != nil {
		return nil, fmt.Errorf("%w: 写入初始化账本失败", ErrSecretUnavailable)
	}
	prov, err := generateProvider(nil)
	if err != nil {
		return nil, err
	}
	file, err := encodeProviderFile(prov)
	if err != nil {
		prov.Close()
		return nil, err
	}
	if err := publishSecretFile(p.secret, file); err != nil {
		prov.Close()
		return nil, err
	}
	if testHookAfterKeyPublish != nil {
		testHookAfterKeyPublish()
	}
	if testHookBeforeCommit != nil {
		if err := testHookBeforeCommit(); err != nil {
			prov.Close()
			return nil, fmt.Errorf("%w: 提交前故障注入: %v", ErrSecretUnavailable, err)
		}
	}
	if err := appendLedger(p.ledger, ledgerCommitLine(prov.keyID)); err != nil {
		prov.Close()
		return nil, fmt.Errorf("%w: 写入初始化账本提交失败", ErrSecretUnavailable)
	}
	if err := writeMarker(p.marker); err != nil {
		prov.Close()
		return nil, fmt.Errorf("%w: 写入初始化标记失败（密钥已提交，下次打开将补齐）", ErrSecretUnavailable)
	}
	if err := syncDir(p.dir); err != nil {
		prov.Close()
		return nil, fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
	}
	return prov, nil
}

// generateProvider 生成新当前密钥；retired 为并存的退役密钥（复制）。
func generateProvider(retired []retiredKey) (*Provider, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("%w: 生成随机密钥失败", ErrSecretUnavailable)
	}
	var keyID [idSize]byte
	for {
		if _, err := rand.Read(keyID[:]); err != nil {
			clear(key)
			return nil, fmt.Errorf("%w: 生成密钥标识失败", ErrSecretUnavailable)
		}
		dup := false
		for _, r := range retired {
			if r.id == keyID {
				dup = true
			}
		}
		if !dup {
			break
		}
	}
	prov := &Provider{key: key, keyID: keyID}
	for _, r := range retired {
		prov.retired = append(prov.retired, retiredKey{id: r.id, key: append([]byte(nil), r.key...)})
	}
	return prov, nil
}

// ---- 轮换 ----

// Rotation 一次已开始未提交的密钥轮换。Commit 前旧密钥仍是当前密钥；
// Commit 后旧密钥转为退役并存。任一时刻崩溃都可经
// CommitPendingRotation/AbortPendingRotation 收尾。
type Rotation struct {
	dir   string
	OldID string
	NewID string
}

// BeginRotation 开始轮换：生成新钥写入 secret.bin.next 并记账。
// 已有 pending 轮换时返回 ErrRotationPending。
func BeginRotation() (*Rotation, error) {
	dir, err := dataDir()
	if err != nil {
		return nil, fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	return beginRotationDir(dir)
}

func beginRotationDir(dir string) (*Rotation, error) {
	var rot *Rotation
	err := withLockedDir(dir, func(p dirPaths) error {
		cur, err := openLocked(p)
		if err != nil {
			return err
		}
		defer cur.Close()
		if len(cur.retired)+1 > maxRetiredKeys {
			return fmt.Errorf("%w: 退役密钥已达上限 %d，请先迁移旧指纹并销毁最旧退役密钥", ErrSecretUnavailable, maxRetiredKeys)
		}
		retired := append([]retiredKey{{id: cur.keyID, key: cur.key}}, cur.retired...)
		next, err := generateProvider(retired)
		if err != nil {
			return err
		}
		defer next.Close()
		file, err := encodeProviderFile(next)
		if err != nil {
			return err
		}
		if err := publishSecretFile(p.next, file); err != nil {
			return err
		}
		if err := appendLedger(p.ledger, ledgerRotateStartLine(cur.keyID, next.keyID)); err != nil {
			// 记账失败：尽力删除 next 回到轮换前状态；删不掉则 pending 显式报错。
			if rerr := secureRemove(p.next); rerr != nil {
				return fmt.Errorf("%w: %w（轮换记账失败且清理失败）", ErrSecretUnavailable, ErrRotationPending)
			}
			return fmt.Errorf("%w: 写入轮换账本失败", ErrSecretUnavailable)
		}
		if err := syncDir(p.dir); err != nil {
			return fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
		}
		rot = &Rotation{dir: p.dir, OldID: cur.KeyID(), NewID: next.KeyID()}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rot, nil
}

// Commit 提交轮换：原子替换密钥文件并记账。可重复调用（幂等）。
func (r *Rotation) Commit() error {
	_, err := commitPendingDir(r.dir)
	return err
}

// Abort 中止轮换：删除 next 并记账。已提交时返回错误。
func (r *Rotation) Abort() error {
	return abortPendingDir(r.dir)
}

// RotateKey 一步完成轮换（Begin+Commit），返回新 Provider。
// 旧密钥转为退役并存，历史指纹经 Candidates 仍可查找/迁移；
// 调用方随后应以新 current/retired IDs 调用 store.BindFingerprintKeys。
func RotateKey() (*Provider, error) {
	dir, err := dataDir()
	if err != nil {
		return nil, fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	rot, err := beginRotationDir(dir)
	if err != nil {
		return nil, err
	}
	if err := rot.Commit(); err != nil {
		return nil, err
	}
	return openDir(dir)
}

// PendingRotation 报告是否存在未收尾的轮换及其 old/new key_id。
func PendingRotation() (oldID, newID string, pending bool, err error) {
	dir, err := dataDir()
	if err != nil {
		return "", "", false, fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	err = withLockedDir(dir, func(p dirPaths) error {
		st, ierr := inspectDir(p)
		if ierr != nil {
			return ierr
		}
		if st.ledger.pending != nil {
			oldID = hex.EncodeToString(st.ledger.pending.oldID[:])
			newID = hex.EncodeToString(st.ledger.pending.newID[:])
			pending = true
			return nil
		}
		if st.nextExists {
			pending = true
			if raw, rerr := readSmallFile(p.next); rerr == nil {
				if prov, derr := decodeProvider(raw); derr == nil {
					newID = prov.KeyID()
					prov.Close()
				}
			}
			if st.ledger.committed {
				oldID = hex.EncodeToString(st.ledger.currentID[:])
			}
		}
		return nil
	})
	return oldID, newID, pending, err
}

// CommitPendingRotation 收尾提交 pending 轮换并返回新 Provider。
func CommitPendingRotation() (*Provider, error) {
	dir, err := dataDir()
	if err != nil {
		return nil, fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	return commitPendingDir(dir)
}

func commitPendingDir(dir string) (*Provider, error) {
	var prov *Provider
	err := withLockedDir(dir, func(p dirPaths) error {
		st, err := inspectDir(p)
		if err != nil {
			return err
		}
		lg := st.ledger
		if lg.corrupt && !lg.partialTail {
			return fmt.Errorf("%w: %w", ErrNotFreshWithTraces, errLedgerCorrupt)
		}
		if !st.nextExists && lg.pending == nil {
			// 无 pending：可能已提交（幂等）或从未轮换。
			var oerr error
			prov, oerr = openLocked(p)
			return oerr
		}
		if st.nextExists {
			raw, err := readSmallFile(p.next)
			if err != nil {
				return fmt.Errorf("%w: 读取轮换文件失败", ErrSecretUnavailable)
			}
			if err := hardenExistingFile(p.next); err != nil {
				return fmt.Errorf("%w: 轮换文件权限修复失败", ErrSecretUnavailable)
			}
			nextProv, err := decodeProvider(raw)
			if err != nil {
				return err
			}
			newID := nextProv.keyID
			nextProv.Close()
			if lg.pending != nil && lg.pending.newID != newID {
				return fmt.Errorf("%w: 轮换文件 keyID 与账本 pending 不一致", ErrKeyMismatch)
			}
			if lg.pending == nil {
				// 记账前崩溃：补记 ROTATE-START 再提交。
				if !lg.committed {
					return fmt.Errorf("%w: 账本无提交记录却存在轮换文件", ErrKeyMismatch)
				}
				if err := appendLedger(p.ledger, ledgerRotateStartLine(lg.currentID, newID)); err != nil {
					return fmt.Errorf("%w: 补记轮换账本失败", ErrSecretUnavailable)
				}
			}
			if err := replaceFileSync(p.next, p.secret); err != nil {
				return fmt.Errorf("%w: 提交轮换密钥文件失败", ErrSecretUnavailable)
			}
			if err := syncDir(p.dir); err != nil {
				return fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
			}
			if err := appendLedger(p.ledger, ledgerRotateCommitLine(newID)); err != nil {
				return fmt.Errorf("%w: %w（密钥文件已替换，补记账本失败，可重试提交）",
					ErrSecretUnavailable, ErrRotationPending)
			}
		} else {
			// next 已消失但账本 pending：文件应已是新钥，补记提交。
			raw, err := readSmallFile(p.secret)
			if err != nil {
				return fmt.Errorf("%w: 读取密钥文件失败", ErrSecretUnavailable)
			}
			cur, err := decodeProvider(raw)
			if err != nil {
				return err
			}
			curID := cur.keyID
			cur.Close()
			if curID != lg.pending.newID {
				return fmt.Errorf("%w: %w（轮换文件丢失且当前密钥非新钥，只能中止）",
					ErrSecretUnavailable, ErrRotationPending)
			}
			if err := appendLedger(p.ledger, ledgerRotateCommitLine(curID)); err != nil {
				return fmt.Errorf("%w: 补记轮换提交失败", ErrSecretUnavailable)
			}
		}
		var oerr error
		prov, oerr = openLocked(p)
		return oerr
	})
	if err != nil {
		return nil, err
	}
	return prov, nil
}

// AbortPendingRotation 中止 pending 轮换（删除 next 并记账）。
// 调用方须确认数据库尚未绑定新 key_id（store meta 仍为旧钥）。
func AbortPendingRotation() error {
	dir, err := dataDir()
	if err != nil {
		return fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	return abortPendingDir(dir)
}

func abortPendingDir(dir string) error {
	return withLockedDir(dir, func(p dirPaths) error {
		st, err := inspectDir(p)
		if err != nil {
			return err
		}
		lg := st.ledger
		if !st.nextExists && lg.pending == nil {
			return nil // 无 pending，幂等
		}
		// 已替换为新钥时禁止中止（只能提交收尾）。
		if raw, err := readSmallFile(p.secret); err == nil {
			if cur, derr := decodeProvider(raw); derr == nil {
				curID := cur.keyID
				cur.Close()
				if lg.pending != nil && curID == lg.pending.newID {
					return fmt.Errorf("%w: 轮换已提交到密钥文件，不能中止，请提交收尾", ErrRotationPending)
				}
			}
		}
		var newID [idSize]byte
		haveNew := false
		if lg.pending != nil {
			newID, haveNew = lg.pending.newID, true
		} else if st.nextExists {
			if raw, err := readSmallFile(p.next); err == nil {
				if np, derr := decodeProvider(raw); derr == nil {
					newID, haveNew = np.keyID, true
					np.Close()
				}
			}
		}
		if st.nextExists {
			if err := secureRemove(p.next); err != nil {
				return fmt.Errorf("%w: 删除轮换文件失败", ErrSecretUnavailable)
			}
		}
		if lg.pending != nil && haveNew {
			if err := appendLedger(p.ledger, ledgerRotateAbortLine(newID)); err != nil {
				return fmt.Errorf("%w: 写入轮换中止账本失败", ErrSecretUnavailable)
			}
		}
		return syncDir(p.dir)
	})
}

// DestroyRetiredKey 销毁一把退役密钥（先记账再重写密钥文件；崩溃窗口
// 由 Open 补完）。调用方须先确认数据库中已无该 key_id 的指纹行
// （store.FingerprintKeyStats），否则那些指纹将永久不可查找。
func DestroyRetiredKey(keyID string) error {
	dir, err := dataDir()
	if err != nil {
		return fmt.Errorf("%w: 无法确定密钥目录", ErrSecretUnavailable)
	}
	idBytes, err := hex.DecodeString(keyID)
	if err != nil || len(idBytes) != idSize {
		return fmt.Errorf("%w: key_id 格式非法", ErrSecretUnavailable)
	}
	var id [idSize]byte
	copy(id[:], idBytes)
	return withLockedDir(dir, func(p dirPaths) error {
		prov, err := openLocked(p)
		if err != nil {
			return err
		}
		defer prov.Close()
		found := false
		for _, r := range prov.retired {
			if r.id == id {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%w: 退役密钥 %s 不存在", ErrSecretUnavailable, keyID)
		}
		if err := appendLedger(p.ledger, ledgerRetireDestroyLine(id)); err != nil {
			return fmt.Errorf("%w: 写入退役销毁账本失败", ErrSecretUnavailable)
		}
		np, err := rewriteSecretWithout(p, prov, [][idSize]byte{id})
		if err != nil {
			return err
		}
		np.Close()
		return syncDir(p.dir)
	})
}

// rewriteSecretWithout 重写密钥文件去掉指定退役钥，返回新 Provider。
func rewriteSecretWithout(p dirPaths, prov *Provider, drop [][idSize]byte) (*Provider, error) {
	dropSet := map[[idSize]byte]bool{}
	for _, d := range drop {
		dropSet[d] = true
	}
	np := &Provider{key: append([]byte(nil), prov.key...), keyID: prov.keyID}
	for _, r := range prov.retired {
		if !dropSet[r.id] {
			np.retired = append(np.retired, retiredKey{id: r.id, key: append([]byte(nil), r.key...)})
		}
	}
	file, err := encodeProviderFile(np)
	if err != nil {
		np.Close()
		return nil, err
	}
	// 经 next 暂存再原子替换（next 此时应不存在；存在说明有 pending）。
	if _, err := os.Lstat(p.next); err == nil {
		np.Close()
		return nil, fmt.Errorf("%w: %w（存在轮换文件时不能重写密钥）", ErrSecretUnavailable, ErrRotationPending)
	}
	if err := publishSecretFile(p.next, file); err != nil {
		np.Close()
		return nil, err
	}
	if err := replaceFileSync(p.next, p.secret); err != nil {
		np.Close()
		return nil, fmt.Errorf("%w: 重写密钥文件失败", ErrSecretUnavailable)
	}
	if err := syncDir(p.dir); err != nil {
		np.Close()
		return nil, fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
	}
	return np, nil
}

// publishSecretFile 原子发布密钥文件到 dst（dst 必须不存在，不覆盖）：
// O_EXCL 临时文件 → 写满+Sync+Close → link/rename-noreplace 发布。
func publishSecretFile(dst string, file []byte) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("%w: 生成临时文件名失败", ErrSecretUnavailable)
	}
	tmpPath := fmt.Sprintf("%s.tmp.%x", dst, rnd[:])
	tf, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: 创建密钥临时文件失败", ErrSecretUnavailable)
	}
	published := false
	defer func() {
		if !published {
			_ = secureRemove(tmpPath)
		}
	}()
	if err := hardenNewFile(tmpPath); err != nil {
		_ = tf.Close()
		return fmt.Errorf("%w: 设置密钥文件权限失败", ErrSecretUnavailable)
	}
	if _, err := tf.Write(file); err != nil {
		_ = tf.Close()
		return fmt.Errorf("%w: 写入密钥文件失败", ErrSecretUnavailable)
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return fmt.Errorf("%w: 同步密钥文件失败", ErrSecretUnavailable)
	}
	if err := tf.Close(); err != nil {
		return fmt.Errorf("%w: 关闭密钥文件失败", ErrSecretUnavailable)
	}
	if err := publishNoReplace(tmpPath, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errSecretExists
		}
		return fmt.Errorf("%w: 发布密钥文件失败", ErrSecretUnavailable)
	}
	published = true
	// tmp 与 dst 是同一 inode（硬链接发布）：只能删链接名，
	// 绝不能覆写 tmp（会毁掉已发布的密钥文件）。
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		// 密钥已发布，tmp 残留含同一密钥材料：明确报错，下次 Open 清理。
		return fmt.Errorf("%w: 密钥已发布但临时文件清理失败（下次打开将清理）", ErrSecretUnavailable)
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return fmt.Errorf("%w: 同步密钥目录失败", ErrSecretUnavailable)
	}
	return nil
}

// ---- 账本 ----

type pendingRotate struct{ oldID, newID [idSize]byte }

type ledgerState struct {
	started   bool
	startLine string
	committed bool
	currentID [idSize]byte
	retired   map[[idSize]byte]bool
	destroyed map[[idSize]byte]bool
	burned    map[[idSize]byte]bool // 已中止轮换的新钥 id，不得复用
	pending   *pendingRotate
	corrupt   bool
	// partialTail 最后一行不完整（崩溃中断追加）；密钥有效时可压缩修复。
	partialTail bool
	lines       int
}

func ledgerStartLine() (string, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("CORMSEC1-START %d %s\n", time.Now().Unix(), hex.EncodeToString(nonce[:])), nil
}

func ledgerCommitLine(keyID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-COMMIT %s\n", hex.EncodeToString(keyID[:]))
}
func ledgerRetiredLine(keyID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-RETIRED %s\n", hex.EncodeToString(keyID[:]))
}
func ledgerRotateStartLine(oldID, newID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-ROTATE-START %s %s\n", hex.EncodeToString(oldID[:]), hex.EncodeToString(newID[:]))
}
func ledgerRotateCommitLine(newID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-ROTATE-COMMIT %s\n", hex.EncodeToString(newID[:]))
}
func ledgerRotateAbortLine(newID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-ROTATE-ABORT %s\n", hex.EncodeToString(newID[:]))
}
func ledgerRetireDestroyLine(keyID [idSize]byte) string {
	return fmt.Sprintf("CORMSEC1-RETIRE-DESTROY %s\n", hex.EncodeToString(keyID[:]))
}

func parseHexID(s string) ([idSize]byte, bool) {
	var id [idSize]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != idSize || hex.EncodeToString(b) != s {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

// parseLedger 严格解析账本语法与状态序列（C-16：前缀宽松匹配、
// 多 COMMIT 取最后一条等旧口径全部拒绝）。
func parseLedger(raw []byte) ledgerState {
	st := ledgerState{
		retired:   map[[idSize]byte]bool{},
		destroyed: map[[idSize]byte]bool{},
		burned:    map[[idSize]byte]bool{},
	}
	if len(raw) == 0 {
		return st
	}
	text := string(raw)
	trailingNL := strings.HasSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	if trailingNL {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		last := i == len(lines)-1
		if line == "" || strings.TrimSpace(line) != line {
			if last && !trailingNL {
				st.partialTail = true
				continue
			}
			st.corrupt = true
			continue
		}
		st.lines++
		if !st.applyLedgerLine(line) {
			if last && !trailingNL {
				// 崩溃中断的半行：标记 partialTail，状态保留半行之前。
				st.partialTail = true
				st.lines--
			} else {
				st.corrupt = true
			}
		}
	}
	if !trailingNL && !st.partialTail && len(lines) > 0 {
		// 最后一行完整但缺换行：可接受，压缩时修复。
		st.partialTail = true
	}
	return st
}

// applyLedgerLine 应用一行账本记录；语法/序列非法返回 false。
func (st *ledgerState) applyLedgerLine(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "CORMSEC1-START":
		if len(fields) != 3 || st.started || st.committed {
			return false
		}
		for _, c := range fields[1] {
			if c < '0' || c > '9' {
				return false
			}
		}
		if _, ok := parseHexID(fields[2]); !ok {
			return false
		}
		st.started = true
		st.startLine = line + "\n"
		return true
	case "CORMSEC1-COMMIT":
		if len(fields) != 2 || !st.started || st.committed || st.pending != nil {
			return false
		}
		id, ok := parseHexID(fields[1])
		if !ok {
			return false
		}
		st.committed = true
		st.currentID = id
		return true
	case "CORMSEC1-RETIRED":
		if len(fields) != 2 || !st.committed || st.pending != nil {
			return false
		}
		id, ok := parseHexID(fields[1])
		if !ok || id == st.currentID || st.retired[id] || st.destroyed[id] {
			return false
		}
		st.retired[id] = true
		return true
	case "CORMSEC1-ROTATE-START":
		if len(fields) != 3 || !st.committed || st.pending != nil {
			return false
		}
		oldID, ok1 := parseHexID(fields[1])
		newID, ok2 := parseHexID(fields[2])
		if !ok1 || !ok2 || oldID != st.currentID || newID == st.currentID ||
			st.retired[newID] || st.destroyed[newID] || st.burned[newID] {
			return false
		}
		st.pending = &pendingRotate{oldID: oldID, newID: newID}
		return true
	case "CORMSEC1-ROTATE-COMMIT":
		if len(fields) != 2 || st.pending == nil {
			return false
		}
		id, ok := parseHexID(fields[1])
		if !ok || id != st.pending.newID {
			return false
		}
		st.retired[st.pending.oldID] = true
		st.currentID = id
		st.pending = nil
		return true
	case "CORMSEC1-ROTATE-ABORT":
		if len(fields) != 2 || st.pending == nil {
			return false
		}
		id, ok := parseHexID(fields[1])
		if !ok || id != st.pending.newID {
			return false
		}
		st.burned[id] = true
		st.pending = nil
		return true
	case "CORMSEC1-RETIRE-DESTROY":
		if len(fields) != 2 || !st.committed || st.pending != nil {
			return false
		}
		id, ok := parseHexID(fields[1])
		if !ok || !st.retired[id] {
			return false
		}
		delete(st.retired, id)
		st.destroyed[id] = true
		return true
	}
	return false
}

// appendLedger 追加一行并 Sync。写入前先修复权限（不先写后报错）；
// 与最后一行相同时幂等跳过，防止重试把账本撑爆（C-16）。
func appendLedger(path, line string) error {
	if testHookFailLedgerAppend && strings.Contains(line, "COMMIT") {
		return errors.New("ledger append injected failure")
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("账本路径不是普通文件")
		}
		if err := hardenExistingFile(path); err != nil {
			return err
		}
		// 幂等：最后一行已是目标行则跳过。
		if raw, err := readLedger(path); err == nil && strings.HasSuffix(string(raw), line) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(line)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return hardenNewFile(path)
}

func readLedger(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: 账本路径不是普通文件", ErrSecretUnavailable)
	}
	if fi.Size() > ledgerMaxReadSize {
		return nil, fmt.Errorf("%w: 初始化账本过大", ErrSecretUnavailable)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, ledgerMaxReadSize))
}

// rewriteLedgerCanonical 原子重写规范账本：START + COMMIT + RETIRED*。
// 仅在密钥有效且状态已对账时调用（压缩/修复部分尾行）。
func rewriteLedgerCanonical(p dirPaths, prov *Provider) error {
	var b strings.Builder
	// 保留原 START 行（若可解析），否则生成新行。
	startLine := ""
	if raw, err := readLedger(p.ledger); err == nil {
		if st := parseLedger(raw); st.startLine != "" {
			startLine = st.startLine
		}
	}
	if startLine == "" {
		line, err := ledgerStartLine()
		if err != nil {
			return err
		}
		startLine = line
	}
	b.WriteString(startLine)
	b.WriteString(ledgerCommitLine(prov.keyID))
	ids := make([]string, 0, len(prov.retired))
	byHex := map[string][idSize]byte{}
	for _, r := range prov.retired {
		h := hex.EncodeToString(r.id[:])
		ids = append(ids, h)
		byHex[h] = r.id
	}
	sort.Strings(ids)
	for _, h := range ids {
		b.WriteString(ledgerRetiredLine(byHex[h]))
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(p.dir, fmt.Sprintf("%s%x", ledgerTmpPrefix, rnd[:]))
	tf, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer secureRemove(tmpPath)
	if err := hardenNewFile(tmpPath); err != nil {
		_ = tf.Close()
		return err
	}
	if _, err := tf.WriteString(b.String()); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := replaceFileSync(tmpPath, p.ledger); err != nil {
		return err
	}
	return syncDir(p.dir)
}

func writeMarker(markerPath string) error {
	if testHookFailMarkerWrite {
		return errors.New("marker write injected failure")
	}
	if fi, err := os.Lstat(markerPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("标记路径不是普通文件")
		}
		if err := hardenExistingFile(markerPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mf, err := os.OpenFile(markerPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := mf.Write([]byte("CORMSEC1-INITIALIZED\n")); err != nil {
		_ = mf.Close()
		return err
	}
	if err := mf.Sync(); err != nil {
		_ = mf.Close()
		return err
	}
	if err := mf.Close(); err != nil {
		return err
	}
	return hardenNewFile(markerPath)
}

// ---- 密钥文件编解码 ----

// encodeProviderFile 把 Provider 编码为 v2 密钥文件（平台保护后）。
func encodeProviderFile(prov *Provider) ([]byte, error) {
	plain := buildPlainV2(prov)
	defer clear(plain)
	alg, payload, err := platformProtect(plain)
	if err != nil {
		return nil, fmt.Errorf("%w: 保护密钥失败", ErrSecretUnavailable)
	}
	return encodeSecretFile(alg, prov.keyID, payload), nil
}

// buildPlainV2: [count][role(1=current,2=retired) keyID(8) key(32)]*
// + SHA-256(body)[:16] 完整性尾（POSIX 明文文件无 DPAPI 完整性，
// 篡改/损坏必须可检出；Windows 上与 DPAPI 完整性叠加）。
const plainDigestLen = 16

func buildPlainV2(prov *Provider) []byte {
	n := 1 + len(prov.retired)
	plain := make([]byte, 1+n*(1+idSize+keySize)+plainDigestLen)
	plain[0] = byte(n)
	off := 1
	plain[off] = 1
	copy(plain[off+1:off+1+idSize], prov.keyID[:])
	copy(plain[off+1+idSize:off+1+idSize+keySize], prov.key)
	off += 1 + idSize + keySize
	for _, r := range prov.retired {
		plain[off] = 2
		copy(plain[off+1:off+1+idSize], r.id[:])
		copy(plain[off+1+idSize:off+1+idSize+keySize], r.key)
		off += 1 + idSize + keySize
	}
	sum := sha256.Sum256(plain[:off])
	copy(plain[off:], sum[:plainDigestLen])
	return plain
}

// decodeProvider 校验文件结构与平台保护并构造 Provider；异常 fail closed。
// 明文缓冲用后清零（C-26）。
func decodeProvider(raw []byte) (*Provider, error) {
	if len(raw) < headerLen || len(raw) > maxSecretFileSize {
		return nil, fmt.Errorf("%w: 密钥文件长度异常", ErrSecretUnavailable)
	}
	if !bytes.Equal(raw[:8], magic[:]) {
		return nil, fmt.Errorf("%w: 密钥文件标识不匹配", ErrSecretUnavailable)
	}
	version := raw[8]
	if version != formatVersion && version != formatVersionV1 {
		return nil, fmt.Errorf("%w: 密钥文件版本不受支持", ErrSecretUnavailable)
	}
	alg := raw[9]
	if raw[10] != 0 || raw[11] != 0 {
		return nil, fmt.Errorf("%w: 密钥文件头保留位非零", ErrSecretUnavailable)
	}
	var keyID [idSize]byte
	copy(keyID[:], raw[12:20])
	payloadLen := binary.BigEndian.Uint32(raw[20:24])
	if int(payloadLen) != len(raw)-headerLen {
		return nil, fmt.Errorf("%w: 密钥文件负载长度不匹配", ErrSecretUnavailable)
	}
	plain, err := platformUnprotect(alg, raw[headerLen:])
	if err != nil {
		return nil, fmt.Errorf("%w: 解封密钥失败", ErrSecretUnavailable)
	}
	defer clear(plain)

	if version == formatVersionV1 {
		if len(plain) != plainLenV1 {
			return nil, fmt.Errorf("%w: 密钥明文长度异常", ErrSecretUnavailable)
		}
		if !bytes.Equal(plain[keySize:], keyID[:]) {
			return nil, fmt.Errorf("%w: 密钥标识校验失败", ErrSecretUnavailable)
		}
		key := make([]byte, keySize)
		copy(key, plain[:keySize])
		return &Provider{key: key, keyID: keyID}, nil
	}

	// v2 多钥。
	if len(plain) < 1 {
		return nil, fmt.Errorf("%w: 密钥明文长度异常", ErrSecretUnavailable)
	}
	count := int(plain[0])
	if count < 1 || count > 1+maxRetiredKeys || len(plain) != 1+count*(1+idSize+keySize)+plainDigestLen {
		return nil, fmt.Errorf("%w: 密钥明文长度异常", ErrSecretUnavailable)
	}
	body := plain[:len(plain)-plainDigestLen]
	sum := sha256.Sum256(body)
	if !hmac.Equal(sum[:plainDigestLen], plain[len(plain)-plainDigestLen:]) {
		return nil, fmt.Errorf("%w: 密钥文件完整性校验失败（损坏或被篡改）", ErrSecretUnavailable)
	}
	plain = body
	prov := &Provider{}
	seen := map[[idSize]byte]bool{}
	off := 1
	for i := 0; i < count; i++ {
		role := plain[off]
		var id [idSize]byte
		copy(id[:], plain[off+1:off+1+idSize])
		key := make([]byte, keySize)
		copy(key, plain[off+1+idSize:off+1+idSize+keySize])
		off += 1 + idSize + keySize
		if seen[id] {
			clear(key)
			prov.Close()
			return nil, fmt.Errorf("%w: 密钥文件含重复 key_id", ErrSecretUnavailable)
		}
		seen[id] = true
		switch role {
		case 1:
			if prov.key != nil {
				clear(key)
				prov.Close()
				return nil, fmt.Errorf("%w: 密钥文件含多把当前密钥", ErrSecretUnavailable)
			}
			prov.key = key
			prov.keyID = id
		case 2:
			prov.retired = append(prov.retired, retiredKey{id: id, key: key})
		default:
			clear(key)
			prov.Close()
			return nil, fmt.Errorf("%w: 密钥文件角色标识异常", ErrSecretUnavailable)
		}
	}
	if prov.key == nil || prov.keyID != keyID {
		prov.Close()
		return nil, fmt.Errorf("%w: 密钥标识校验失败", ErrSecretUnavailable)
	}
	return prov, nil
}

func encodeSecretFile(alg byte, keyID [idSize]byte, payload []byte) []byte {
	out := make([]byte, headerLen+len(payload))
	copy(out[:8], magic[:])
	out[8] = formatVersion
	out[9] = alg
	copy(out[12:20], keyID[:])
	binary.BigEndian.PutUint32(out[20:24], uint32(len(payload)))
	copy(out[headerLen:], payload)
	return out
}

func readSmallFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: 密钥路径不是普通文件", ErrSecretUnavailable)
	}
	if fi.Size() <= 0 || fi.Size() > maxSecretFileSize {
		return nil, fmt.Errorf("%w: 密钥文件大小异常", ErrSecretUnavailable)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxSecretFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: 读取密钥文件失败", ErrSecretUnavailable)
	}
	if len(buf) == 0 || len(buf) > maxSecretFileSize {
		return nil, fmt.Errorf("%w: 密钥文件大小异常", ErrSecretUnavailable)
	}
	return buf, nil
}

func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// dataDir 返回密钥目录：优先 CORMORANT_SECRET_DIR（须为绝对路径，
// 相对路径随 cwd 变化可被重定向，拒绝），否则平台默认（须绝对）。
func dataDir() (string, error) {
	if d := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR")); d != "" {
		if !filepath.IsAbs(d) {
			return "", fmt.Errorf("CORMORANT_SECRET_DIR 必须是绝对路径")
		}
		return d, nil
	}
	d, err := platformDataDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(d) {
		return "", fmt.Errorf("平台密钥目录不是绝对路径")
	}
	return d, nil
}

// secureRemoveLeftover 清理残留 tmp：若 tmp 与密钥文件是同一 inode
// （硬链接发布后崩溃），只删链接名不覆写；否则覆写后删除。
func secureRemoveLeftover(path string, keepPaths ...string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, kp := range keepPaths {
		if kfi, err := os.Lstat(kp); err == nil && os.SameFile(fi, kfi) {
			return os.Remove(path)
		}
	}
	return secureRemove(path)
}
