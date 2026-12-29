// Package input 负责把文件、目录、HAR、标准输入加载为待扫描的文本片段。
package input

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

const maxFileSize = 64 << 20 // 单文件上限 64 MB

// maxDirRawBytes 单次 LoadPathSources 读取的原始文件总字节上限（SEC-4）。
// 变量形式便于测试用较小预算验证；生产默认 512MB。
var maxDirRawBytes int64 = 512 << 20

// 数量上限（变量形式便于测试用较小值验证；生产默认值见下）。字节预算之外再加
// 数量维度，防止海量零字节文件/极小 entry/碎片 chunk 造成线性耗时与对象膨胀。
// 超限语义统一为：告警 + 跳过后续 + 保留已收集部分（部分扫描），不整批失败。
var (
	// maxFilesPerDir 单个目录遍历最多实际读取的文件数。
	maxFilesPerDir = 50000
	// maxHAREntries 单次 HAR 解析最多处理的 entry 数。
	maxHAREntries = 100000
	// maxChunksPerParse 单次解析（HAR）最多生成的 chunk 数。
	maxChunksPerParse = 200000
)

// walkDirFn 目录遍历入口（变量形式便于测试注入 WalkDir 错误：云端以 root
// 运行，chmod 000 不产生真实权限错误）。
var walkDirFn = filepath.WalkDir

// errFileTooLarge 读取过程中超过单文件上限（文件增长/特殊文件）。
var errFileTooLarge = errors.New("文件读取超过大小上限")

// ReadStdinLimited 有界读取标准输入（≤ maxFileSize），超限返回明确错误（SEC-4）。
// 不会无界读入管道/设备输入。
func ReadStdinLimited(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxFileSize {
		return nil, fmt.Errorf("标准输入超过 %d MB 上限，已拒绝", maxFileSize>>20)
	}
	return data, nil
}

// Chunk 是一段待扫描文本。Path 为片段在来源内的逻辑位置（HAR 用），纯文本为空。
type Chunk struct {
	Source string
	Path   string
	Text   string
	// OriginPath 保存来源路径/展示标签（进入引擎前 Source 会被 Service 绑定为 ScanInput.ID；
	// OriginPath 仅用于 MIME/扩展名识别，不落库、不改变既有 Source/Path 语义）。
	OriginPath string
	// HTTP 非 nil 表示该片段来自 HAR entry：携带解析阶段取得的 HTTP 事务语义
	// 与可靠部位（Part），普通文件/纯文本输入保持 nil（不按路径字符串猜测）。
	HTTP *HTTPMeta
	// ByteBase 非 nil 表示 Text 是原始输入字节的精确 1:1 解码（如无 BOM 的合法
	// UTF-8 纯文本），命中起点在 Text 内的字节偏移加上 ByteBase 即为原始输入字节
	// 偏移；nil 表示无法精确映射（HAR 提取字段、base64/解压、BOM 剥离、转码等），
	// 上层不得伪造 byte_offset。
	ByteBase *int64
}

// HTTP 证据部位常量（与 domain.EvidencePart 取值一致，由解析器显式给出）。
const (
	PartReqURL      = "req.url"
	PartReqHeaders  = "req.headers"
	PartReqBody     = "req.body"
	PartRespHeaders = "resp.headers"
	PartRespBody    = "resp.body"
	PartScript      = "script"
)

// HTTPMeta 是一条 HAR entry 片段的结构化 HTTP 语义（同一条目的 Method/URL/Status
// 属于事务级字段；MimeType 取该部位对应的消息类型，Part 由解析器按字段位置确定）。
type HTTPMeta struct {
	EntryIndex int
	ReqMethod  string
	ReqURL     string // 原始请求 URL（Raw-First：原样传递、持久化与展示）
	RespStatus int
	MimeType   string
	Part       string
	// ReqHeaderNames/ReqBodyParams 只带参数名（不带值），供引擎把
	// request.url 合成为端点时填充 meta；值仍由各部位 chunk 独立扫描。
	ReqHeaderNames []string
	ReqBodyParams  []string
}

// FileSource 一个实际读取的输入文件：原始字节哈希（SHA-256 hex）与解析出的片段。
//
// SHA256 在读取原始字节的同一条路径上计算（非外部声明值，无二次读 TOCTOU）；
// Size 为实际读取到的原始字节数。Chunks 为空表示文件无可扫描内容（如二进制）。
type FileSource struct {
	Path   string
	SHA256 string
	Size   int64
	Chunks []Chunk
	// Empty 内容为空或纯空白文本（非 HAR、非二进制）。显式文件根按
	// completed 0 findings 处理；目录内发现的同类文件仍按无内容跳过。
	Empty bool
	// Warnings 是解析该文件期间产生的可解释告警（部分损坏 entry、编码/解压降级、
	// 空/截断数组、疑似但非 HAR 的 JSON 等），供任务持久化并在 CLI/GUI/历史展示。
	Warnings []string
}

// LoadPath 加载单个文件或目录（目录递归），跳过隐藏目录、二进制文件与超大文件。
func LoadPath(p string) ([]Chunk, error) {
	b := NewBudget()
	defer b.Close()
	return LoadPathBudget(context.Background(), p, b)
}

// LoadPathBudget 使用共享任务预算加载路径（CLI/GUI 多文件/目录扫描共享同一预算）。
// 调用方负责 Close 预算（Budget.Close 幂等；本函数不关闭预算）。
func LoadPathBudget(ctx context.Context, p string, b *Budget) ([]Chunk, error) {
	srcs, err := LoadPathSourcesBudget(ctx, p, b)
	// 预算耗尽等错误时保留已解析部分（部分扫描），不整批丢弃；
	// 错误仍原样返回，调用方据此知道结果不完整。
	var chunks []Chunk
	for _, s := range srcs {
		chunks = append(chunks, s.Chunks...)
	}
	return chunks, err
}

// LoadPathSources 与 LoadPath 相同的遍历/跳过规则，但按实际读取的文件分组返回，
// 并携带每个文件原始字节的实际 SHA-256（Y2-b：不信任外部声明哈希）。
func LoadPathSources(p string) ([]FileSource, error) {
	return LoadPathSourcesContext(context.Background(), p)
}

// LoadPathSourcesContext 与 LoadPathSources 相同，但在文件/目录遍历边界响应 ctx 取消。
// 单文件解析内部（单个巨型 chunk）仍不可抢占——与既有 L1 边界一致。
// 每次调用创建独立任务预算并在返回前释放（兼容旧调用方）。
func LoadPathSourcesContext(ctx context.Context, p string) ([]FileSource, error) {
	b := NewBudget()
	defer b.Close()
	return LoadPathSourcesBudget(ctx, p, b)
}

// DirOptions 目录扫描选项（零值 = 既有默认行为）。
type DirOptions struct {
	// ExcludeEnv 排除 .env/.env.* 环境配置文件（目录内与显式文件根均生效）。
	// 默认 false：.env 纳入扫描，秘密以明文落库并进入报告（Raw-First 已定
	// 决策），扫描结果中给出明文保管提示。
	ExcludeEnv bool
	// IncludeHidden 显式包含全部隐藏文件/目录（.git 等一并递归）。
	// 默认 false：仅 .env/.env.*、.github/、.aws/、.npmrc 纳入，其余隐藏项
	// 跳过并告警。开启后符号链接仍不跟随（跳过+告警），数量上限仍生效；
	// node_modules/vendor 等非隐藏依赖目录仍按默认跳过。
	IncludeHidden bool
}

// LoadPathSourcesBudget 使用调用方提供的任务级预算加载路径（原始字节与解码字节
// 均计入预算并在进程级配额中占用；预算耗尽返回 ErrBudgetExceeded，不静默忽略）。
func LoadPathSourcesBudget(ctx context.Context, p string, b *Budget) ([]FileSource, error) {
	return LoadPathSourcesBudgetOpts(ctx, p, b, DirOptions{})
}

// LoadPathSourcesBudgetOpts 与 LoadPathSourcesBudget 相同，另接受目录扫描选项。
// 预算耗尽时返回已加载的部分 FileSource 与 ErrBudgetExceeded（不整批丢弃）。
func LoadPathSourcesBudgetOpts(ctx context.Context, p string, b *Budget, opts DirOptions) ([]FileSource, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if b == nil {
		b = NewBudget()
		defer b.Close()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return loadDirSourcesBudgetContextOpts(ctx, p, b, opts)
	}
	if opts.ExcludeEnv && isEnvConfigFile(filepath.Base(p)) {
		return []FileSource{{Path: p, Warnings: []string{
			fmt.Sprintf("已按排除选项跳过 .env 环境配置文件（未读取其内容）: %s", filepath.Base(p)),
		}}}, nil
	}
	src, err := loadFileSourceBudget(ctx, p, maxFileSize, b)
	if err != nil {
		if len(src.Chunks) > 0 {
			// 部分解析结果保留（如 HAR 预算耗尽前已解析的 entry）。
			return []FileSource{src}, err
		}
		return nil, err
	}
	if isEnvConfigFile(filepath.Base(p)) {
		src.Warnings = append(src.Warnings,
			".env 环境配置文件已纳入扫描，其中的秘密将以明文落库并进入报告（Raw-First）；如需排除请使用 --exclude-env")
	}
	return []FileSource{src}, nil
}

// EnumeratePathFiles 按目录扫描规则枚举将被读取的文件（不读内容），
// 供上层（app）在选项需要穿过 Service 时预展开目录根。
// 返回文件列表与跳过/纳入统计告警；数量上限与符号链接规则与实际加载一致。
// p 为普通文件时返回 [p]（ExcludeEnv 命中 .env 时返回空 + 告警）。
func EnumeratePathFiles(ctx context.Context, p string, opts DirOptions) ([]string, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	info, err := os.Stat(p)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		if opts.ExcludeEnv && isEnvConfigFile(filepath.Base(p)) {
			return nil, []string{fmt.Sprintf("已按排除选项跳过 .env 环境配置文件（未读取其内容）: %s", filepath.Base(p))}, nil
		}
		return []string{p}, nil, nil
	}
	var files []string
	stats, err := walkDirCandidates(ctx, p, opts, func(path string) error {
		files = append(files, path)
		return nil
	})
	if err != nil {
		return files, stats.warningLines(len(files), len(files), 0, 0), err
	}
	return files, stats.warningLines(len(files), len(files), 0, 0), nil
}

// isEnvConfigFile 判断是否为环境配置文件（.env 以及 .env.local/.env.production 等）。
// 这类隐藏文件默认纳入目录扫描（其文件名不含敏感值本身，内容仍按普通文本扫描）。
func isEnvConfigFile(name string) bool {
	low := strings.ToLower(name)
	return low == ".env" || strings.HasPrefix(low, ".env.")
}

// dirWalkStats 目录遍历的跳过/纳入统计与逐项告警（有界）。
type dirWalkStats struct {
	hiddenFiles, hiddenDirs, depDirs  int
	envIncluded, envExcluded          int
	symlinkSkipped, unreadableSkipped int
	noContentFiles, readErrorFiles    int
	fileLimitHit                      bool
	skipWarnList                      []string
	skipOmitted                       int
	opts                              DirOptions
}

const maxDirSkipDetails = 64

func (st *dirWalkStats) addSkipDetail(format string, args ...any) {
	if len(st.skipWarnList) < maxDirSkipDetails {
		st.skipWarnList = append(st.skipWarnList, fmt.Sprintf(format, args...))
	} else {
		st.skipOmitted++
	}
}

// warningLines 生成目录扫描告警：逐项跳过明细 + .env 纳入/排除提示 + 跳过统计汇总。
// readFiles/analyzableFiles 为调用方实际读取/有效分析计数（枚举路径两者均为枚举数）。
func (st *dirWalkStats) warningLines(readFiles, analyzableFiles, noContent, readErr int) []string {
	if st == nil {
		return nil
	}
	skipTotal := st.hiddenFiles + st.hiddenDirs + st.depDirs + noContent + readErr +
		st.symlinkSkipped + st.unreadableSkipped + st.envExcluded
	if skipTotal == 0 && !st.fileLimitHit && st.envIncluded == 0 {
		return nil
	}
	out := append([]string(nil), st.skipWarnList...)
	if st.skipOmitted > 0 {
		out = append(out, fmt.Sprintf("目录扫描另有 %d 项被跳过的隐藏/依赖/无内容条目未逐项列出", st.skipOmitted))
	}
	if st.envIncluded > 0 {
		out = append(out, fmt.Sprintf(
			"目录扫描已纳入 %d 个 .env/.env.* 环境配置文件，其中的秘密将以明文落库并进入报告（Raw-First）；如需排除请使用 --exclude-env",
			st.envIncluded))
	}
	if st.envExcluded > 0 {
		out = append(out, fmt.Sprintf(
			"目录扫描已按排除选项跳过 %d 个 .env/.env.* 环境配置文件（未读取其内容）", st.envExcluded))
	}
	out = append(out, fmt.Sprintf(
		"目录扫描跳过统计：跳过隐藏文件 %d 个、隐藏目录 %d 个、版本控制/依赖目录 %d 个、无可分析内容文件 %d 个（二进制/空文件/解析无片段）、读取失败/不可读文件 %d 个、符号链接/非普通文件 %d 个、不可读条目 %d 个、.env 环境配置文件 %d 个（排除 %d 个）；读取文件 %d 个，实际扫描文件 %d 个（有效分析；.env 及 .env.* 环境配置文件、.github/.aws 目录与 .npmrc 已纳入扫描）",
		st.hiddenFiles, st.hiddenDirs, st.depDirs, noContent, readErr, st.symlinkSkipped,
		st.unreadableSkipped, st.envIncluded, st.envExcluded, readFiles, analyzableFiles))
	return out
}

// walkDirCandidates 按目录扫描规则遍历 root，对每个候选普通文件调用 visit。
// 隐藏/.env/依赖目录/符号链接/数量上限规则在此统一实现，加载与枚举共用，
// 避免两条路径规则漂移。visit 返回错误时中止遍历并原样返回该错误。
func walkDirCandidates(ctx context.Context, root string, opts DirOptions, visit func(path string) error) (*dirWalkStats, error) {
	st := &dirWalkStats{opts: opts}
	candidates := 0
	relPath := func(p string) string {
		if r, rerr := filepath.Rel(root, p); rerr == nil && r != "" {
			return filepath.ToSlash(r)
		}
		return filepath.Base(p)
	}
	err := walkDirFn(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// 根路径本身错误才整体失败；子目录/子文件不可读只告警并跳过该条目，
			// 不得中断整棵目录遍历、毁掉其后好文件的整批结果（Windows ACL 拒绝同理）。
			if path == root {
				return err
			}
			st.unreadableSkipped++
			st.addSkipDetail("目录扫描已跳过不可读条目（%v）: %s", err, relPath(path))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if d.IsDir() {
			name := d.Name()
			if path != root {
				switch {
				case name == "node_modules" || name == "vendor":
					st.depDirs++
					st.addSkipDetail("目录扫描已跳过依赖目录（默认不递归扫描）: %s", relPath(path))
					return fs.SkipDir
				case opts.IncludeHidden:
					// 显式包含全部隐藏目录（.git 等一并递归）。
					return nil
				case name == ".git":
					st.depDirs++
					st.addSkipDetail("目录扫描已跳过 .git 版本控制目录（不递归扫描）: %s", relPath(path))
					return fs.SkipDir
				case name == ".github" || name == ".aws":
					// 高价值隐藏目录例外：CI 工作流与云凭据目录是秘密高发位置，
					// 与 .env 同级纳入扫描（其内部的普通隐藏项仍按规则跳过）。
					return nil
				case strings.HasPrefix(name, "."):
					st.hiddenDirs++
					st.addSkipDetail("目录扫描已跳过隐藏目录（默认不递归扫描）: %s", relPath(path))
					return fs.SkipDir
				}
			}
			return nil
		}
		name := d.Name()
		if isEnvConfigFile(name) {
			if opts.ExcludeEnv {
				st.envExcluded++
				st.addSkipDetail("目录扫描已按排除选项跳过 .env 环境配置文件: %s", relPath(path))
				return nil
			}
			st.envIncluded++
		} else if !opts.IncludeHidden && strings.HasPrefix(name, ".") && !strings.EqualFold(name, ".npmrc") {
			st.hiddenFiles++
			st.addSkipDetail("目录扫描已跳过隐藏文件（非 .env 配置文件）: %s", relPath(path))
			return nil
		}
		if !d.Type().IsRegular() {
			// 符号链接不跟随（防越界扫描），但跳过必须可见，不得静默漏扫。
			// IncludeHidden 开启时同样不跟随。
			st.symlinkSkipped++
			if d.Type()&fs.ModeSymlink != 0 {
				st.addSkipDetail("目录扫描已跳过符号链接（不跟随，避免越界扫描）: %s", relPath(path))
			} else {
				st.addSkipDetail("目录扫描已跳过非普通文件（设备/FIFO/套接字等）: %s", relPath(path))
			}
			return nil
		}
		if maxFilesPerDir > 0 && candidates >= maxFilesPerDir {
			if !st.fileLimitHit {
				st.fileLimitHit = true
				st.addSkipDetail("目录扫描文件数已达上限 %d 个，后续文件已跳过（结果为部分扫描）", maxFilesPerDir)
			}
			return fs.SkipAll
		}
		candidates++
		return visit(path)
	})
	return st, err
}

func loadDirSourcesBudgetContext(ctx context.Context, root string, b *Budget) ([]FileSource, error) {
	return loadDirSourcesBudgetContextOpts(ctx, root, b, DirOptions{})
}

func loadDirSourcesBudgetContextOpts(ctx context.Context, root string, b *Budget, opts DirOptions) ([]FileSource, error) {
	var out []FileSource
	readFiles, analyzableFiles, noContentFiles, readErrorFiles := 0, 0, 0, 0
	relPath := func(p string) string {
		if r, rerr := filepath.Rel(root, p); rerr == nil && r != "" {
			return filepath.ToSlash(r)
		}
		return filepath.Base(p)
	}
	var stats *dirWalkStats
	// 无内容明细需并入 stats 的逐项告警；visit 在 walk 内执行，
	// stats 指针在 walk 返回后才赋值，故先用本地切片收集、事后合并。
	var extraDetails []string
	stats, err := walkDirCandidates(ctx, root, opts, func(path string) error {
		if info, ierr := os.Stat(path); ierr == nil {
			if b != nil && info.Size() > b.RawRemaining() {
				return fmt.Errorf("目录扫描总大小超过上限（%d MB）: %w", maxDirRawBytes>>20, ErrBudgetExceeded)
			}
		}
		src, e := loadFileSourceBudget(ctx, path, maxFileSize, b)
		if e != nil {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			// 整个目录共享的总预算/任务预算耗尽仍按预算契约返回 ErrBudgetExceeded
			// （已收集的 out 保留返回，不整批丢弃）；
			// 单文件 Content-Encoding 编码策略拒绝仅跳过该文件并告警，不中止目录遍历。
			if errors.Is(e, ErrBudgetExceeded) {
				if len(src.Chunks) > 0 {
					out = append(out, src)
					readFiles++
					analyzableFiles++
				}
				return e
			}
			// 目录扫描跳过单个不可读/解析失败文件，但保留可见告警而不是静默消失。
			readErrorFiles++
			out = append(out, FileSource{
				Path:     path,
				Warnings: []string{fmt.Sprintf("%s: %v", filepath.Base(path), e)},
			})
			return nil
		}
		readFiles++
		if len(src.Chunks) > 0 && !src.Empty {
			analyzableFiles++
		} else {
			noContentFiles++
			extraDetails = append(extraDetails,
				fmt.Sprintf("目录扫描已跳过无可分析内容文件（二进制/空文件/解析无片段）: %s", relPath(path)))
		}
		out = append(out, src)
		return nil
	})
	for _, d := range extraDetails {
		stats.addSkipDetail("%s", d)
	}
	warns := stats.warningLines(readFiles, analyzableFiles, noContentFiles, readErrorFiles)
	if len(warns) > 0 {
		if len(out) > 0 {
			out[0].Warnings = append(out[0].Warnings, warns...)
		} else {
			out = append(out, FileSource{Path: root, Warnings: warns})
		}
	}
	if err != nil {
		return out, err
	}
	return out, nil
}

// capReader 读取上限保护（SEC-4）：超过 limit 时多读 1 字节确认超限并返回错误，
// 防止 stat 之后文件增长或特殊文件（设备/FIFO）导致无界读取。
type capReader struct {
	r         io.Reader
	remaining int64
	limit     int64
	used      int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.remaining <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, fmt.Errorf("%w（上限 %d 字节）", errFileTooLarge, c.limit)
		}
		return 0, err
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	c.used += int64(n)
	return n, err
}

func loadFileSourceBudget(ctx context.Context, path string, limit int64, b *Budget) (FileSource, error) {
	return loadFileSourceLimit(ctx, path, limit, b)
}

// loadFileSourceLimit 读取文件、解析为 chunk，并在同一次读取中计算原始字节 SHA-256。
// 仅接受普通文件；读取全程受 limit 限制（SEC-4）；原始字节计入任务/进程预算。
func loadFileSourceLimit(ctx context.Context, path string, limit int64, b *Budget) (FileSource, error) {
	if err := ctx.Err(); err != nil {
		return FileSource{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return FileSource{}, err
	}
	if !info.Mode().IsRegular() {
		// 设备/FIFO/套接字等：拒绝无界读取或永久阻塞（SEC-4）。
		return FileSource{}, fmt.Errorf("不是普通文件，已跳过")
	}
	if info.Size() > limit {
		return FileSource{}, fmt.Errorf("文件超过 %d MB，已跳过", limit>>20)
	}
	var rawHeld int64 // 本文件当前占用的 raw 预算（预留值或实际读取值）
	var decBefore int64
	if b != nil {
		if rerr := b.ReserveRaw(info.Size()); rerr != nil {
			return FileSource{}, rerr
		}
		rawHeld = info.Size()
		decBefore = b.DecodedUsed()
	}
	success := false
	retainedChunks := 0
	defer func() {
		if success || b == nil {
			return
		}
		// 解析失败且无保留 chunk：释放本文件占用的 raw 与 decoded 预算，
		// 不得永久占用任务/进程配额直至 Close（A-M21）。有保留 chunk 时
		// 预算对应已保留内容，继续占用（累计上限语义）。
		if retainedChunks == 0 {
			if rawHeld > 0 {
				_ = b.AdjustRaw(-rawHeld)
			}
			if delta := b.DecodedUsed() - decBefore; delta > 0 {
				b.ReleaseDecoded(delta)
			}
		}
	}()
	adjust := func(actual int64) error {
		if b == nil {
			return nil
		}
		if aerr := b.AdjustRaw(actual - rawHeld); aerr != nil {
			return aerr
		}
		rawHeld = actual
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return FileSource{}, err
	}
	defer f.Close()
	// 打开后复检普通文件：Stat 与 Open 之间文件被换成 FIFO/设备时拒绝，
	// 避免 Open/Read 阻塞（A-M20 残余）。
	if fi, ferr := f.Stat(); ferr != nil {
		return FileSource{}, ferr
	} else if !fi.Mode().IsRegular() {
		return FileSource{}, fmt.Errorf("不是普通文件，已跳过")
	}

	// 先用结构化流式探测判断是否 HAR（.har 扩展名直接按 HAR 解析）。
	// 探测读取后 seek 回起点，再创建哈希流，保证 SHA-256 与解析消费同一路径。
	isHAR := isHARPath(path)
	probeWarn := ""
	if !isHAR {
		pr, perr := probeHARReader(f)
		if perr != nil {
			return FileSource{}, perr
		}
		isHAR = pr.isHAR
		if pr.ambiguous {
			probeWarn = plasmidPrefix(path) + pr.reason
		}
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return FileSource{}, serr
		}
	}

	// 哈希与读取共用同一条流：送入解析/解码的字节即被哈希的字节（无 TOCTOU）。
	h := sha256.New()
	newReaders := func() (*capReader, *bufio.Reader) {
		cr := &capReader{r: io.TeeReader(f, h), remaining: limit, limit: limit}
		return cr, bufio.NewReaderSize(cr, 128*1024)
	}
	cr, br := newReaders()
	if isHAR {
		// HAR 走流式解析并收集生产告警；解析失败必须显式返回错误，不得静默降级为纯文本。
		sink := &warnSink{collect: true}
		chunks, herr := parseHARReaderInternal(ctx, path, br, b, sink)
		if herr == nil {
			if cerr := ctx.Err(); cerr != nil {
				return FileSource{}, cerr
			}
			// 排空剩余原始字节，确保哈希覆盖整个文件（解析器在 entries 结束后即返回）。
			if _, derr := io.Copy(io.Discard, br); derr != nil {
				if errors.Is(derr, errFileTooLarge) {
					return FileSource{}, fmt.Errorf("文件超过 %d MB，已跳过", limit>>20)
				}
				return FileSource{}, derr
			}
			if cerr := ctx.Err(); cerr != nil {
				return FileSource{}, cerr
			}
			actual := cr.used
			if aerr := adjust(actual); aerr != nil {
				return FileSource{}, aerr
			}
			warnings := sink.finish()
			if probeWarn != "" {
				warnings = append([]string{probeWarn}, warnings...)
			}
			success = true
			return FileSource{
				Path:     path,
				SHA256:   hex.EncodeToString(h.Sum(nil)),
				Size:     actual,
				Chunks:   chunks,
				Warnings: warnings,
			}, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return FileSource{}, cerr
		}
		// 预算耗尽/解析失败时保留已解析的部分 chunk（部分扫描），
		// 错误仍返回；哈希未覆盖全文件，SHA256 留空不伪造。
		retainedChunks = len(chunks)
		warnings := sink.finish()
		if probeWarn != "" {
			warnings = append([]string{probeWarn}, warnings...)
		}
		if errors.Is(herr, ErrBudgetExceeded) && len(chunks) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"%s: 资源预算耗尽，已保留预算耗尽前解析的 %d 个片段（部分扫描）", filepath.Base(path), len(chunks)))
		}
		return FileSource{Path: path, Size: cr.used, Chunks: chunks, Warnings: warnings}, herr
	}
	data, err := io.ReadAll(br)
	if err != nil {
		if errors.Is(err, errFileTooLarge) {
			return FileSource{}, fmt.Errorf("文件超过 %d MB，已跳过", limit>>20)
		}
		return FileSource{}, err
	}
	if cerr := ctx.Err(); cerr != nil {
		return FileSource{}, cerr
	}
	actual := int64(len(data))
	if aerr := adjust(actual); aerr != nil {
		return FileSource{}, aerr
	}
	chunks, warnings, err := parseSourceInternalWarn(ctx, path, data, b)
	if err != nil {
		retainedChunks = len(chunks)
		if probeWarn != "" {
			warnings = append([]string{probeWarn}, warnings...)
		}
		return FileSource{Path: path, Size: actual, Chunks: chunks, Warnings: warnings}, err
	}
	if probeWarn != "" {
		warnings = append([]string{probeWarn}, warnings...)
	}
	success = true
	return FileSource{
		Path:     path,
		SHA256:   hex.EncodeToString(h.Sum(nil)),
		Size:     actual,
		Chunks:   chunks,
		Empty:    IsEmptyOrWhitespaceText(data),
		Warnings: warnings,
	}, nil
}

// IsEmptyOrWhitespaceText 判断原始字节是否为非二进制的空/纯空白文本
// （含 BOM/UTF-16 等解码后纯空白）。二进制与含实际内容者为 false。
func IsEmptyOrWhitespaceText(data []byte) bool {
	if isBinary(data) {
		return false
	}
	return strings.TrimSpace(string(decodeText(data))) == ""
}

func plasmidPrefix(path string) string {
	base := filepath.Base(path)
	if base == "" || base == "." {
		return ""
	}
	return base + ": "
}

// ParseSource 根据内容结构自动判断是 HAR 还是纯文本。
func ParseSource(source string, data []byte) ([]Chunk, error) {
	chunks, _, err := ParseSourceWarn(source, data)
	return chunks, err
}

// ParseSourceWarn 与 ParseSource 相同，并返回解析/降级告警（供 CLI/GUI/Service 展示）。
func ParseSourceWarn(source string, data []byte) ([]Chunk, []string, error) {
	return ParseSourceBudgetWarn(context.Background(), source, data, nil)
}

// ParseSourceBudget 与 ParseSource 相同，但解码文本计入任务预算并响应 ctx 取消。
func ParseSourceBudget(ctx context.Context, source string, data []byte, b *Budget) ([]Chunk, error) {
	chunks, _, err := ParseSourceBudgetWarn(ctx, source, data, b)
	return chunks, err
}

// ParseSourceBudgetWarn 与 ParseSourceBudget 相同，并返回生产可见告警。
func ParseSourceBudgetWarn(ctx context.Context, source string, data []byte, b *Budget) ([]Chunk, []string, error) {
	return parseSourceInternalWarn(ctx, source, data, b)
}

func parseSourceInternal(ctx context.Context, source string, data []byte, b *Budget) ([]Chunk, error) {
	chunks, _, err := parseSourceInternalWarn(ctx, source, data, b)
	return chunks, err
}

func parseSourceInternalWarn(ctx context.Context, source string, data []byte, b *Budget) ([]Chunk, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if b == nil {
		// nil 预算不再表示无限额：使用默认任务预算约束本次解析（A-M21）。
		b = NewBudget()
		defer b.Close()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	isHAR := isHARPath(source)
	probeWarn := ""
	if !isHAR {
		pr, perr := probeHARReader(bytes.NewReader(data))
		if perr != nil {
			return nil, nil, perr
		}
		isHAR = pr.isHAR
		if pr.ambiguous {
			probeWarn = pr.reason
		}
	}
	if isHAR {
		sink := &warnSink{collect: true}
		chunks, err := parseHARReaderInternal(ctx, source, bytes.NewReader(data), b, sink)
		warnings := sink.finish()
		if probeWarn != "" {
			warnings = append([]string{probeWarn}, warnings...)
		}
		if err != nil {
			// 已识别为 HAR 但解析失败：显式报错，不静默退化为纯文本扫描。
			return chunks, warnings, err
		}
		return chunks, warnings, nil
	}
	if isBinary(data) {
		return nil, nil, nil
	}
	if len(data) == 0 {
		// 空文件不产生可分析 chunk（不计入有效分析文件/实际扫描文件）。
		return nil, nil, nil
	}
	text := string(decodeText(data))
	if text == "" {
		return nil, nil, nil
	}
	if err := b.ReserveDecoded(int64(len(text))); err != nil {
		return nil, nil, fmt.Errorf("%w（纯文本内容）", err)
	}
	// 仅当解码结果与原始字节逐字节相同（合法 UTF-8 且无 BOM/转码）时，正文内
	// 的字节偏移才等于原始输入字节偏移；UTF-16/GB18030 转码或剥 BOM 后
	// 位置不可精确映射，保持 nil。
	var byteBase *int64
	if text == string(data) {
		zero := int64(0)
		byteBase = &zero
	}
	var warnings []string
	if probeWarn != "" {
		warnings = []string{probeWarn}
	}
	return []Chunk{{Source: source, OriginPath: source, Text: text, ByteBase: byteBase}}, warnings, nil
}

// decodeUTF16 把 UTF-16LE/BE 字节解码为 UTF-8（奇数字节尾部丢弃并以 U+FFFD 标记）。
func decodeUTF16(data []byte, bigEndian bool) []byte {
	n := len(data) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		if bigEndian {
			u[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		} else {
			u[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
		}
	}
	out := string(utf16.Decode(u))
	if len(data)%2 == 1 {
		out += "\uFFFD"
	}
	return []byte(out)
}

// detectUTF16NoBOM 启发式识别无 BOM 的 UTF-16 文本：采样内 NUL 集中于
// 奇数位（LE）或偶数位（BE）且另一半字节多为可打印 ASCII。
// 返回 (是否 UTF-16, 是否大端)。
func detectUTF16NoBOM(data []byte) (bool, bool) {
	n := len(data)
	if n > 1024 {
		n = 1024
	}
	if n < 16 {
		return false, false
	}
	n -= n % 2
	var nulEven, nulOdd, printable int
	for i := 0; i < n; i++ {
		c := data[i]
		if c == 0 {
			if i%2 == 0 {
				nulEven++
			} else {
				nulOdd++
			}
		} else if c >= 0x20 && c < 0x7f {
			printable++
		}
	}
	pairs := n / 2
	// LE: 高字节（奇数位）为 NUL；BE: 高字节（偶数位）为 NUL。
	if nulOdd > pairs*3/10 && nulEven == 0 && printable > pairs/2 {
		return true, false
	}
	if nulEven > pairs*3/10 && nulOdd == 0 && printable > pairs/2 {
		return true, true
	}
	return false, false
}

// charsetFromMime 从 MIME/Content-Type 值中提取 charset 参数（小写）。
func charsetFromMime(mime string) string {
	for _, part := range strings.Split(mime, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "charset") {
			return strings.ToLower(strings.Trim(strings.TrimSpace(v), `"`))
		}
	}
	return ""
}

// decodeLatin1 按 ISO-8859-1（或 windows-1252 的 0x80-0x9F 映射）转 UTF-8。
func decodeLatin1(data []byte, windows1252 bool) []byte {
	// windows-1252 0x80-0x9F 映射（未定义位映射为同值控制符）。
	cp1252 := [32]rune{
		0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
		0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
		0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
		0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
	}
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		if windows1252 && c >= 0x80 && c < 0xA0 {
			b.WriteRune(cp1252[c-0x80])
		} else {
			b.WriteRune(rune(c))
		}
	}
	return []byte(b.String())
}

// decodeTextCharset 按声明的 charset（可为空）把文本统一为 UTF-8。
// 优先级：BOM（UTF-8/UTF-16LE/BE）> 声明 charset > 无 BOM UTF-16 启发式 >
// 合法 UTF-8 原样 > GB18030 > 逐字节替换。声明 charset 与内容明显矛盾时
// （如声明 utf-8 但非法）回退到自动判定，不整段丢弃。
func decodeTextCharset(data []byte, charset string) []byte {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return decodeUTF16(data[2:], false)
	}
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		return decodeUTF16(data[2:], true)
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
		if utf8.Valid(data) {
			return data
		}
	}
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-16le", "utf-16":
		return decodeUTF16(data, false)
	case "utf-16be":
		return decodeUTF16(data, true)
	case "iso-8859-1", "latin1", "iso8859-1", "iso_8859-1":
		return decodeLatin1(data, false)
	case "windows-1252", "cp1252":
		return decodeLatin1(data, true)
	case "gb18030", "gbk", "gb2312", "gb_2312", "x-gbk":
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "big5", "big5-hkscs":
		if decoded, err := traditionalchinese.Big5.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "shift_jis", "shift-jis", "sjis", "windows-31j":
		if decoded, err := japanese.ShiftJIS.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "euc-jp":
		if decoded, err := japanese.EUCJP.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "iso-2022-jp":
		if decoded, err := japanese.ISO2022JP.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "euc-kr", "windows-949":
		if decoded, err := korean.EUCKR.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
			return decoded
		}
	case "utf-8", "utf8", "us-ascii", "ascii":
		if utf8.Valid(data) {
			return data
		}
		// 声明与内容矛盾：落入自动判定。
	}
	if ok, be := detectUTF16NoBOM(data); ok {
		return decodeUTF16(data, be)
	}
	if utf8.Valid(data) {
		return data
	}
	if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
		return decoded
	}
	return []byte(strings.ToValidUTF8(string(data), "\uFFFD"))
}

// decodeText 把文本统一为 UTF-8（无 charset 声明时的自动判定）。
func decodeText(data []byte) []byte {
	return decodeTextCharset(data, "")
}

// isBinary 判断数据是否为二进制：采样前 8192 字节，按 NUL 与控制字符占比判定。
// UTF-16 文本（有/无 BOM）不是二进制；文本中单个 NUL 不整段丢弃；
// 前 1024 字节为文本、其后为二进制的数据也能识别（A-M18）。
func isBinary(data []byte) bool {
	if len(data) >= 2 && ((data[0] == 0xFF && data[1] == 0xFE) || (data[0] == 0xFE && data[1] == 0xFF)) {
		return false
	}
	if ok, _ := detectUTF16NoBOM(data); ok {
		return false
	}
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	if n == 0 {
		return false
	}
	nul, ctrl := 0, 0
	for i := 0; i < n; i++ {
		c := data[i]
		switch {
		case c == 0:
			nul++
			ctrl++
		case c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f':
			ctrl++
		case c == 0x7f:
			ctrl++
		}
	}
	if nul >= 2 {
		return true
	}
	return ctrl*10 > n*3 // 控制字符占比 >30%
}

// ------------------------------- HAR ---------------------------------------

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// harStatus 兼容标准 HAR 的数字 status 与常见的数字字符串（如 "200"）；
// 其他类型/非数字值返回错误，仅跳过该条 entry 而非放宽解析整个文件。
type harStatus int

func (s *harStatus) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*s = 0
		return nil
	}
	if b[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		str = strings.TrimSpace(str)
		if str == "" {
			*s = 0
			return nil
		}
		n, err := strconv.Atoi(str)
		if err != nil || n < 0 || n > 999 {
			return fmt.Errorf("status 字段不是有效 HTTP 状态码: %q", str)
		}
		*s = harStatus(n)
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if n < 0 || n > 999 {
		return fmt.Errorf("status 字段超出 HTTP 状态码范围: %d", n)
	}
	*s = harStatus(n)
	return nil
}

type harEntry struct {
	Request struct {
		Method      string         `json:"method"`
		URL         string         `json:"url"`
		Headers     []harNameValue `json:"headers"`
		Cookies     []harNameValue `json:"cookies"`
		QueryString []harNameValue `json:"queryString"`
		PostData    struct {
			MimeType string         `json:"mimeType"`
			Text     string         `json:"text"`
			Encoding string         `json:"encoding"`
			Params   []harNameValue `json:"params"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status      harStatus      `json:"status"`
		RedirectURL string         `json:"redirectURL"`
		Headers     []harNameValue `json:"headers"`
		Cookies     []harNameValue `json:"cookies"`
		Content     struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

// ParseHAR 把 HAR 的每条记录拆成若干片段：请求 URL / 请求头 / 请求体 / 响应头 / 响应体。
// 响应体若是 base64 编码（encoding=base64）会先解码；带 Content-Encoding
// （gzip / deflate / br）的请求体与响应体会先解压；二进制内容跳过。
func ParseHAR(source string, data []byte) ([]Chunk, error) {
	return ParseHARReader(source, bytes.NewReader(data))
}

// ParseHARReader 流式解析 HAR：逐条解码 log.entries，不把整个文件读进内存。
// 单条 entry 损坏（语法级或类型不匹配）时跳过该条，不影响其余记录。
func ParseHARReader(source string, r io.Reader) ([]Chunk, error) {
	chunks, _, err := ParseHARReaderWarn(source, r)
	return chunks, err
}

// ParseHARReaderWarn 与 ParseHARReader 相同，但额外返回警告列表：
// 被跳过的损坏 entry、未闭合的数组等，供上层显式呈现，不静默丢数据。
// 警告列表有固定上限（maxHARWarns），超过后汇总为一条“另有 N 条警告已省略”。
func ParseHARReaderWarn(source string, r io.Reader) ([]Chunk, []string, error) {
	return ParseHARReaderWarnContext(context.Background(), source, r)
}

// ParseHARReaderWarnContext 与 ParseHARReaderWarn 相同，支持 ctx 取消与
// 单次解析总内容预算（SEC-3：跨 entry 的解压/内容总量有界）。
func ParseHARReaderWarnContext(ctx context.Context, source string, r io.Reader) ([]Chunk, []string, error) {
	sink := &warnSink{collect: true}
	chunks, err := parseHARReaderInternal(ctx, source, r, nil, sink)
	return chunks, sink.finish(), err
}

// parseHARReaderInternal 是统一 HAR 流式解析入口：
//   - task 非 nil：解码累计字节计入任务/进程预算，耗尽返回 ErrBudgetExceeded；
//   - sink 为 nil：生产路径不分配任何警告字符串（仅计数/忽略），避免“先完整分配再丢弃”。
func parseHARReaderInternal(ctx context.Context, source string, r io.Reader, task *Budget, sink *warnSink) ([]Chunk, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	br := bufio.NewReader(r)
	if p, err := br.Peek(3); err == nil && bytes.Equal(p, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("HAR 解析失败: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("HAR 顶层不是 JSON 对象")
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("HAR 解析失败: %w", err)
		}
		key, _ := kt.(string)
		if key != "log" {
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("HAR 解析失败: %w", err)
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("HAR 解析失败: %w", err)
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			// log 不是对象：跳过其内容，继续找后续重复 log 键（A-M15）。
			if err := skipValueRest(dec, tok); err != nil {
				return nil, fmt.Errorf("HAR 解析失败: %w", err)
			}
			continue
		}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("HAR 解析失败: %w", err)
			}
			key, _ := kt.(string)
			if key != "entries" {
				if err := skipJSONValue(dec); err != nil {
					return nil, fmt.Errorf("HAR 解析失败: %w", err)
				}
				continue
			}
			tok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("HAR 解析失败: %w", err)
			}
			if d, ok := tok.(json.Delim); !ok || d != '[' {
				// entries 不是数组：跳过其内容，继续找后续重复 entries 键。
				if err := skipValueRest(dec, tok); err != nil {
					return nil, fmt.Errorf("HAR 解析失败: %w", err)
				}
				continue
			}
			// token 级容错切分（D3）：单条 entry 语法损坏时跳过该条、保留其余，
			// 元素下标按原始位置累计，entries[i] 结构不因坏 entry 丢失。
			remaining := maxTotalDecodedBytes
			if task != nil {
				if tr := task.DecodedRemaining(); tr < remaining {
					remaining = tr
				}
			}
			budget := &scanBudget{remaining: remaining, task: task}
			chunks, perr := parseEntriesTolerantContext(ctx, source, io.MultiReader(dec.Buffered(), br), budget, sink)
			if perr != nil {
				if errors.Is(perr, errHAREntryLimit) {
					// entry 数达上限：已告警截断，保留已收集部分（可能为空），
					// 不按“无可扫描内容”报错——截断原因已在警告中明示，非静默。
					return chunks, nil
				}
				return chunks, perr
			}
			// entries 数组消费完毕；HAR 其余字段（log.creator 等）无扫描价值，直接返回。
			if len(chunks) == 0 {
				return nil, fmt.Errorf("HAR 解析失败: entries 中没有可扫描内容（所有 entry 为空或损坏），拒绝静默降级为纯文本")
			}
			return chunks, nil
		}
		// 本 log 无 entries 数组：消费 log 闭合符，继续找重复 log 键。
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("HAR 解析失败: %w", err)
		}
	}
	// entries 数组在解析到 '[' 时即消费并返回；走到这里说明没有 entries。
	return nil, fmt.Errorf("HAR 中没有 entries")
}

// maxHARWarns 收集警告时的固定上限；超过后仅累计计数并在末尾输出一条汇总，
// 防止大量畸形元素（如 8MB 文件中的数百万空元素）分配 GB 级警告字符串（P1.4.1）。
var harNullLiteral = []byte("null")

const maxHARWarns = 128

// warnSink 有界警告收集器。collect=false（生产路径）时不分配任何警告字符串。
type warnSink struct {
	collect bool
	warns   []string
	dropped int
}

func (w *warnSink) addf(format string, args ...any) {
	if w == nil || !w.collect {
		return
	}
	if len(w.warns) < maxHARWarns {
		w.warns = append(w.warns, fmt.Sprintf(format, args...))
		return
	}
	w.dropped++
}

// finish 返回收集到的警告；若有省略则追加一条汇总。[1:]
func (w *warnSink) finish() []string {
	if w == nil || !w.collect {
		return nil
	}
	if w.dropped > 0 {
		dropped := w.dropped
		w.dropped = 0
		w.warns = append(w.warns, fmt.Sprintf("另有 %d 条警告已省略（警告上限 %d 条）", dropped, maxHARWarns))
	}
	return w.warns
}

// scanBudget 单次解析的累计内容预算（SEC-3）并关联任务级预算（P1.4.1）。
type scanBudget struct {
	remaining   int64 // 本次解析剩余可写入 chunks 的文本字节（单次上限）
	warned      bool
	chunks      int     // 本次解析已生成的 chunk 数（数量上限计数）
	chunkWarned bool    // chunk 数超限告警只发一次
	task        *Budget // 可选：任务级共享预算（原始/解码 + 进程级配额）
}

// appendChunk 在预算内追加 chunk：
//   - 单次解析上限超出：无任务预算时告警一次并跳过（兼容既有 API 语义），
//     有任务预算（生产路径）时返回 ErrBudgetExceeded；
//   - 任务/进程预算超出：返回 ErrBudgetExceeded（明确可识别，不静默忽略）。
func appendChunk(chunks *[]Chunk, sink *warnSink, b *scanBudget, source, path, text string, meta *chunkMeta) error {
	if b != nil && maxChunksPerParse > 0 && b.chunks >= maxChunksPerParse {
		if !b.chunkWarned {
			b.chunkWarned = true
			sink.addf("%s: chunk 数已达上限 %d，后续片段已跳过（结果为部分扫描）", path, maxChunksPerParse)
		}
		return nil
	}
	if b != nil && int64(len(text)) > b.remaining {
		if b.task != nil {
			return fmt.Errorf("%w: 单次解析内容预算耗尽（%s）", ErrBudgetExceeded, path)
		}
		if !b.warned {
			b.warned = true
			sink.addf("%s: 已超过单次解析总内容上限 %d MB，后续内容已跳过", path, maxTotalDecodedBytes>>20)
		}
		return nil
	}
	if b != nil && b.task != nil {
		if err := b.task.ReserveDecoded(int64(len(text))); err != nil {
			return fmt.Errorf("%w（%s）", err, path)
		}
	}
	if b != nil {
		if int64(len(text)) > b.remaining {
			b.remaining = 0
		} else {
			b.remaining -= int64(len(text))
		}
	}
	ch := Chunk{Source: source, Path: path, OriginPath: source, Text: text}
	if meta != nil {
		ch.HTTP = meta.http
		ch.ByteBase = meta.byteBase
	}
	*chunks = append(*chunks, ch)
	if b != nil {
		b.chunks++
	}
	return nil
}

// chunkMeta 是 appendChunk 的可选来源语义（HTTP 元数据与原始字节基址）。
type chunkMeta struct {
	http     *HTTPMeta
	byteBase *int64
}

// parseEntriesTolerantContext 从已消费 '[' 的 entries 数组字节流中容错切分顶层元素。
// 逐元素 json.Unmarshal：语法损坏/类型不匹配的元素跳过并记入有界警告收集器；
// 元素下标 i 按原始位置累计，有效 entry 的 entries[i] 路径不因坏 entry 重排。
// 已知边界：括号/引号不闭合的损坏会吞掉其后的元素（此前已切出的元素不受影响）。
// 预算（budget）跨 entry 共享；ctx 取消在字节循环与逐层解码边界返回 ctx.Err()。
// errHAREntryLimit 内部哨兵：entry 数达上限后停止解析并保留已收集部分（非失败）。
var errHAREntryLimit = errors.New("har entry limit reached")

func parseEntriesTolerantContext(ctx context.Context, source string, rd io.Reader, budget *scanBudget, sink *warnSink) (chunks []Chunk, err error) {
	br := bufio.NewReader(rd)
	var buf []byte
	depth := 0
	inStr := false
	esc := false
	started := false
	i := 0
	off := 0
	emit := func() error {
		if maxHAREntries > 0 && i >= maxHAREntries {
			sink.addf("HAR entry 数已达上限 %d，后续 entry 已跳过（结果为部分扫描）", maxHAREntries)
			i++
			buf = buf[:0]
			started = false
			return errHAREntryLimit
		}
		raw := bytes.TrimSpace(buf)
		var ierr error
		switch {
		case len(raw) == 0:
			sink.addf("entries[%d] 为空元素，已跳过", i)
		case bytes.Equal(raw, harNullLiteral):
			// 显式识别 null，避免对海量 null 元素逐个 json.Unmarshal 分配临时对象。
			sink.addf("entries[%d] 为 null，已跳过", i)
		case raw[0] != '{':
			// 非对象 JSON 元素（数字/字符串/数组等）类型不匹配，无需进入 Unmarshal。
			sink.addf("entries[%d] 解析失败，已跳过: 元素不是 JSON 对象", i)
		default:
			var en *harEntry
			if uerr := json.Unmarshal(raw, &en); uerr != nil {
				sink.addf("entries[%d] 解析失败，已跳过: %v", i, uerr)
			} else if en == nil {
				sink.addf("entries[%d] 为 null，已跳过", i)
			} else {
				cs, cerr := entryChunksWithBudgetContext(ctx, source, i, *en, budget, sink)
				chunks = append(chunks, cs...)
				if cerr != nil {
					ierr = cerr
				}
			}
		}
		i++
		buf = buf[:0]
		started = false
		return ierr
	}
	for {
		if off&0x1FFF == 0 {
			if cerr := ctx.Err(); cerr != nil {
				return chunks, cerr
			}
		}
		c, rerr := br.ReadByte()
		if rerr != nil { // EOF / 读错误
			if cerr := ctx.Err(); cerr != nil {
				return chunks, cerr
			}
			if started {
				if eerr := emit(); eerr != nil {
					return chunks, eerr
				}
			}
			sink.addf("entries 数组未正常闭合（文件截断或损坏），已按切出的元素返回")
			return chunks, nil
		}
		off++
		if inStr {
			buf = append(buf, c)
			if esc {
				esc = false
				continue
			}
			switch c {
			case '\\':
				esc = true
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			started = true
			buf = append(buf, c)
		case '{', '[':
			depth++
			started = true
			buf = append(buf, c)
		case '}':
			if depth > 0 {
				depth--
			}
			started = true
			buf = append(buf, c)
		case ']':
			if depth == 0 { // entries 数组结束
				if started {
					if eerr := emit(); eerr != nil {
						return chunks, eerr
					}
				}
				return chunks, nil
			}
			depth--
			buf = append(buf, c)
		case ',':
			if depth == 0 {
				if eerr := emit(); eerr != nil {
					return chunks, eerr
				}
			} else {
				buf = append(buf, c)
			}
		default:
			if !started {
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					continue
				}
				started = true
			}
			buf = append(buf, c)
		}
	}
}

// entryChunks 为单条 entry 生成 chunks（无共享预算；兼容既有测试/调用方）。
func entryChunks(source string, i int, en harEntry) ([]Chunk, []string) {
	sink := &warnSink{collect: true}
	chunks, err := entryChunksWithBudgetContext(context.Background(), source, i, en,
		&scanBudget{remaining: maxTotalDecodedBytes}, sink)
	if err != nil {
		sink.addf("entries[%d]: %v", i, err)
	}
	return chunks, sink.finish()
}

// entryChunksWithBudget 为单条 entry 生成 chunks（无任务预算；兼容既有测试/调用方）。
func entryChunksWithBudget(source string, i int, en harEntry, budget *scanBudget) ([]Chunk, []string) {
	sink := &warnSink{collect: true}
	chunks, err := entryChunksWithBudgetContext(context.Background(), source, i, en, budget, sink)
	if err != nil {
		sink.addf("entries[%d]: %v", i, err)
	}
	return chunks, sink.finish()
}

// entryChunksWithBudgetContext 生成一条 entry 的 chunks，并在共享预算内计数。
// ctx 取消与共享任务/进程预算耗尽返回错误；单条 entry 内的 base64 解码失败、
// Content-Encoding 策略拒绝或解压失败仅告警并跳过对应消息体，保留该条其余片段及后续 entry。
func entryChunksWithBudgetContext(ctx context.Context, source string, i int, en harEntry, budget *scanBudget, sink *warnSink) ([]Chunk, error) {
	base := fmt.Sprintf("entries[%d]", i)
	var chunks []Chunk
	req := en.Request
	resp := en.Response
	if req.Method == "" && req.URL == "" && len(req.Headers) == 0 && len(req.Cookies) == 0 &&
		len(req.QueryString) == 0 && req.PostData.Text == "" &&
		len(req.PostData.Params) == 0 && int(resp.Status) == 0 && len(resp.Headers) == 0 &&
		len(resp.Cookies) == 0 && resp.Content.Text == "" && resp.RedirectURL == "" {
		sink.addf("%s: 缺少 request/response 内容，已跳过", base)
		return chunks, nil
	}
	// Content-Type 优先取对应消息体声明的 MIME，缺省回退同名请求/响应头。
	reqMime := strings.TrimSpace(req.PostData.MimeType)
	if reqMime == "" {
		reqMime = strings.TrimSpace(joinHeaderValue(req.Headers, "Content-Type"))
	}
	respMime := strings.TrimSpace(resp.Content.MimeType)
	if respMime == "" {
		respMime = strings.TrimSpace(joinHeaderValue(resp.Headers, "Content-Type"))
	}
	// appendHTTP 为 HAR 片段附加事务语义与可靠部位：Method/URL/Status 属于该
	// 条目事务（请求与响应片段都可据此追溯），MimeType 按部位取对应消息类型，
	// 取不到时保持空值（不伪造）。ByteBase 恒 nil：HAR 字段经过 JSON 解码、
	// base64/解压与转码，片段内偏移无法精确映射回原始 HAR 文件字节。
	reqHeaderNames := harNonStandardHeaderNames(req.Headers)
	reqBodyParams := harBodyParamNames(reqMime, req.PostData.Text, req.PostData.Encoding, req.PostData.Params)
	appendOne := func(part, path, text, mime string) error {
		return appendChunk(&chunks, sink, budget, source, path, text, &chunkMeta{
			http: &HTTPMeta{
				EntryIndex:     i,
				ReqMethod:      req.Method,
				ReqURL:         req.URL,
				RespStatus:     int(resp.Status),
				MimeType:       mime,
				Part:           part,
				ReqHeaderNames: reqHeaderNames,
				ReqBodyParams:  reqBodyParams,
			},
		})
	}
	decodeLimit := func() (int64, bool, bool) {
		if budget != nil && budget.remaining <= 0 {
			if budget.task != nil {
				return 0, false, false
			}
			if !budget.warned {
				budget.warned = true
				sink.addf("%s: 已超过单次解析总内容上限 %d MB，后续内容已跳过", base, maxTotalDecodedBytes>>20)
			}
			return 0, false, false
		}
		lim := maxDecompressedBytes
		if budget != nil && budget.remaining < lim {
			lim = budget.remaining
		}
		if budget != nil && budget.task != nil {
			if tr := budget.task.DecodedRemaining(); tr < lim {
				lim = tr
			}
		}
		return lim, true, lim < maxDecompressedBytes
	}
	exhausted := func() error {
		if budget != nil && budget.task != nil {
			return fmt.Errorf("%w: 单次解析内容预算耗尽", ErrBudgetExceeded)
		}
		return nil
	}
	// decodeBody 执行 base64 与 Content-Encoding 解码；仅 ctx 取消或共享任务预算耗尽
	// 返回非 nil error，其余失败输出告警并返回 include=false（跳过该消息体）。
	decodeBody := func(bodyText string, encoding string, encHdr, path, mime string) (text string, include bool, err error) {
		raw := []byte(bodyText)
		encName := strings.ToLower(strings.TrimSpace(encoding))
		isB64 := encName == "base64" || encName == "base64url"
		if encName != "" && !isB64 {
			// HAR 规范 encoding 仅 base64；未知值不得静默忽略（A-M17）。
			sink.addf("%s: 未知的 content encoding %q，按明文处理该消息体", path, encoding)
		}
		if isB64 {
			dec, berr := decodeHARBase64(bodyText)
			if berr != nil {
				sink.addf("%s: base64 解码失败，已跳过该消息体: %v", path, berr)
				return "", false, nil
			}
			raw = dec
		}
		lim, ok, constrained := decodeLimit()
		if !ok {
			if eerr := exhausted(); eerr != nil {
				return "", false, eerr
			}
			return "", false, nil
		}
		decoded, skipBody, dwarns, limited, derr := decodeContentBudget(ctx, raw, encHdr, lim)
		if derr != nil {
			if cerr := ctx.Err(); cerr != nil {
				return "", false, cerr
			}
			if errors.Is(derr, ErrBudgetExceeded) {
				return "", false, derr
			}
			// Content-Encoding 策略拒绝（如重复/非法编码）等非取消错误：
			// 输出 dwarns 告警并跳过该消息体，不丢弃本条其余片段或中止整个 HAR。
			for _, w := range dwarns {
				sink.addf("%s: %s", path, w)
			}
			if len(dwarns) == 0 {
				sink.addf("%s: 内容解码失败，已跳过该消息体: %v", path, derr)
			}
			return "", false, nil
		}
		if limited && constrained && budget != nil && budget.task != nil {
			return "", false, fmt.Errorf("%w: 消息体解码输出超过任务剩余预算（%s）", ErrBudgetExceeded, path)
		}
		for _, w := range dwarns {
			sink.addf("%s: %s", path, w)
		}
		if skipBody {
			return "", false, nil
		}
		if isBinary(decoded) {
			// 解码后为二进制（含损坏流解出的垃圾）→ 不扫描，且给出诊断，不静默丢弃（D6 复核）。
			if (hasContentEncoding(encHdr) || isB64) && len(decoded) > 0 {
				sink.addf("%s: 解码结果为二进制，已跳过该消息体", path)
			}
			return "", false, nil
		}
		return string(decodeTextCharset(decoded, charsetFromMime(mime))), true, nil
	}

	if req.URL != "" {
		if err := appendOne(PartReqURL, base+".request.url", string(decodeText([]byte(req.Method+" "+req.URL))), respMime); err != nil {
			return chunks, err
		}
	}
	if len(req.Headers) > 0 {
		if err := appendOne(PartReqHeaders, base+".request.headers", string(decodeText([]byte(headersText(req.Headers)))), reqMime); err != nil {
			return chunks, err
		}
	}
	// HAR request.cookies 数组：补发未在 Cookie 请求头中体现的 Cookie 对，格式 Cookie: Name=Value。
	if len(req.Cookies) > 0 {
		seen := map[string]bool{}
		for _, h := range req.Headers {
			if strings.EqualFold(h.Name, "Cookie") {
				for _, seg := range strings.Split(h.Value, ";") {
					seg = strings.TrimSpace(seg)
					if seg != "" {
						seen[seg] = true
					}
				}
			}
		}
		var b strings.Builder
		for _, c := range req.Cookies {
			if c.Name == "" {
				continue
			}
			pair := c.Name + "=" + c.Value
			if seen[pair] {
				continue
			}
			seen[pair] = true
			b.WriteString("Cookie: ")
			b.WriteString(pair)
			b.WriteByte('\n')
		}
		if b.Len() > 0 {
			if err := appendOne(PartReqHeaders, base+".request.cookies", b.String(), ""); err != nil {
				return chunks, err
			}
		}
	}
	// HAR request.queryString 数组：与 req.URL 中的 query 多重集比对，仅补发未体现的参数项。
	if qsLines := extraHARQueryParams(req.URL, req.QueryString); len(qsLines) > 0 {
		text := strings.Join(qsLines, "\n") + "\n"
		if err := appendOne(PartReqURL, base+".request.queryString", text, respMime); err != nil {
			return chunks, err
		}
	}
	// 请求体：支持 postData.encoding=base64；text 与 params 同时存在时合并 text 中
	// 未包含的额外 params 项，避免镜像参数重复计数且不漏掉 params 独有参数。
	if req.PostData.Text != "" || len(req.PostData.Params) > 0 {
		var bodyText string
		if req.PostData.Text != "" {
			txt, ok, derr := decodeBody(req.PostData.Text, req.PostData.Encoding,
				joinHeaderValue(req.Headers, "Content-Encoding"), base+".request.post_data", reqMime)
			if derr != nil {
				return chunks, derr
			}
			if ok {
				bodyText = txt
			}
		}
		var extraParams []string
		paramSeen := map[string]bool{}
		for _, p := range req.PostData.Params {
			pair := p.Name + "=" + p.Value
			if paramSeen[pair] {
				continue
			}
			paramSeen[pair] = true
			if strings.Contains(bodyText, pair) ||
				strings.Contains(bodyText, queryEscapeLite(p.Name)+"="+queryEscapeLite(p.Value)) {
				continue
			}
			extraParams = append(extraParams, pair)
		}
		if len(extraParams) > 0 {
			if bodyText != "" && !strings.HasSuffix(bodyText, "\n") {
				bodyText += "\n"
			}
			bodyText += strings.Join(extraParams, "\n") + "\n"
		}
		if strings.TrimSpace(bodyText) != "" {
			if err := appendOne(PartReqBody, base+".request.post_data", bodyText, reqMime); err != nil {
				return chunks, err
			}
		}
	}
	if len(resp.Headers) > 0 {
		if err := appendOne(PartRespHeaders, base+".response.headers", string(decodeText([]byte(headersText(resp.Headers)))), respMime); err != nil {
			return chunks, err
		}
	}
	// HAR response.cookies 数组：补发未在 Set-Cookie 响应头中体现的 Cookie 对，格式 Set-Cookie: Name=Value。
	if len(resp.Cookies) > 0 {
		seen := map[string]bool{}
		for _, h := range resp.Headers {
			if strings.EqualFold(h.Name, "Set-Cookie") {
				first := strings.TrimSpace(strings.SplitN(h.Value, ";", 2)[0])
				if first != "" {
					seen[first] = true
				}
			}
		}
		var b strings.Builder
		for _, c := range resp.Cookies {
			if c.Name == "" {
				continue
			}
			pair := c.Name + "=" + c.Value
			if seen[pair] {
				continue
			}
			seen[pair] = true
			b.WriteString("Set-Cookie: ")
			b.WriteString(pair)
			b.WriteByte('\n')
		}
		if b.Len() > 0 {
			if err := appendOne(PartRespHeaders, base+".response.cookies", b.String(), ""); err != nil {
				return chunks, err
			}
		}
	}
	// HAR response.redirectURL：重定向目标常携带 token/password 查询参数，必须建模扫描；
	// 与 Location 响应头完全相同时不重复补发，避免同一秘密重复计数。
	if resp.RedirectURL != "" && joinHeaderValue(resp.Headers, "Location") != resp.RedirectURL {
		if err := appendOne(PartRespHeaders, base+".response.redirect_url",
			string(decodeText([]byte("Location: "+resp.RedirectURL))), ""); err != nil {
			return chunks, err
		}
	}
	if resp.Content.Text != "" {
		txt, ok, derr := decodeBody(resp.Content.Text, resp.Content.Encoding,
			joinHeaderValue(resp.Headers, "Content-Encoding"), base+".response.body", respMime)
		if derr != nil {
			return chunks, derr
		}
		if ok && strings.TrimSpace(txt) != "" {
			if err := appendOne(PartRespBody, base+".response.body", txt, respMime); err != nil {
				return chunks, err
			}
		}
	}
	return chunks, nil
}

// decodeHARBase64 解码 HAR 中的 base64 文本：容忍换行/空白，支持标准/URL-safe
// 字母表与带填充/无填充形式；非法输入返回明确错误由调用方告警并跳过（A-M17）。
func decodeHARBase64(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if dec, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return dec, nil
	}
	if dec, err := base64.URLEncoding.DecodeString(clean); err == nil {
		return dec, nil
	}
	trimmed := strings.TrimRight(clean, "=")
	if dec, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return dec, nil
	}
	return base64.RawURLEncoding.DecodeString(trimmed)
}

// extraHARQueryParams 返回 queryString 数组中未被 req.URL query 覆盖的参数（Name=Value）。
// 对 URL query 做百分号解码并以多重集计数，避免 URL 与 queryString 镜像时重复计数。
func extraHARQueryParams(rawURL string, qs []harNameValue) []string {
	if len(qs) == 0 {
		return nil
	}
	urlCounts := map[string]int{}
	if qIdx := strings.IndexByte(rawURL, '?'); qIdx >= 0 {
		q := rawURL[qIdx+1:]
		if hIdx := strings.IndexByte(q, '#'); hIdx >= 0 {
			q = q[:hIdx]
		}
		for _, seg := range strings.Split(q, "&") {
			if seg == "" {
				continue
			}
			name, val, _ := strings.Cut(seg, "=")
			urlCounts[queryUnescapeLite(name)+"\x00"+queryUnescapeLite(val)]++
		}
	}
	emitted := map[string]bool{}
	var out []string
	for _, p := range qs {
		key := p.Name + "\x00" + p.Value
		if urlCounts[key] > 0 {
			urlCounts[key]--
			continue
		}
		if emitted[key] {
			continue
		}
		emitted[key] = true
		out = append(out, p.Name+"="+p.Value)
	}
	return out
}

func queryUnescapeLite(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	hexVal := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
			} else {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func queryEscapeLite(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// skipJSONValue 跳过当前 JSON 值（标量或容器），保持 decoder 流位置正确。
func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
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
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	return nil
}

// harStandardHeaders 是端点 meta 里不收录的常规请求头（只留 token/X-* 等
// 业务相关头名；不收值，避免把会话秘密带进端点 meta）。
var harStandardHeaders = map[string]bool{
	"host": true, "user-agent": true, "accept": true, "accept-encoding": true,
	"accept-language": true, "accept-charset": true, "connection": true,
	"content-type": true, "content-length": true, "referer": true,
	"origin": true, "cookie": true, "cache-control": true, "pragma": true,
	"upgrade-insecure-requests": true, "sec-fetch-dest": true,
	"sec-fetch-mode": true, "sec-fetch-site": true, "sec-fetch-user": true,
	"sec-ch-ua": true, "sec-ch-ua-mobile": true, "sec-ch-ua-platform": true,
	"dnt": true, "te": true, "priority": true,
}

func harNonStandardHeaderNames(hs []harNameValue) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range hs {
		name := strings.TrimSpace(h.Name)
		if name == "" || harStandardHeaders[strings.ToLower(name)] || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// harBodyParamNames 提取请求体参数名：postData.params 优先，form 文本按
// 键名解析，JSON 文本取顶层键。只出名字不出值。
func harBodyParamNames(mime, text, encoding string, params []harNameValue) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] || len(out) >= 128 {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, p := range params {
		add(p.Name)
	}
	if strings.EqualFold(strings.TrimSpace(encoding), "base64") {
		if dec, err := decodeHARBase64(text); err == nil {
			text = string(dec)
		}
	}
	m := strings.ToLower(mime)
	switch {
	case strings.Contains(m, "application/x-www-form-urlencoded"):
		for _, seg := range strings.Split(text, "&") {
			name, _, _ := strings.Cut(seg, "=")
			add(queryUnescapeLite(name))
		}
	case strings.Contains(m, "json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(text), &obj) == nil {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				add(k)
			}
		}
	}
	return out
}

func headersText(hs []harNameValue) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\n")
	}
	return b.String()
}
