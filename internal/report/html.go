package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"strings"
)

// newCSPNonce 生成每个报告独立的内联脚本 nonce（CSP 纵深防御，SEC-6）。
func newCSPNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// RenderHTML 输出单文件离线报告：数据内嵌、无外部资源、不发任何网络请求，
// 可用浏览器直接打开并按级别/规则/置信度/关键字筛选。
//
// 安全约束（SEC-6）：内嵌 JSON 由 json.Marshal 转义（< > & 变为 \u003c 等）；
// 正文只通过 textContent 写入并对不可信文本做控制字符/双向文本中和；页面带
// CSP（default-src 'none'，脚本仅允许本次报告的 nonce），阻止外部资源与网络请求。
//
// Raw-First：HTML 内嵌数据为完整原始报告 JSON，不做脱敏；保留 JSON/HTML 转义、
// 控制字符/双向文本转义与 CSP nonce 防护。文件含原始响应片段与敏感值，请妥善保管。
func RenderHTML(w io.Writer, rep *Report) error {
	return renderHTML(w, rep)
}

func renderHTML(w io.Writer, rep *Report) error {
	if rep == nil {
		rep = &Report{}
	}
	rep = normalizeReportSlices(rep)
	data, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	// encoding/json 只转义 < > & 与控制字符；双向控制符等仍会原样出现在文件里。
	// 统一转为 \uXXXX 转义（合法 JSON，解析后由前端 clean() 再中和），避免原始
	// 双向字符在编辑器/终端查看报告源文件时产生视觉欺骗（SEC-5 纵深）。
	data = escapeJSONUnsafe(data)
	nonce, err := newCSPNonce()
	if err != nil {
		return fmt.Errorf("report: 生成 CSP nonce 失败: %w", err)
	}
	// json.Marshal 默认把 < > & 转成 \u003c 等，可安全嵌入 <script>。
	// 单次扫描替换模板占位符：替换结果绝不二次扫描，避免 title/data 或原始
	// 数据中的 __CSP_NONCE__/__DATA__/__TITLE__ 字面量被二次替换污染。
	title := html.EscapeString(fmt.Sprintf("Cormorant v%s 扫描报告", rep.Version))
	page := strings.NewReplacer(
		"__TITLE__", title,
		"__DATA__", string(data),
		"__CSP_NONCE__", nonce,
	).Replace(htmlShell)
	_, err = io.WriteString(w, page)
	return err
}

// escapeJSONUnsafe 把 JSON 文本中的不可见/双向控制字符转成 \uXXXX 转义。
// 这些字符只会出现在 JSON 字符串内，替换后仍是合法 JSON 且语义不变。
func escapeJSONUnsafe(data []byte) []byte {
	s := string(data)
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		if isUnsafeDisplayRune(r) {
			changed = true
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return data
	}
	return []byte(b.String())
}

const htmlShell = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-__CSP_NONCE__'; img-src 'none'; connect-src 'none'; font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'">
<title>__TITLE__</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--text:#1b1f26;--muted:#6b7280;--border:#e4e7ec;--accent:#2563eb;--code:#f2f4f7;--hover:#f8fafc;--a:#dc2626;--b:#b45309;--c:#6b7280;--warn:#b45309;}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161a22;--text:#e6e8ec;--muted:#98a2b3;--border:#252b37;--accent:#60a5fa;--code:#1e2430;--hover:#1a1f29;--a:#f87171;--b:#fbbf24;--c:#9ca3af;--warn:#fbbf24;}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,"Segoe UI","Microsoft YaHei",system-ui,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:12px;margin-bottom:18px}
h1{font-size:20px;margin:0;letter-spacing:.2px}
.meta{color:var(--muted);font-size:13px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.stat-num{font-size:22px;font-weight:600;line-height:1.2}
.stat-label{color:var(--muted);font-size:12px;margin-top:2px}
.toolbar{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:12px;display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;margin-bottom:14px}
.toolbar input[type=search]{flex:1 1 220px;min-width:180px;padding:7px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:13px;outline:none}
.toolbar input[type=search]:focus{border-color:var(--accent)}
select{padding:7px 8px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:13px}
.chips{display:flex;gap:6px}
.chip{padding:5px 10px;border:1px solid var(--border);border-radius:999px;background:var(--bg);color:var(--muted);font-size:12px;cursor:pointer;user-select:none}
.chip.active{background:var(--accent);border-color:var(--accent);color:#fff}
label.opt{display:flex;align-items:center;gap:5px;color:var(--muted);font-size:12px;cursor:pointer;user-select:none}
.rangebox{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:12px}
.rangebox input{width:120px}
.shown{color:var(--muted);font-size:12px;margin-left:auto}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;overflow:hidden}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{position:sticky;top:0;background:var(--card);text-align:left;color:var(--muted);font-weight:500;font-size:12px;padding:9px 10px;border-bottom:1px solid var(--border);white-space:nowrap}
tbody td{padding:9px 10px;border-bottom:1px solid var(--border);vertical-align:top}
tbody tr.row{cursor:pointer}
tbody tr.row:hover{background:var(--hover)}
tbody tr.row.open{background:var(--hover)}
.num{color:var(--muted);font-variant-numeric:tabular-nums;width:34px}
.badge{display:inline-block;min-width:20px;text-align:center;padding:1px 7px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid currentColor}
.tier-A{color:var(--a)}.tier-B{color:var(--b)}.tier-C{color:var(--c)}
.type{font-weight:500}
.rule{color:var(--muted);font-size:11px;font-family:ui-monospace,Consolas,monospace}
code.val{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:var(--code);padding:2px 6px;border-radius:5px;white-space:nowrap}
.conf{font-variant-numeric:tabular-nums;font-weight:600}
.count{color:var(--muted);white-space:nowrap}
.where{color:var(--muted);font-size:12px;max-width:280px;word-break:break-all}
.flags{white-space:nowrap}
.flag{display:inline-block;font-size:11px;color:var(--muted);border:1px solid var(--border);border-radius:5px;padding:1px 5px;margin-right:4px}
.flag.warn{color:var(--warn);border-color:currentColor}
tr.detail td{background:var(--hover);padding:12px 16px 16px}
tr.section td{background:var(--code);font-weight:600;color:var(--muted);font-size:12px}
.detail-box{display:flex;flex-direction:column;gap:8px}
.detail-meta{display:flex;flex-wrap:wrap;gap:6px 14px;color:var(--muted);font-size:12px}
.kv{font-family:ui-monospace,Consolas,monospace}
.desc{font-size:13px}
.sec{font-size:12px;color:var(--muted);margin-top:4px}
.loc{border-left:2px solid var(--border);padding:2px 0 2px 10px;display:flex;flex-direction:column;gap:3px}
.loc-head{font-size:12px;color:var(--muted);word-break:break-all}
.ctx{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:var(--code);border-radius:6px;padding:6px 8px;white-space:pre-wrap;word-break:break-all}
.more{color:var(--muted);font-size:12px}
.empty{padding:40px 16px;text-align:center;color:var(--muted)}
.foot{color:var(--muted);font-size:12px;margin-top:14px;line-height:1.7}
kbd{font-family:ui-monospace,Consolas,monospace;background:var(--code);border:1px solid var(--border);border-radius:4px;padding:0 4px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Cormorant 扫描报告</h1>
    <span class="meta" id="ver"></span>
    <span class="meta" id="gen"></span>
  </header>

  <section class="stats" id="stats"></section>
  <div id="notice" class="more"></div>

  <div class="toolbar">
    <input type="search" id="q" placeholder="搜索：值 / 类型 / 规则 / 出处 / 上下文">
    <div class="chips" id="tiers">
      <button type="button" class="chip active" data-tier="ALL">全部</button>
      <button type="button" class="chip" data-tier="A">A 结构型</button>
      <button type="button" class="chip" data-tier="B">B 上下文</button>
      <button type="button" class="chip" data-tier="C">C 线索</button>
    </div>
    <select id="rule"><option value="ALL">全部规则</option></select>
    <div class="rangebox">置信度 ≥ <input type="range" id="min" min="0" max="100" step="5" value="0"><span id="minv">0</span></div>
    <label class="opt"><input type="checkbox" id="hideT"> 隐藏待确认</label>
    <label class="opt"><input type="checkbox" id="hideP"> 隐藏占位</label>
    <span class="shown" id="shown"></span>
  </div>

  <div class="card">
    <div class="scroll">
      <table>
        <thead>
          <tr>
            <th>#</th><th>级</th><th>类型 / 规则</th><th>值</th><th>置信</th><th>次数</th><th>首个出处</th><th>标记</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="empty" id="empty" style="display:none">未发现敏感信息。</div>
  </div>

  <p class="foot">
    提示：点击任意一行展开全部出处与上下文。本报告展示完整原始提取值（未做自动脱敏）。
    本报告为单文件离线页面，不发起任何网络请求，但其中的原始值与响应片段可能含敏感信息，请妥善保管、请勿外发。
  </p>
</div>

<script type="application/json" id="report-data" nonce="__CSP_NONCE__">__DATA__</script>
<script nonce="__CSP_NONCE__">
(function () {
  var rep = {};
  try { rep = JSON.parse(document.getElementById('report-data').textContent) || {}; } catch (e) { rep = {}; }
  var findings = rep.findings || [];
  var stats = rep.stats || {};

  // 展示层中和：C0/C1 控制字符、双向文本控制符与行/段分隔符统一替换为空格（SEC-5/6）。
  var UNSAFE_DISPLAY_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060\u2066-\u2069\uFEFF]/g;
  function clean(s) { return String(s).replace(UNSAFE_DISPLAY_RE, ' '); }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = clean(text);
    return e;
  }

  document.getElementById('ver').textContent = clean('v' + (rep.version || '?'));
  document.getElementById('gen').textContent = rep.generated_at ? clean('生成于 ' + rep.generated_at) : '';

  var statDefs = [
    ['来源', stats.sources || 0],
    ['片段', stats.chunks || 0],
    ['原始命中', stats.raw_hits || 0],
    [stats.stats_incomplete ? '已知有效命中' : '完整有效命中', stats.effective_hits || 0],
    ['可见有效命中', stats.visible_effective_hits || 0],
    ['显示 / 总条目', (stats.findings != null ? stats.findings : findings.length) + ' / ' + (stats.total_findings || findings.length)],
    ['线索（待确认）', findings.filter(function (f) { return f.loose; }).length]
  ];
  var statBox = document.getElementById('stats');
  statDefs.forEach(function (d) {
    var c = el('div', 'stat');
    c.appendChild(el('div', 'stat-num', d[1]));
    c.appendChild(el('div', 'stat-label', d[0]));
    statBox.appendChild(c);
  });
  var noticeBox = document.getElementById('notice');
  if (stats.truncated) {
    noticeBox.appendChild(el('div', 'more', '警告：会话快照因容量上限被截断，仅展示 ' +
      (stats.findings != null ? stats.findings : findings.length) + ' / ' +
      (stats.total_findings || findings.length) + ' 条 Finding（丢弃 ' +
      (stats.dropped_finding_count || 0) + ' 条：有效命中 ' +
      (stats.dropped_effective_hit_count || 0) + '、原始命中 ' +
      (stats.dropped_raw_hit_count || 0) + '）；完整扫描有效命中 ' +
      (stats.effective_hits || 0) + ' 处，当前可见有效命中 ' +
      (stats.visible_effective_hits || 0) + ' 处。'));
  }
  if (stats.stats_incomplete) {
    noticeBox.appendChild(el('div', 'more', '警告：历史数据不完整，' +
      (stats.unknown_finding_count || 0) + ' 条旧记录缺少完整命中统计，有效命中仅统计已知部分（' +
      (stats.effective_hits || 0) + ' 处）。'));
  }
  if (rep.warnings && rep.warnings.length) {
    rep.warnings.forEach(function (w) {
      noticeBox.appendChild(el('div', 'more', '解析告警：' + w));
    });
  }

  var ruleSel = document.getElementById('rule');
  var ruleType = Object.create(null);
  findings.forEach(function (f) { if (!ruleType[f.rule_id]) ruleType[f.rule_id] = f.type; });
  Object.keys(ruleType).sort().forEach(function (id) {
    var o = el('option', null, ruleType[id] + ' · ' + id);
    o.value = id;
    ruleSel.appendChild(o);
  });

  var state = { q: '', tier: 'ALL', rule: 'ALL', min: 0, hideT: false, hideP: false };
  var rowsBox = document.getElementById('rows');
  var shown = document.getElementById('shown');
  var emptyBox = document.getElementById('empty');

  function httpSummary(l) {
    var parts = [];
    if (l.req_method || l.req_url) parts.push((l.req_method || '') + ' ' + (l.req_url || ''));
    if (l.resp_status) parts.push(String(l.resp_status));
    if (l.mime_type) parts.push(l.mime_type);
    return parts.filter(Boolean).join(' · ');
  }

  function whereText(l) {
    var source = l.source || '';
    if (l.path && source) {
      var seg = source.split(/[\\/]/);
      source = seg[seg.length - 1];
    }
    var parts = [source];
    if (l.path) parts.push(l.path);
    if (l.json_path) parts.push(l.json_path);
    var s = parts.filter(Boolean).join(' · ');
    if (l.line) s += ' · 第 ' + l.line + ' 行第 ' + l.column + ' 列';
    var http = httpSummary(l);
    if (http) s += ' · ' + http;
    if (l.byte_offset !== undefined && l.byte_offset !== null) s += ' · 字节偏移 ' + l.byte_offset;
    return s;
  }

  function locText(f) {
    return (f.locations || []).map(function (l) {
      return [l.source, l.path, l.json_path, l.part, l.req_method, l.req_url,
        l.resp_status, l.mime_type, l.byte_offset, l.context].join(' ');
    }).join(' ');
  }

  function match(f) {
    if (state.tier !== 'ALL' && f.tier !== state.tier) return false;
    if (state.rule !== 'ALL' && f.rule_id !== state.rule) return false;
    if ((f.confidence || 0) < state.min) return false;
    if (state.hideT && (f.tentative || f.loose)) return false;
    if (state.hideP && f.placeholder) return false;
    if (state.q) {
      var meta = Object.keys(f.meta || {}).map(function (k) { return k + '=' + f.meta[k]; }).join(' ');
      var hay = [f.value, f.type, f.rule_id, f.description || '', meta, locText(f)].join(' ').toLowerCase();
      if (hay.indexOf(state.q) === -1) return false;
    }
    return true;
  }

  function buildDetail(f) {
    var box = el('div', 'detail-box');
    var meta = el('div', 'detail-meta');
    meta.appendChild(el('span', 'kv', '规则 ' + f.rule_id));
    meta.appendChild(el('span', 'kv', '指纹 ' + (f.fingerprint || '-').slice(0, 12)));
    meta.appendChild(el('span', 'kv', '分级 ' + f.tier + ' 类'));
    meta.appendChild(el('span', 'kv', '置信度 ' + f.confidence));
    box.appendChild(meta);
    if (f.description) box.appendChild(el('div', 'desc', f.description));

    var keys = Object.keys(f.meta || {}).filter(function (k) { return k !== 'placeholder' && k !== 'hint' && k !== 'loose'; });
    if (keys.length) {
      var m2 = el('div', 'detail-meta');
      keys.forEach(function (k) { m2.appendChild(el('span', 'kv', k + '=' + f.meta[k])); });
      box.appendChild(m2);
    }

    var locs = f.locations || [];
    var countLabel = f.count_unknown ? '未知' : (f.count == null ? locs.length : f.count);
    box.appendChild(el('div', 'sec', '出处 ' + locs.length + ' / ' + countLabel));
    if (f.count_unknown) {
      box.appendChild(el('div', 'more', '历史数据缺少完整命中次数与位置截断状态，无法还原真实统计'));
    }
    locs.forEach(function (l) {
      var row = el('div', 'loc');
      row.appendChild(el('div', 'loc-head', whereText(l)));
      if (l.context) row.appendChild(el('div', 'ctx', l.context));
      box.appendChild(row);
    });
    if (!f.count_unknown && (f.count || 0) > locs.length) {
      box.appendChild(el('div', 'more', '另有 ' + (f.count - locs.length) + ' 处相同值已折叠（位置仅保存前 ' + locs.length + ' 处，Count=' + f.count + ' 为完整有效命中数）'));
    }
    return box;
  }

  function render() {
    while (rowsBox.firstChild) rowsBox.removeChild(rowsBox.firstChild);
    var items = findings.filter(match);
    shown.textContent = '显示 ' + items.length + ' / ' + findings.length + ' 条';
    emptyBox.style.display = items.length ? 'none' : '';
    if (!findings.length) emptyBox.textContent = stats.truncated ? '当前快照因容量上限被截断，未包含可展示的 Finding 明细。' : '未发现敏感信息。';
    else if (!items.length) emptyBox.textContent = '没有符合当前筛选条件的条目。';

    // loose 线索单独分区：主发现之后插入分区标题行，不与高置信混排。
    var mainItems = items.filter(function (f) { return !f.loose; });
    var looseItems = items.filter(function (f) { return f.loose; });
    var ordered = looseItems.length ? mainItems.concat(looseItems) : items;
    var sectionShown = false;
    if (looseItems.length) {
      var htr = el('tr', 'section');
      var htd = el('td', null, '发现（' + mainItems.length + ' 条）');
      htd.colSpan = 8;
      htr.appendChild(htd);
      rowsBox.appendChild(htr);
    }
    ordered.forEach(function (f, idx) {
      if (looseItems.length && f.loose && !sectionShown) {
        sectionShown = true;
        var str = el('tr', 'section');
        var std = el('td', null, '线索（待确认）（' + looseItems.length + ' 条，宽松规则命中，置信已封顶）');
        std.colSpan = 8;
        str.appendChild(std);
        rowsBox.appendChild(str);
      }
      var tr = el('tr', 'row');
      tr.appendChild(el('td', 'num', idx + 1));
      var tdTier = el('td');
      tdTier.appendChild(el('span', 'badge tier-' + f.tier, f.tier));
      tr.appendChild(tdTier);
      var tdType = el('td');
      tdType.appendChild(el('div', 'type', f.type));
      tdType.appendChild(el('div', 'rule', f.rule_id));
      tr.appendChild(tdType);
      var tdVal = el('td');
      tdVal.appendChild(el('code', 'val', f.value));
      tr.appendChild(tdVal);
      tr.appendChild(el('td', 'conf', f.confidence));
      tr.appendChild(el('td', 'count', f.count_unknown ? '未知' : ((f.count == null ? 1 : f.count) + ' 处')));
      var first = (f.locations && f.locations.length) ? whereText(f.locations[0]) : '';
      tr.appendChild(el('td', 'where', first));
      var tdFlags = el('td', 'flags');
      if (f.loose) tdFlags.appendChild(el('span', 'flag warn', '宽松线索'));
      if (f.tentative) tdFlags.appendChild(el('span', 'flag warn', '待确认'));
      if (f.placeholder) tdFlags.appendChild(el('span', 'flag', '占位示例'));
      if (f.count_unknown) tdFlags.appendChild(el('span', 'flag warn', '次数未知'));
      if (f.locations_truncated_unknown) tdFlags.appendChild(el('span', 'flag warn', '截断未知'));
      tr.appendChild(tdFlags);
      rowsBox.appendChild(tr);

      var dtr = el('tr', 'detail');
      dtr.style.display = 'none';
      var td = el('td');
      td.colSpan = 8;
      td.appendChild(buildDetail(f));
      dtr.appendChild(td);
      rowsBox.appendChild(dtr);

      tr.addEventListener('click', function () {
        var open = dtr.style.display !== 'none';
        dtr.style.display = open ? 'none' : '';
        tr.classList.toggle('open', !open);
      });
    });
  }

  document.getElementById('q').addEventListener('input', function (e) {
    state.q = e.target.value.trim().toLowerCase();
    render();
  });
  document.getElementById('tiers').addEventListener('click', function (e) {
    var btn = e.target.closest ? e.target.closest('.chip') : null;
    if (!btn) return;
    Array.prototype.forEach.call(this.querySelectorAll('.chip'), function (c) { c.classList.remove('active'); });
    btn.classList.add('active');
    state.tier = btn.getAttribute('data-tier');
    render();
  });
  ruleSel.addEventListener('change', function (e) { state.rule = e.target.value; render(); });
  var minEl = document.getElementById('min');
  minEl.addEventListener('input', function () {
    state.min = parseInt(minEl.value, 10) || 0;
    document.getElementById('minv').textContent = state.min;
    render();
  });
  document.getElementById('hideT').addEventListener('change', function (e) { state.hideT = e.target.checked; render(); });
  document.getElementById('hideP').addEventListener('change', function (e) { state.hideP = e.target.checked; render(); });

  render();
})();
</script>
</body>
</html>
`
