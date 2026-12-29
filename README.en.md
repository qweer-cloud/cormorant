# Cormorant

**Offline extraction of API endpoints and sensitive information from HAR / JS / response files — with validators, provenance and deduplication. One Windows exe that is a GUI, a CLI, and a local MCP server for AI agents.**

![Cormorant GUI overview](assets/overview.png)

![Demo: pick a sample, scan, review findings](assets/demo.gif)

| Scan results | MCP setup |
| --- | --- |
| ![Scan results](assets/scan.png) | ![MCP page](assets/mcp.png) |

> About these images: rendered in headless Chromium from the same embedded frontend code (`internal/gui/ui.html`) that the real WebView2 window uses, with constructed sample data in the style of `examples/try-me.txt` (fake endpoints, masked fake secrets). They are not Windows screenshots; fonts and window chrome may differ slightly on a real machine.

- Platform: **Windows 11 only** (other systems/versions are not developed)
- Version: v0.3.0
- Network: offline by default, no admin rights needed
- Positioning: offline extraction + findings ledger, **not a vulnerability scanner** — it sends no packets, crawls nothing, and does no unauthenticated replay. Endpoints are candidates; reachability still needs authorized manual verification.

## Download & quick start

1. Download `cormorant-v0.3.0-windows-amd64.zip` from Releases (use the actual asset name at release time), verify the SHA256, unzip. It contains a single `cormorant.exe`; put it anywhere, no installer.
2. **Double-click `cormorant.exe`** for the GUI; subcommands run the CLI; `cormorant.exe mcp` serves AI agents.
3. Verify it runs against the bundled fake-secret sample (PowerShell, in the exe directory):

```powershell
.\cormorant.exe scan examples\try-me.txt
```

Expect about 6 findings (email, mobile number, Authorization credential, hardcoded password, private IP, and one low-confidence "placeholder" item), masked by default, e.g. `138****8000`. Expression assignments like `password = process.env.DB_PASS` should not be reported as real secrets.

### Two first-run prompts

- **SmartScreen**: the exe is not code-signed, so Windows may show "Windows protected your PC / unknown publisher". After verifying the download source and the SHA256 published on the release page, click "More info → Run anyway". If the hash does not match, do not run it.
- **WebView2**: the GUI renders with the system WebView2 Runtime (bundled with Windows 11); all UI assets are embedded locally, nothing is loaded over the network. If the runtime is missing the GUI fails with an explicit error; CLI and MCP do not need it.

> The single exe is built for the GUI subsystem: double-clicking shows no console window, and CLI/MCP modes reattach to the parent terminal. The tradeoff: when launched from a terminal the shell does not wait, so the exit code is not immediately readable via `$LASTEXITCODE`; use `Start-Process -Wait` or redirect output to a file when you need to wait.

## Features

- **Inputs**: streaming HAR (per-entry parsing; request URL/headers/body and response headers/body split out; base64/gzip bodies auto-decoded; bad entries skipped with warnings), files, recursive directories, stdin, inline text.
- **HAR endpoint extraction**: every entry's `request.url` yields an endpoint (method, query/body parameter names, non-standard header names; static resources emitted as low-confidence tentative, hideable with `--hide-tentative`); inline `<script>` in HTML responses is extracted and analyzed.
- **JS endpoint extraction**: native pure-Go JS analysis covering fetch/XHR, jQuery `$.get`/`$.post`/`$.getJSON`/`$.ajax` (including variable-concatenated URLs associated with their `data` objects), `$(sel).load`, and form actions. Dynamic prefixes stay as `EXPR/...` placeholders annotated with `prefix_source`/`path_suffix`/`prefix_unresolved` — real prefixes are never invented.
- **20 built-in rules**: Chinese ID card, unified social credit code, bank card, JWT, private key blocks, database DSNs, email, Chinese mobile, private IP, object-storage URLs, cloud access keys, hardcoded credentials, session cookies, Authorization headers, known-prefix API tokens, internal domains, server paths, stack traces, JS/HAR endpoints, etc. Run `cormorant.exe rules` for the full list.
- **Validators decide**: regex only nominates candidates. ID-card check digit + birth date, GB 32100 check digit for USCC, Luhn for bank cards, real JWT decoding, private-key header/footer pairing — failures are dropped.
- **Provenance & dedup**: every finding carries source, HAR path, JSON path (e.g. `$.data.list[0].phone`), line/column and byte offsets, and raw context; findings aggregate by HMAC fingerprint with up to 20 provenances kept.
- **GB18030/GBK transcoding**: non-UTF-8 text and HAR bodies are converted automatically, so GBK government/intranet responses scan directly.
- **Outputs**: text, compact table, JSON, CSV, Markdown, single-file offline HTML report (filterable in browser, expandable provenance); `-o` picks the format by extension; `--fail-on-finding` exits 3 on high-confidence hits for CI.
- **Persistence**: results in local SQLite, `history` command and GUI history view; the GUI read-only merges MCP's separate database for viewing.
- **Report-readiness gate**: deterministic pre-submission checks (severity, verdict, evidence provenance, low-confidence limits, title/summary, …); `ready` is written only when all pass and cannot be marked manually.

## Command cheat sheet

```powershell
.\cormorant.exe scan D:\cases\capture.har          # scan a HAR
.\cormorant.exe scan D:\cases\logs -o report.html  # scan a directory, HTML report
.\cormorant.exe scan testdata\sample.har --format table
.\cormorant.exe scan testdata\pos --json -o result.json
.\cormorant.exe scan testdata\pos --rule cn_idcard,email --skip-rule jwt
.\cormorant.exe scan --text '{"password":"S3cretPass!","mobile":"13800138000"}'
.\cormorant.exe scan ./logs --hide-tentative --min-confidence 90
.\cormorant.exe scan testdata\pos --fail-on-finding   # exit 3 on high-confidence hits
.\cormorant.exe rules                                # rule list (--json available)
.\cormorant.exe history --json                       # past tasks (-n N, default 20)
.\cormorant.exe version
.\cormorant.exe secret status                        # fingerprint key status
```

Common flags:

| Flag | Meaning |
| --- | --- |
| `--show-full-values` | Show full raw values (masked by default; database is always plaintext, see below) |
| `--exclude-env` | Exclude `.env`/`.env.*` (included and stored plaintext by default) |
| `--include-hidden` | Include all hidden files/dirs (incl. `.git`; symlinks still skipped) |
| `--hide-tentative` | Hide "tentative" items |
| `--min-confidence <N>` | Keep only confidence ≥ N |
| `--no-context` | Omit context snippets |
| `--format <text\|table\|json\|csv\|md\|html>` | Output format, default text |
| `-o <file>` | Write to file, format by extension |

Legacy flags `--show-secret`, `--report-redaction`, etc. are explicitly rejected (exit code 2), never silently mapped.

Build from source (Go required):

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-H windowsgui" -o cormorant.exe ./cmd/cormorant
```

`-H windowsgui` is required, otherwise double-clicking the GUI opens a console window.

## MCP for AI agents

The same exe provides a local stdio MCP server via the `mcp` subcommand: 11 tools (`analyze`, `get_task_status`, `cancel_task`, `list_tasks`, `list_findings`, `get_finding`, `get_evidence`, `list_rules`, `list_finding_status`, `check_report_gate`, `mark_finding_status`; `--read-only` registers only the 8 query tools). Local static scanning only — no packets, no network probing.

Client config example (adjust paths to yours):

```json
{
  "mcpServers": {
    "cormorant": {
      "command": "C:\\Tools\\cormorant\\cormorant.exe",
      "args": [
        "mcp", "--mcp-profile=standard",
        "--allow-read-root", "C:\\cases"
      ]
    }
  }
}
```

- **`--allow-read-root` must be changed to your real workspace directory** (drive-absolute real directory; relative paths and junction roots are rejected; repeatable). The config copied from the GUI's MCP page contains a placeholder path — leave it unchanged and every `paths` scan returns `PATH_FORBIDDEN`. Allow only the actual workspace, not a whole drive. `CORMORANT_ALLOW_READ_ROOTS` env var also works (`;`-separated on Windows).
- Inline `inputs` analysis does not need an allowlist root.
- **Minimal disclosure by default**: secret plaintext is not returned; `include_values=true` / `get_evidence` return `PERMISSION_DENIED`. Only add `--allow-raw-values` / `--allow-raw-evidence` (or the combined `--allow-raw`) when the receiving side — including any remote model — is trusted. Raw responses are audit-logged before release; if auditing fails, nothing is sent.
- MCP uses its own `mcp.db` (default `%LOCALAPPDATA%\Cormorant\mcp\mcp.db`), physically separate from the GUI/CLI `cormorant.db`; the GUI can view MCP tasks read-only. Only one MCP instance may run at a time; a second exits immediately and reports the lock holder on stderr.
- If the client only says `Connection closed`, check `cormorant-mcp.log` next to the exe (`--log <path>` to relocate, `--log=off` to disable).

## How it differs (honest version)

- **HaE** (Burp extension, actively maintained): strong at real-time response highlighting. Cormorant is a standalone program for offline HAR batch scanning with local validators and explainable dedup; it does not depend on or slow down Burp — at the cost of having no live-traffic entry point.
- **gitleaks / TruffleHog**: built for code repositories and git history, with far broader rule coverage (Cormorant has 20 rules and does not chase full coverage). Cormorant targets captured traffic and response bodies, with Chinese-context validators (ID card, USCC, GBK) and endpoint extraction.
- **HAR-sanitizing tools** (wash a HAR before sharing): opposite positioning. Cormorant is local evidence extraction — raw evidence kept in the database, masked at display time.

No public head-to-head benchmark against other tools on a shared real dataset exists, and no accuracy superiority is claimed. Known limits: Windows 11 only; no custom rule files yet (planned); packer-obfuscated JS and source-map unpacking not implemented; dynamic prefixes remain `EXPR` placeholders, real base paths are not inferred.

## Privacy & custody risk (important)

- **Masked display, plaintext storage**: GUI/CLI/reports mask values by default (recognizable head/tail kept; values of 8 chars or fewer fully masked); `--show-full-values` or the GUI toggle reveals full plaintext. But **the local SQLite database always stores complete raw values and evidence context in plaintext** (real tokens, cookies, passwords, ID numbers, DSN passwords), as do `-wal`/`-shm` files, backups and plaintext exports. This is a deliberate tradeoff for evidence integrity and dedup accuracy; custody is the user's responsibility: never send the database or key directory to anyone, never upload them to cloud drives or chat tools, and restrict file permissions.
- Directory scans include `.env` by default and store its secrets plaintext; use `--exclude-env` to opt out.
- Runs offline, never exfiltrates data; MCP is local stdio only, no network listener. Data returned to an MCP client may be forwarded by that client to a remote model — confirm the receiver is trusted before enabling raw scopes.
- For authorized security testing only.

## FAQ

**Double-click does nothing / SmartScreen blocks it?**
Verify the SHA256 first, then "More info → Run anyway". GUI fails but CLI works usually means the WebView2 Runtime is missing; install Microsoft's WebView2 Runtime as the error message indicates.

**MCP won't connect, only "Connection closed"?**
Check `cormorant-mcp.log` next to the exe. Common causes: wrong `command` path, another MCP instance holding the lock (the error names the holder pid/exe), or `--allow-read-root` still set to the placeholder.

**MCP `analyze` with `paths` returns PATH_FORBIDDEN?**
No `--allow-read-root` configured, or the path is outside the allowed roots. The error details echo the current `allowed_roots` and how to enable; add your real workspace to args and restart the client. Inline `inputs` are unaffected.

**Where are the results?**
The CLI prints a `results_db:` path at the end (JSON: `results_db` field); the GUI history page can reload past scans. Note CLI/GUI and MCP use separate databases.

**Antivirus flags the exe?**
Common for unsigned binaries. Verify source and hash, then allowlist it in your AV; do not disable the AV.

**macOS / Linux / Windows 10 support?**
No — Windows 11 only for now. On non-Windows the MCP server refuses to start (fail-closed).

**Custom rules?**
Not yet; the 20 built-in rules are fixed. Custom rule files are planned but not implemented.

## License

> ⚠️ TBD: the license has not been chosen yet. The author will decide before release and fill this in (with a LICENSE file at the repo root). Third-party dependency licenses are listed in `THIRD_PARTY_NOTICES.md`.

## Third-party notices

See `THIRD_PARTY_NOTICES.md` (including the MIT attribution for modified jsluice code and gotreesitter).
