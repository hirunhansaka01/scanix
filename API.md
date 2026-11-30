# SCANIX backend API

**Website Security Assessment by Hirun Hansaka | INK Studio.**

The scan engine is importable, thread-safe, and independent of the CLI. A
CustomTkinter (or Qt, or web) interface can call it directly.

> Authorized use only. The UI should show the same ownership/permission gate
> before starting a scan.

## Quick start

```python
from core.api import Scanner, ScanOptions, catalog

options = ScanOptions(
    url="https://example.com",
    modules=[],              # empty = every tool
    profile="polite",
    formats=["html", "txt", "csv", "xlsx", "docx", "json"],
)

scanner = Scanner(options)
report = scanner.run()

print(report.grade())
paths = report.export("reports/example", formats=options.formats)
```

`Scanner.run()` is blocking. In a desktop app, run it in a worker thread:

```python
import queue
import threading

events: queue.Queue = queue.Queue()

def on_event(event):
    events.put(event)          # UI thread drains this queue

scanner = Scanner(options, on_event=on_event)
threading.Thread(target=scanner.run, daemon=True).start()
```

Never call Tk/Qt widgets from the worker thread. Poll `events` with
`after()`/`QTimer` and update the UI there.

## Rendering the options screen

`catalog()` returns the complete, JSON-friendly option surface:

```python
from core.api import catalog

data = catalog()
```

It contains:

| Key | Contents |
|---|---|
| `app` | product name, tagline, author (`Hirun Hansaka \| INK Studio`) and version |
| `option_groups` | grouped option metadata: target, tools, pacing, network, auth, credentials, output, advanced |
| `modules` | all built-in modules with description, category, `aggressive` and `default` flags |
| `external_tools` | external binaries, install hint, `installed` and absolute `path` |
| `arsenal` | 100-tool reference catalogue with number, category, mode, install hint and `installed` state |
| `arsenal_categories` | ordered category names used by the 100-tool catalogue |
| `arsenal_summary` | totals by category and by execution mode |
| `profiles` | fast / normal / polite / stealth with rate details |
| `report_formats` | html, txt, csv, xlsx, docx, json, md, sarif with labels/descriptions |
| `severity_levels` | filters for the findings table |
| `actions` | UI buttons: check egress, resolve target, refresh tools, install Tor, fetch wordlists, cancel |

Each option has `key`, `label`, `kind`, `description`, `default`, `choices`,
`secret` and `advanced`. `kind` is one of `url`, `text`, `password`, `number`,
`bool`, `select`, `multiselect`, `file`, `dir`, `list`, `keyvalue`,
`module_select`, `tool_select`, `readonly`.

Build widgets from `kind`, not from hard-coded key names. That way new options
appear in your UI automatically.

## ScanOptions

```python
ScanOptions(
    url="https://example.com",   # hostname or IP
    modules=["headers", "tls"],  # empty list = all modules
    quick=False,
    external=True,               # include installed external binaries
    external_tools=[],           # empty = all installed
    profile="normal",
    max_rps=None,
    delay=None,
    jitter=None,
    burst=None,
    retries=None,
    retry_after_cap=30.0,
    trip_after=5,
    timeout=8.0,
    threads=20,
    proxies=[],
    proxy_file=None,
    tor=False,
    allow_direct=False,
    rotate_on_block=False,
    random_ua=False,
    user_agent=None,
    vercel_bypass=None,
    headers={},
    cookies={},
    bearer=None,
    basic=None,                  # ("user", "password")
    allow_subdomains=False,
    redact=False,
    verbose=False,
    brute_login=False,           # explicit opt-in
    max_attempts=300,
    wordlist=None,
    userlist=None,
    wordlist_paths=None,
    formats=["html", "txt", "csv", "xlsx", "docx", "json"],
    output_dir="reports",
    open_report=True,
    baseline=None,
    fail_on="none",
)
```

Targets can be URLs or raw IPs. `Scanner.resolve_target(url)` returns the
resolved A/AAAA addresses; `report.meta["target_ips"]` stores them after a scan.

## Events

`ScanEvent` fields: `type`, `module`, `message`, `index`, `total`, `count`,
`elapsed`, `finding`, `data`.

| `type` | When | Useful fields |
|---|---|---|
| `started` | scan setup complete | `total`, `data.target_ips`, `data.proxies`, `data.rps` |
| `log` | Tor/proxy/UI log line | `message` |
| `module_start` | module begins | `module`, `index`, `total` |
| `module_done` | module ends | `module`, `count`, `elapsed` |
| `module_error` | module raised | `module`, `message` |
| `finding` | a new finding is added | `finding` (dict) |
| `blocked` | target bot-check/rate-limit stop | `message` |
| `cancelled` | user cancelled | `module` |
| `finished` | scan complete | `elapsed`, `data` (same as `report.to_dict()`) |

## Cancellation

```python
scanner.cancel()
```

The engine checks the flag between requests and modules. The HTTP client also
stops retrying. Long `Retry-After` sleeps may delay cancellation by up to the
configured cap.

## Report object

```python
report.target
report.findings         # list[Finding]
report.counts()         # {"CRITICAL": 0, "HIGH": 2, ...}
report.grade()          # ("B", "Solid", 86)
report.security_score() # 86 (0..100) or None when INCOMPLETE
report.risk_score()     # 0..100; higher is worse (partial when INCOMPLETE)
report.coverage()       # (completed, total, percent) for selected checks
report.incomplete_reason()  # non-empty if the target blocked the scan
report.to_dict()        # JSON-safe payload for the UI
report.sorted_findings()
```

For a completed scan, `to_dict()["grade"]["score"]` and
`to_dict()["security_score"]` are the same percentage. For a blocked scan the
grade is `INCOMPLETE`, both score fields are `None`, and `coverage` shows how
many checks actually ran. Reports show **Score N/A** plus the coverage
percentage instead of inventing a security score.

Each `Finding` has `module`, `title`, `severity`, `detail`, `evidence`,
`remediation`, `url`, `category`, `confidence` and `references`.

## Report formats

```python
paths = report.export(
    "reports/example",
    formats=["html", "txt", "csv", "xlsx", "docx", "json", "md", "sarif"],
)
```

| Format | Best for |
|---|---|
| `html` | Reading/sharing in a browser |
| `txt` | Notes, chat, tickets; full plain-text detail |
| `csv` | Excel/Sheets; one row per finding |
| `xlsx` | Excel workbook with Summary + Findings sheets |
| `docx` | Word document with formatted findings |
| `json` | Automation, dashboards, baseline diffs |
| `md` | Wiki / issue tracker |
| `sarif` | CI/code scanning |

`csv`, `xlsx` and `docx` include the full evidence and remediation text. The
CSV/XLSX writers neutralise spreadsheet formula injection from scanned content.

## IP and egress helpers

```python
from core.api import quick_egress

info = quick_egress(["socks5h://127.0.0.1:9050"])
# {"ip": "...", "tor": True, "error": None}
```

`--check-ip` in the CLI uses this. For target addresses, use
`scanner.resolve_target("https://example.com")`.

## External tools

`catalog()["external_tools"]` reports which binaries are installed and where.

`catalog()["arsenal"]` contains all 100 catalogue entries. Each entry has
`number`, `key`, `label`, `description`, `category`, `automation`
(`integrated`, `detect` or `reference`), `install`, `installed` and `path`.

Only `integrated` entries are executed by `modules/external.py`. `detect` and
`reference` entries are status/reference data; SCANIX never runs them
automatically. The public helpers are also importable directly:

```python
from core.api import arsenal_status, arsenal_summary, resolve_arsenal_category

status = arsenal_status()                    # tuple of 100 dicts
summary = arsenal_summary()                  # totals by category and mode
category = resolve_arsenal_category("recon") # full category name
```
The UI can show checkboxes and pass the chosen keys:

```python
options.external_tools = ["nmap", "nuclei", "testssl"]
```

An empty list means "all installed". External tools are skipped in proxy mode
unless `allow_direct=True`, because they would bypass the tunnel.

## Safety contract

- `brute_login` is off by default; the UI must ask for explicit authorization.
- The scanner enforces the target host and blocks subdomains unless
  `allow_subdomains=True`.
- Blocked targets stop the scan instead of retrying forever.
- Reports carry the authorized-use disclaimer.
