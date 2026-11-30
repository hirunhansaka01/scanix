# SCANIX

**Website Security Assessment by Hirun Hansaka | INK Studio.**

Developer-focused website security assessment. One URL in, a graded report
out: security headers, TLS, DNS/mail posture (SPF, DMARC, MTA-STS, TLS-RPT),
exposed files, client-side secrets and source maps, API surface, CSRF form
coverage, cookies, mixed content, privacy/tracking, cloud configuration,
outdated front-end libraries and more.

Built to be safe to hand to a team: the scan stays on the target host, paces
itself below rate limits, and keeps credential testing behind an explicit
opt-in.

> **Authorized use only.** Scan systems you own or have written permission to
> test. Unauthorized scanning is illegal in most jurisdictions.

## Safety model

SCANIX is a developer tool, not an attack platform.

- **Authorization confirmation.** The terminal app requires a per-scan
  authorization confirmation before it starts. It shows an authorized-use
  notice once and stores acceptance per user; scripts pass `--accept-terms` (or
  set `SCANIX_ACCEPT_TERMS=1`; the legacy `SITECHECK_ACCEPT_TERMS=1` also works)
  after reading the terms.
- **All built-in modules, safe probes.** Every built-in module runs by default;
  installed external binaries can run too when `--external` is enabled. The
  probes are GET-based and never write to the target. Credential testing stays
  off unless explicitly enabled.
- **Reference arsenal is not an execution plan.** The 100-tool security
  catalogue is available through `scanix arsenal`. Only integrated wrappers can
  run; offensive, credential-theft, phishing, C2, wireless and hardware entries
  are catalogued as reference-only and are never executed by SCANIX.
- **Credential testing is opt-in.** `--brute-login` (alias
  `--credential-testing`) is required before any login form is tested.
  Default-pair testing in the `login` module is also disabled without it.
- **Scope guard.** Requests are restricted to the target host. Subdomains are
  blocked unless `--allow-subdomains` is set. Infrastructure lookups (DoH, CT
  logs, Wayback) are explicitly exempt and never send payloads.
- **Paced traffic.** A token-bucket governor caps requests per second, honours
  `Retry-After`, and backs off on 429/503/bot-check responses.
- **Reports carry a disclaimer** and are written locally; no telemetry.

## Install

### npm (Windows standalone)

```powershell
npm install -g scanix
scanix
```

The package name and installed command are both `scanix`. It bundles the
standalone Windows console build, so Python is not required.

### From source

```bash
git clone https://github.com/hirunhansaka01/scanix.git
cd scanix
python -m pip install -r requirements.txt
```

Python 3.10+ required. `pysocks` is installed with the requirements.

## Terminal quick start

The terminal app is the supported interface. There is no Tk window.

```powershell
scanix
```

It asks for a target URL or IP, asks you to confirm authorization, then shows a
terminal checkbox-style format picker. Only the formats you tick are written to
`reports/` in the current directory. You can also pass the target directly:

```powershell
scanix https://your-site.com
```

`scanix` is installed as a small command in the Python Scripts folder, so it
works from any terminal. If the command is not found, open a new terminal, run
it from this folder with `.\scanix`, or add this folder to your `PATH`.

Run `scanix help` for the full option list, `scanix help modules` for the module
catalogue, `scanix help tools` for external tool availability, or
`scanix help arsenal` for the 100-tool reference catalogue.

The picker starts with **HTML** ticked. Type format numbers to toggle them,
`A` to tick all, `N` to clear, and Enter to continue. For scripts, skip the
picker with `--formats html,json` or request everything with `--formats all`.
The HTML report opens in your browser when the scan finishes; add `--no-open`
if you want to stay in the terminal.

## CLI options

The command is deliberately small for normal use. These flags are available
when you need them.

```bash
# full scan: all built-in tools + installed external tools
scanix https://your-site.com

# scan by IP address
scanix 192.0.2.10

# fast recon subset
scanix https://your-site.com --quick

# built-in tools only (skip installed external binaries)
scanix https://your-site.com --no-external

# slow and quiet (3 req/s, jitter, retries)
scanix https://your-site.com --profile polite

# authenticated scan
scanix https://your-site.com --bearer "$TOKEN"
scanix https://your-site.com --basic user:pass
scanix https://your-site.com --cookie "session=abc" --header "X-Env: staging"

# pick exact formats (skips the checkbox picker)
scanix https://your-site.com --formats html,txt,json

# skip prompts in scripts (choose formats explicitly)
scanix https://your-site.com --accept-terms --yes --formats html,json -o reports/mysite

# compare against a previous JSON report
scanix https://your-site.com --baseline reports/mysite.json

# CI gate: exit 1 on HIGH or CRITICAL
scanix https://your-site.com --accept-terms --yes --fail-on high

# list built-in tools and external tool availability
scanix --list-modules
scanix --list-tools

# browse the 100-tool reference catalogue
scanix arsenal
scanix arsenal recon
scanix arsenal --installed
scanix arsenal --json
```

Reports are written under `reports/` in the current directory by default. `-o`
is a base path, not a folder: `-o reports/mysite` writes `reports/mysite.html`,
`reports/mysite.txt`, and so on.

## Reports: terminal stays short

A full scan produces a lot of detail, so the terminal only shows the headline:

```
  Grade  : B  86/100  Solid   18 findings   CRIT 0 | HIGH 1 | MED 3 | LOW 4 | INFO 10
  Traffic: 10.0/s cap  |  212 requests  |  0 blocks  |  egress tor

  Top findings
  [HIGH    ] CSP allows unsafe-inline  (headers)
  [MEDIUM  ] Missing DMARC record  (dnsmail)
  ...
  ... and 8 more finding(s)
```

The complete report is written next to it and the HTML file opens
automatically. Every format contains the full findings and evidence:

| File | Use |
|---|---|
| `.html` | Best for reading and sharing; opens in the browser |
| `.txt` | Full plain-text report for notes, tickets or chat |
| `.csv` | One row per finding; opens in Excel / Google Sheets |
| `.xlsx` | Excel workbook with Summary and Findings sheets |
| `.docx` | Word document for client reports and documentation |
| `.json` | Automation, diffs, dashboards, baseline comparison |
| `.md` | Markdown for wikis, issues and README files |
| `.sarif` | For code scanning and CI |

The interactive picker starts with HTML ticked. For scripts, choose exact
formats with `--formats html,json`, request all eight with `--formats all`, or
remove individual files from the default set with `--no-html`, `--no-txt`,
`--no-csv`, `--no-xlsx`, `--no-docx`, `--no-json`.

Flags:

- `--full-console` prints every finding to the terminal instead of the summary.
- `--no-open` stops the browser from opening.
- `--full-console` + `-v` shows evidence in the terminal too.

Each report includes a grade (A-F), the security percentage (for example
`60/100 (60%)`), risk score, severity counts, evidence, remediation and a
baseline section when `--baseline` is used. If the target blocks the scan, the
report shows `INCOMPLETE` with `Score N/A` and a coverage percentage instead of
a misleading grade. `--fail-on low|medium|high|critical` turns findings into a
CI exit code.

## Pacing profiles

| Profile | Rate | Jitter | Retries | Use |
|---|---|---|---|---|
| `fast` | 25 req/s | 0 | 1 | lab / localhost |
| `normal` | 10 req/s | 0.05s | 2 | default |
| `polite` | 3 req/s | 0.30s | 2 | production sites |
| `stealth` | 1 req/s | 0.90s | 1 | fragile or monitored sites |

Override with `--max-rps`, `--delay`, `--jitter`, `--retries`,
`--burst` and `--retry-after-cap`. On a 429/503/bot-check the governor waits
for the server's `Retry-After` (capped) and retries instead of hammering.

## Targets behind Cloudflare or a WAF

SCANIX deliberately stops when it receives a persistent bot challenge. Do not
try to defeat the challenge; authorize the scanner instead.

For your own site, the cleanest option is a WAF skip/allowlist rule for a
secret header:

```powershell
scanix https://your-site.com --header "X-Scanix-Token: your-secret"
```

If you do not control the WAF, ask the owner to allowlist your egress IP or
provide a staging/preview deployment that is not behind the challenge. Do not
reuse challenge cookies or try to evade the challenge; CAPTCHA solving and
challenge evasion are not supported.

## Modules

All modules run by default. Narrow the run with `--quick` or `--modules`;
`--no-external` skips installed external binaries. `--list-modules` shows the
catalogue with categories, and `--list-tools` shows which external binaries are
installed. The quick subset now includes privacy, cloud and frontend checks; it
skips path probing, port scanning and the browser cache probes.

| Module | What it does |
|---|---|
| `fingerprint` | Server, framework, CMS, CDN, WAF, version banners |
| `headers` | Security headers, CSP strength, HSTS, cookie flags, HTTPS redirect |
| `dnsmail` | SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT, CAA, MX, DNSSEC |
| `tls` | Certificate validity/expiry/SANs, TLS 1.0/1.1 support |
| `ports` | Common TCP ports, flags exposed database/API services |
| `subdomains` | Certificate transparency enumeration via crt.sh, live resolution |
| `subbrute` | DNS subdomain brute force with wildcard detection |
| `wayback` | Wayback Machine CDX mining for historical admin/backup URLs |
| `crawl` | Depth-limited crawl: links, forms, params, emails, API routes |
| `csrf` | POST form anti-CSRF token coverage with conservative confidence |
| `enum` | Account enumeration: WP REST users, author scans, sitemaps, emails |
| `adminfind` | Admin panel discovery with form detection |
| `brute` | Content discovery: dirs/files/backups with soft-404 filtering |
| `paths` | Targeted sensitive path checks |
| `disclosure` | Content-validated `.git`, `.env`, dumps, actuator, directory listing |
| `creds` | Leaked passwords, keys and hashes in config/env files; parses SQL dumps |
| `xss` | Reflected XSS indicators (markers, never executed) |
| `sqli` | Error-based SQL injection indicators |
| `redirect` | Open redirect checks on redirect-style parameters |
| `lfi` | Path traversal / local file inclusion indicators |
| `jsscan` | Secrets, API endpoints and exposed source maps in JS bundles |
| `privacy` | Trackers, consent manager, session replay, third-party forms and iframes |
| `cloud` | Firebase/Supabase/Cognito config, service-role keys, public storage references |
| `frontend` | Outdated jQuery, Bootstrap, Lodash, Vue, AngularJS and Moment.js |
| `wellknown` | security.txt, OpenAPI/Swagger, GraphQL introspection, robots, sitemap, crossdomain |
| `cookieaudit` | `__Host-`/`__Secure-` rules, lifetime, domain scope, SameSite pairing |
| `mixedcontent` | Mixed content, SRI, third-party scripts, inline handlers, `javascript:` URLs |
| `browser` | Sensitive-page cache policy, COOP, CORP and COEP isolation headers |
| `takeover` | Subdomain CNAMEs pointing at takeover-prone providers |
| `login` | Admin login discovery; default-pair testing only with `--brute-login` |
| `spray` | Wordlist credential testing with lockout detection (`--brute-login`) |
| `cors` | CORS policy audit |
| `methods` | HTTP method exposure |
| `external` | Wrappers for installed nmap/nuclei/nikto/sqlmap/etc. (on by default; `--no-external` to skip) |

### Extra coverage for customer apps

The privacy, cloud, frontend and browser checks are aimed at the issues that
show up most often in small customer projects and vibe-coded apps:

- **Privacy flows.** Detects common analytics, advertising, session-replay and
  support widgets; checks for a recognised consent manager; and flags forms
  that post customer data to a third-party origin or over plain HTTP.
- **Cloud configuration.** Finds Firebase, Supabase and Cognito configuration
  in browser code, calls out service-role/service-account secrets, and lists
  public storage references for manual review. It never queries the bucket or
  database.
- **Client-side supply chain.** Flags outdated or end-of-life jQuery, Bootstrap,
  Lodash, Vue, AngularJS and Moment.js versions visible on the page.
- **Browser storage and isolation.** Checks login/account/admin pages for a
  missing `no-store` cache policy and reports absent COOP, CORP and COEP
  headers.

All of these checks are read-only. They inspect HTML and same-origin scripts
that the site already serves; they do not load third-party pixels, execute
JavaScript, or test database permissions.

## Security-tool arsenal

The full 100-tool catalogue is built in. It keeps the requested numbering and
categories:

| Range | Category |
|---|---|
| 1–15 | Reconnaissance & Enumeration |
| 16–30 | Vulnerability & Web Application Scanners |
| 31–45 | Exploitation & Frameworks |
| 46–60 | Password Cracking & Credential Access |
| 61–75 | Network Analysis, Sniffing & Lateral Movement |
| 76–85 | Privilege Escalation, Persistence & Evasion |
| 86–92 | Wireless, RF & Hardware |
| 93–100 | Reverse Engineering, Forensics & Stress Testing |

Browse it from the terminal:

```powershell
scanix arsenal
scanix arsenal recon
scanix arsenal scanners
scanix arsenal network --installed
scanix arsenal --json
scanix --list-arsenal --arsenal-category forensics
```

Each entry is one of three modes:

- **integrated** — wrapped by `modules/external.py` and eligible to run with
  `--external`. The integrated group is limited to active assessment tools;
  the catalogue does not add exploitation or credential-theft automation.
- **detect** — SCANIX reports whether the binary is installed, but never
  executes it automatically.
- **reference** — catalogue-only. This covers exploitation, C2, phishing,
  credential theft, wireless, hardware and stress-testing tools. It is never
  executed by SCANIX.

The 100 list is not the complete set of integrations: 11 additional wrappers
(for example `wafw00f`, `httpx`, `subfinder`, `testssl`, `sslscan`) are already
supported and appear in `scanix help tools`. Use the arsenal on systems you own
or have explicit written permission to test.

## Build the EXE

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
```

Output: `dist\scanix.exe` — a single-file console application. There is no Tk
window and no bundled UI layer.

For a one-directory build:

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1 -OneDir
```

Output: `dist\scanix\scanix.exe`.

- The spec bundles the terminal entrypoint, every built-in module and the
  application icon. Rebuild after adding a module to `core/registry.py`.
- Reports are written to `.\reports` in the folder you launch the EXE from.
  Optional wordlists and tools stay in the project folder. Consent remains in
  `%LOCALAPPDATA%\SiteCheck`.
- PyInstaller binaries are unsigned and can trigger Defender/SmartScreen. Sign
  the EXE for wider distribution, or use `-OneDir` if a scanner objects to the
  single-file stub.
- Build dependencies live in `requirements-build.txt`.

## Publish the npm package

The npm package lives in `npm/`. Its package name and installed command are
both `scanix`.

```powershell
npm login
powershell -ExecutionPolicy Bypass -File publish_npm.ps1
```

To publish from GitHub instead, run the **Publish npm package** workflow. It
rebuilds the Windows executable before publishing. It uses the repository
secret `NPM_TOKEN` when present, or npm trusted publishing (OIDC) when that is
configured for this repo and workflow.

For a local install without publishing:

```powershell
npm install -g .\npm
scanix
```

## Use the engine from Python

Import the engine and render the catalogue yourself:

```python
from core.api import Scanner, ScanOptions, catalog

settings = catalog()          # modules, external tools, 100-tool arsenal, profiles, formats
options = ScanOptions(
    url="https://your-site.com",
    modules=[],               # empty = every tool
    formats=["html", "txt", "csv", "xlsx", "docx", "json"],
)
report = Scanner(options).run()
paths = report.export("reports/my-site", options.formats)
```

See [API.md](API.md) for the full API: `ScanOptions`, `Scanner`, progress
events, cancellation, target/egress IP helpers and every report format. The
scanner is independent of any interface.

## OPSEC / privacy

Direct connections show the target your real IP. For privacy on authorized
tests:

```bash
# one-time: install the official Tor expert bundle into tools/tor/
scanix --install-tor

# Tor - started automatically on 127.0.0.1:9050 when needed
scanix https://your-site.com --tor --profile polite

# Ask for a fresh Tor circuit when the target returns a block response
scanix https://your-site.com --tor --rotate-on-block --profile polite

# One proxy
scanix https://your-site.com --proxy socks5h://user:pass@host:port

# Rotating proxy pool (one per line, cycled per request)
scanix https://your-site.com --proxy-file proxies.txt

# Verify what the target sees, then exit
scanix https://your-site.com --tor --check-ip
```

- `socks5h://` resolves DNS on the proxy side, so lookups do not leak.
- `--redact` masks passwords, keys and hashes in the console and reports.
- Raw-socket checks (`ports`, external tools) are skipped while proxied
  because they bypass the tunnel. `--allow-direct` opts back in.
- Do not use privacy routing to evade a target's controls on systems you do not
  own. On your own sites, prefer an allow-list at the edge or a staging host.

## Wordlists

```bash
# download curated SecLists lists into wordlists/ (one-time)
scanix --fetch-wordlists

# custom lists
scanix https://your-site.com --paths big-path-list.txt
scanix https://your-site.com --brute-login \
    --wordlist rockyou.txt --userlist users.txt --max-attempts 2000
```

Bundled defaults: 450+ discovery paths, 150+ admin paths, 130+ passwords,
60+ usernames. Downloaded sets: SecLists top-10k passwords, usernames,
raft/common web paths. Larger lists drop into `wordlists/` and are picked up
via `--wordlist`.

## Credential testing (opt-in)

`--brute-login` is required. When enabled, `spray`:

- builds usernames from enumeration, crawled emails and wordlists
- tests passwords from the configured list
- stops immediately when lockout/rate-limit/captcha markers appear
- caps attempts with `--max-attempts` (default 300)
- reports any working pair as CRITICAL

Only use this on systems you own or have written authorization to test.
Unauthorized credential testing is an attack, not an audit.

A URL scan never returns plaintext passwords unless the site leaks them. Hash
dumps must be cracked offline.

## Design rules

- **Non-destructive by default.** GET probes and marker strings; no writes.
- **Scope-locked.** External recon endpoints are explicit; everything else
  stays on the target host.
- **Rate limited.** Token bucket + jitter + `Retry-After` + block backoff.
- **Soft-404 calibrated.** Path discovery does not report catch-all pages.
- **Content-validated disclosure.** A file is reported only when its content
  matches the expected format, not merely because it returned 200.
- **Failures never crash the run.** A broken module is logged and the scan
  continues.

## Reading the report

- Grade and percentage are a quick exposure indicator, not a certification.
- Severity reflects potential impact if exploited, not certainty.
- `INFO` entries are recon context, not vulnerabilities.
- Absence of findings is not proof of security. Authenticated testing and
  manual review still matter.

## About admin passwords

A URL alone does not expose passwords. The tool finds credentials through the
only routes that exist from outside:

1. **Leaked in exposed files** - `.env`, `wp-config.php`, config files, SQL
   dumps. Reported in plaintext when the file serves them.
2. **Exposed SQL dumps** - account rows are parsed and usernames + hashes are
   listed under `creds`.
3. **Default credentials** - `login` tests a fixed, capped list only when
   `--brute-login` is passed.

Hashes are not plaintext. Crack them offline with hashcat:

```bash
# bcrypt ($2y$...)
hashcat -m 3200 hashes.txt rockyou.txt

# WordPress phpass ($P$...)
hashcat -m 400 hashes.txt rockyou.txt

# MD5 / SHA1 / SHA256
hashcat -m 0    hashes.txt rockyou.txt
hashcat -m 100  hashes.txt rockyou.txt
hashcat -m 1400 hashes.txt rockyou.txt

# wordlist + rules for real-world passwords
hashcat -m 3200 hashes.txt rockyou.txt -r rules/best64.rule
```

If a live dump cracks, reset every affected account immediately.

## Writing a module

Create `modules/yourmodule.py`:

```python
from core.context import Context
from core.report import Finding

NAME = "yourmodule"
DESCRIPTION = "one-line description"

def run(ctx: Context) -> list[Finding]:
    r = ctx.client.get(ctx.base + "/")
    if r is None:
        return []
    return [Finding(
        module=NAME,
        title="Something found",
        severity="LOW",           # CRITICAL / HIGH / MEDIUM / LOW / INFO
        detail="Why it matters.",
        evidence="Proof.",
        remediation="How to fix it.",
        url=ctx.base + "/",
        confidence="firm",        # firm / likely / possible
    )]
```

Then add a `ModuleSpec` to `MODULE_SPECS` in `core/registry.py` (and to
`QUICK_MODULES` if it is safe for the fast subset) and rebuild the terminal app.

Made by **Hirun Hansaka | INK Studio**.
