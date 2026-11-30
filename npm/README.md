# SCANIX CLI

**Authorized website security assessment from the terminal.**  
Made by **Hirun Hansaka | INK Studio**.

Checks include security headers, TLS, DNS/mail posture (SPF, DMARC, MTA-STS,
TLS-RPT), exposed files, client-side secrets and source maps, API surface,
CSRF form coverage, cookies, mixed content, privacy/tracking, Firebase and
Supabase configuration, outdated front-end libraries and sensitive-page cache
policy.

## Install

```powershell
npm install -g scanix
```

Then run:

```powershell
scanix
```

Or pass the target directly:

```powershell
scanix https://your-site.com
```

Run `scanix help` for all options, `scanix help modules` for the module list,
`scanix help tools` for external tool availability, or `scanix help arsenal`
for the 100-tool reference catalogue.

```powershell
scanix arsenal
scanix arsenal recon
scanix arsenal --installed
scanix arsenal --json
```

The arsenal keeps the requested numbering and categories. Only entries marked
`integrated` can run with the external-toolchain module; `detect` entries show
installation status only, and `reference` entries are catalogue-only. SCANIX
never executes exploitation, C2, phishing, credential-theft, wireless or
hardware tools from the catalogue.

The command asks for confirmation that you own the target or have written
permission to test it.

## Reports

After authorization, SCANIX shows a terminal checkbox-style picker. Only the
formats you tick are written into a `reports/` folder in the current directory:

- HTML (ticked by default)
- TXT
- CSV
- XLSX
- DOCX
- JSON
- Markdown
- SARIF

Type format numbers to toggle them, `A` to tick all, `N` to clear, and Enter to
continue. For scripts, skip the picker with `--formats html,json` or request
everything with `--formats all`.

## Requirements

- Windows 10/11
- Node.js 18 or newer for the npm launcher
- No Python installation is required

The package bundles the standalone `scanix.exe` console build.

## Targets behind Cloudflare or a WAF

SCANIX stops when a target returns a persistent bot challenge. Authorize the
scanner instead of trying to defeat the challenge.

For your own site, add a WAF skip rule for a secret header:

```powershell
scanix https://your-site.com --header "X-Scanix-Token: your-secret"
```

If you do not control the WAF, ask the owner to allowlist your egress IP or
provide a staging/preview deployment that is not behind the challenge. Do not
reuse challenge cookies or try to evade the challenge; CAPTCHA solving and
challenge evasion are not supported.

## Safety

Only scan systems you own or have explicit written authorization to test.
Unauthorized scanning is illegal in most jurisdictions.

## Attribution

Made by **Hirun Hansaka | INK Studio**.

© 2026 Hirun Hansaka | INK Studio. All rights reserved.
