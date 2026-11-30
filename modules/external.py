"""
Optional integrations with the standard external toolchain.

Only installed tools are executed, and only when --external is passed. The
separate 100-tool reference catalogue (``scanix arsenal``) is data only; tools
marked ``detect`` or ``reference`` are never run by this module.
"""
from __future__ import annotations

import os
import shutil
import subprocess

from core import wordlists
from core.catalog import EXTERNAL_TOOLS
from core.context import Context
from core.report import Finding

NAME = "external"
DESCRIPTION = "Wrappers: nmap, nuclei, nikto, ffuf, gobuster, wpscan and more"

TOOL_ORDER = [tool.key for tool in EXTERNAL_TOOLS]

TIMEOUTS = {
    "nmap": 180, "nuclei": 300, "nikto": 180, "sqlmap": 240,
    "ffuf": 150, "gobuster": 150, "feroxbuster": 180, "dirsearch": 180,
    "wpscan": 300, "whatweb": 120, "subfinder": 150, "amass": 150,
    "httpx": 120, "wafw00f": 120, "testssl": 240, "sslscan": 150,
    "dalfox": 150, "commix": 180, "arjun": 150, "joomscan": 180,
    "droopescan": 180,
}

RISK_KEYWORDS = (
    "vulnerable", "vulnerability", "injection", "xss", "rce", "cve-",
    "valid credentials", "found", "exposed", "misconfiguration", "critical",
)


def available() -> dict[str, str]:
    return {name: shutil.which(name) for name in TOOL_ORDER if shutil.which(name)}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.opsec_active and not ctx.allow_direct:
        return [Finding(
            module=NAME,
            title="External tools skipped in OPSEC mode",
            severity="INFO",
            detail=("nmap/nuclei/ffuf and friends do not inherit the proxy and would "
                    "connect from your real IP. Run them separately through "
                    "proxychains, or pass --allow-direct to accept the exposure."),
            remediation="proxychains4 nmap ... / set each tool's proxy flag explicitly.",
            url=ctx.base,
        )]
    tools = available()
    selected = set(getattr(ctx.args, "external_tools", None) or [])
    unknown = sorted(selected - set(TOOL_ORDER))
    if unknown:
        findings.append(Finding(NAME, "Unknown external tools", "INFO",
                                "Ignored: " + ", ".join(unknown), url=ctx.base))
    ordered = [name for name in TOOL_ORDER if not selected or name in selected]
    missing = [name for name in ordered if name not in tools]

    if missing:
        findings.append(Finding(
            module=NAME,
            title="External tools not installed",
            severity="INFO",
            detail="Install any of these for deeper coverage; the built-in modules already cover the core checks.",
            evidence=", ".join(missing[:20]),
            remediation=(
                "Windows: winget install nmap, or download from project releases. "
                "Python tools: pip install arjun dirsearch commix. "
                "Go tools: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest. "
                "Run 'scanix arsenal' for the 100-tool reference catalogue; "
                "reference-only entries are never executed."
            ),
            url=ctx.base,
        ))

    for name in ordered:
        path = tools.get(name)
        if not path:
            continue
        try:
            finding = _run_tool(ctx, name, path)
            if finding:
                findings.append(finding)
        except Exception as e:
            findings.append(Finding(NAME, f"{name} failed", "INFO",
                                    f"{type(e).__name__}: {e}", url=ctx.base))
    return findings


def _run_tool(ctx: Context, name: str, path: str) -> Finding | None:
    cmd = _build(name, path, ctx)
    if not cmd:
        return Finding(NAME, f"{name} skipped", "INFO",
                       "Required wordlist not found. Run --fetch-wordlists.", url=ctx.base)

    timeout = TIMEOUTS.get(name, 180)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          errors="replace")
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if not output:
        return Finding(NAME, f"{name}: no output", "INFO", url=ctx.base)

    low = output.lower()
    severity = "MEDIUM" if any(k in low for k in RISK_KEYWORDS) else "INFO"
    return Finding(
        module=NAME,
        title=f"{name} results",
        severity=severity,
        detail=f"Raw output captured from {name} ({len(output)} chars).",
        evidence=output[-3500:],
        remediation="Review the tool output and correlate with the built-in findings.",
        url=ctx.base,
    )


def _path_wordlist() -> str | None:
    for name in ("common_paths.txt", "admin_paths.txt"):
        candidate = os.path.join(wordlists.WORDLIST_DIR, name)
        if os.path.isfile(candidate) and os.path.getsize(candidate) > 0:
            return candidate
    return None


def _build(name: str, path: str, ctx: Context) -> list[str] | None:
    url = ctx.base
    domain = ctx.domain
    wordlist = _path_wordlist()

    if name == "nmap":
        return [path, "-Pn", "-T3", "--top-ports", "200", "--open", "-sV",
                "--version-light", ctx.host]
    if name == "nuclei":
        return [path, "-u", url, "-severity", "low,medium,high,critical",
                "-silent", "-timeout", "10", "-retries", "1", "-rl", "30"]
    if name == "nikto":
        return [path, "-h", url, "-nointeractive", "-maxtime", "150s", "-Tuning", "123b"]
    if name == "sqlmap":
        return [path, "-u", url, "--batch", "--level", "1", "--risk", "1",
                "--crawl", "1", "--forms", "--smart", "--timeout", "10"]
    if name == "ffuf":
        if not wordlist:
            return None
        return [path, "-u", f"{url}/FUZZ", "-w", wordlist, "-mc", "200,301,302,401,403",
                "-t", "10", "-timeout", "8", "-s"]
    if name == "gobuster":
        if not wordlist:
            return None
        return [path, "dir", "-u", url, "-w", wordlist, "-t", "10", "-q", "--timeout", "8s"]
    if name == "feroxbuster":
        if not wordlist:
            return None
        return [path, "-u", url, "-w", wordlist, "-t", "10", "-q", "--timeout", "8"]
    if name == "dirsearch":
        if not wordlist:
            return None
        return [path, "-u", url, "-w", wordlist, "-t", "10", "-q", "--timeout", "8"]
    if name == "wpscan":
        return [path, "--url", url, "--enumerate", "u,vp", "--no-update",
                "--random-user-agent", "--request-timeout", "10"]
    if name == "joomscan":
        return [path, "-u", url, "--random-agent"]
    if name == "droopescan":
        return [path, "scan", "drupal", "-u", url]
    if name == "whatweb":
        return [path, url, "--no-errors", "-q"]
    if name == "subfinder":
        return [path, "-d", domain, "-silent"]
    if name == "amass":
        return [path, "enum", "-passive", "-d", domain, "-timeout", "5"]
    if name == "httpx":
        return [path, "-u", url, "-silent", "-status-code", "-title", "-tech-detect"]
    if name == "wafw00f":
        return [path, url, "-a"]
    if name == "testssl":
        return [path, "--quiet", "--color", "0", url]
    if name == "sslscan":
        return [path, "--no-colour", url]
    if name == "dalfox":
        return [path, "url", url, "--silence", "--no-spinner", "--timeout", "10"]
    if name == "commix":
        return [path, "--url", url, "--batch", "--level", "1"]
    if name == "arjun":
        return [path, "-u", url, "-q"]
    return None
