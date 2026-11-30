"""Path discovery with soft-404 calibration."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from core.config import COMMON_PATHS
from core.context import Context
from core.report import Finding

NAME = "paths"
DESCRIPTION = "Sensitive path and file discovery"

# Public by design; reporting them as sensitive is noise.
BENIGN = {
    "robots.txt", "sitemap.xml", "sitemap_index.xml", "security.txt",
    ".well-known/security.txt", "humans.txt", "favicon.ico", "manifest.json",
    "ads.txt",
}


def _benign(path: str) -> bool:
    return path.strip("/").lower() in BENIGN


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    ctx.client.calibrate_soft404()

    def probe(path: str):
        url = ctx.link(path)
        return path, url, ctx.client.get(url)

    results = []
    with ThreadPoolExecutor(max_workers=15) as pool:
        for item in pool.map(probe, COMMON_PATHS):
            results.append(item)

    reachable = []
    forbidden = []
    for path, url, r in results:
        if r is None:
            continue
        status = r.status_code
        size = len(r.content)
        if status in (200, 201, 202):
            # Use the calibrated soft-404 signature; do not re-fetch.
            if not ctx.client.looks_like_soft404(r):
                reachable.append((path, status, size))
        elif status == 401:
            # Auth prompt is fine but worth noting for admin panels.
            if any(k in path for k in ("admin", "manager", "console", "phpmyadmin", "wp-admin")):
                forbidden.append((path, "401", "Authentication required"))
        elif status == 403:
            if any(k in path for k in ("admin", "manager", "console", "phpmyadmin", "wp-admin",
                                       ".git", ".env", "actuator", "backup", "db", "dump")):
                forbidden.append((path, "403", "Access denied"))

    for path, status, size in reachable:
        if _benign(path):
            findings.append(Finding(
                module=NAME,
                title=f"Standard public file: {path}",
                severity="INFO",
                detail=(f"HTTP {status}, {size} bytes. Meant to be public, but its "
                        "contents can still reveal routes you would rather hide."),
                evidence=ctx.link(path),
                remediation="Review contents; keep admin areas out of robots/sitemap listings.",
                url=ctx.link(path),
            ))
            continue
        severity = "MEDIUM"
        if any(k in path for k in (".git", ".env", ".svn", "wp-config", "backup", "dump", ".sql",
                                   "actuator", "server-status", "phpinfo", ".htpasswd", ".bash_history")):
            severity = "HIGH"
        findings.append(Finding(
            module=NAME,
            title=f"Reachable sensitive path: {path}",
            severity=severity,
            detail=f"HTTP {status}, {size} bytes.",
            evidence=ctx.link(path),
            remediation="Remove or restrict the resource; block it at the reverse proxy if unused.",
            url=ctx.link(path),
        ))

    for path, status, note in forbidden:
        findings.append(Finding(
            module=NAME,
            title=f"Access-denied path: {path}",
            severity="LOW",
            detail=(f"HTTP {status} - access denied. This does not confirm the "
                    "resource exists; edge/WAF rules often block guessed paths."),
            evidence=ctx.link(path),
            remediation="Verify manually; keep authentication strong and rate limited.",
            url=ctx.link(path),
        ))

    if not reachable and not forbidden:
        findings.append(Finding(NAME, "No sensitive paths reachable", "INFO",
                                f"Probed {len(COMMON_PATHS)} common paths.",
                                url=ctx.base))
    return findings
