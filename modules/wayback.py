"""Historical URL mining via the Wayback Machine CDX API."""
from __future__ import annotations

import json
import re

from core.config import INTERESTING_TOKENS
from core.context import Context
from core.report import Finding

NAME = "wayback"
DESCRIPTION = "Wayback Machine URL mining for hidden endpoints"

CDX = "https://web.archive.org/cdx/search/cdx"
LIMIT = 5000


def run(ctx: Context) -> list[Finding]:
    domain = ctx.domain
    if not domain or domain.replace(".", "").isdigit():
        return [Finding(NAME, "Wayback mining skipped", "INFO",
                        "Target is an IP address.", url=ctx.base)]

    urls = _cdx_urls(ctx, domain)
    if not urls:
        return [Finding(NAME, "No Wayback URLs found", "INFO",
                        "The archive returned nothing for this domain.", url=domain)]

    interesting = sorted({u for u in urls if _interesting(u)})
    findings: list[Finding] = []
    findings.append(Finding(
        module=NAME,
        title="Historical URLs archived",
        severity="INFO",
        detail=f"{len(urls)} archived URLs, {len(interesting)} with admin/backup/api signals.",
        url=domain,
    ))
    for url in interesting[:40]:
        findings.append(Finding(
            module=NAME,
            title="Archived sensitive URL",
            severity="MEDIUM",
            detail="This path existed publicly and may still be live.",
            evidence=url,
            remediation="Verify the path, remove it if unused, and block stale routes.",
            url=url,
        ))
    return findings


def _cdx_urls(ctx: Context, domain: str) -> list[str]:
    params = {
        "url": f"{domain}/*",
        "output": "json",
        "collapse": "urlkey",
        "fl": "original",
        "filter": "statuscode:200",
        "limit": str(LIMIT),
    }
    try:
        r = ctx.client.request("GET", CDX, params=params, timeout=40, scope=False,
                               headers={"User-Agent": "SCANIX/1.0"})
        if r is None or r.status_code != 200:
            return []
        data = json.loads(r.text or "[]")
        rows = data[1:] if data and isinstance(data[0], list) else data
        urls: list[str] = []
        for row in rows:
            if isinstance(row, list) and row:
                urls.append(str(row[0]))
            elif isinstance(row, str):
                urls.append(row)
        return urls
    except Exception:
        return []


def _interesting(url: str) -> bool:
    low = url.lower()
    if any(tok in low for tok in ("admin", "login", "signin", "panel", "dashboard",
                                  "backup", ".sql", ".zip", ".env", "config",
                                  "api/", "internal", "private", "secret", "debug",
                                  "test", "staging", "dev", "console", "actuator")):
        return True
    return bool(re.search(r"\.(bak|old|orig|save|swp|sql|zip|tar|gz|rar|7z|env)$", low))
