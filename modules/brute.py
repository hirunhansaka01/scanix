"""Threaded content discovery with soft-404 calibration."""
from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor

from core.config import ADMIN_PATHS, DIR_WORDLIST, INTERESTING_TOKENS
from core.context import Context
from core.report import Finding
from core import wordlists

NAME = "brute"
DESCRIPTION = "Content discovery: dirs, files, backups, admin paths"

MAX_WORKERS = 12
MAX_REPORT = 80

# Public by design; the paths module reports these as informational.
BENIGN = {
    "robots.txt", "sitemap.xml", "sitemap_index.xml", "security.txt",
    ".well-known/security.txt", "humans.txt", "favicon.ico", "manifest.json",
    "ads.txt",
}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    words = _wordlist(ctx)
    ctx.client.calibrate_soft404(3)

    home = ctx.client.get(ctx.base + "/")
    home_body = (home.text or "") if home else ""
    home_title = _title(home_body)

    def probe(path: str):
        url = ctx.link(path)
        r = ctx.client.get(url)
        return path, url, r

    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for i, item in enumerate(pool.map(probe, words), 1):
            results.append(item)
            if i % 40 == 0:
                _progress(i, len(words))

    sys.stdout.write("\r" + " " * 60 + "\r")
    sys.stdout.flush()

    interesting: list[tuple[str, str, object]] = []
    redirects: list[tuple[str, str, object]] = []
    restricted: list[tuple[str, str, object]] = []
    found_urls: list[str] = []

    for path, url, r in results:
        if r is None:
            continue
        status = r.status_code

        if status in (200, 201):
            if ctx.client.looks_like_soft404(r):
                continue
            body = r.text or ""
            if body == home_body or (home_title and _title(body) == home_title):
                continue
            if _benign(path):
                continue
            found_urls.append(url)
            interesting.append((path, url, r))
        elif status in (301, 302, 303, 307, 308):
            location = r.headers.get("Location", "")
            if any(tok in location.lower() for tok in INTERESTING_TOKENS):
                found_urls.append(url)
                redirects.append((path, url, r))
        elif status in (401, 403):
            if _is_interesting(path):
                restricted.append((path, url, r))

    ctx.shared["brute"] = found_urls

    for path, url, r in interesting:
        severity = "MEDIUM" if _is_interesting(path) else "LOW"
        if any(tok in path.lower() for tok in ("admin", "login", "config", ".env", ".git",
                                               "backup", ".sql", "dump", ".htpasswd",
                                               "secret", "actuator", "console")):
            severity = "HIGH"
        findings.append(Finding(
            module=NAME,
            title=f"Discovered: /{path.lstrip('/')}",
            severity=severity,
            detail=f"HTTP {r.status_code}. {_describe(r)}",
            evidence=_evidence(url, r),
            remediation="Review the resource; remove or protect anything not meant to be public.",
            url=url,
        ))
        if len(findings) >= MAX_REPORT:
            break

    for path, url, r in redirects:
        if len(findings) >= MAX_REPORT:
            break
        findings.append(Finding(
            module=NAME,
            title=f"Redirecting path: /{path.lstrip('/')}",
            severity="LOW",
            detail=f"HTTP {r.status_code} -> {r.headers.get('Location', '')[:120]}",
            evidence=url,
            remediation="Confirm the redirect target is intended and not an exposed panel.",
            url=url,
        ))

    for path, url, r in restricted:
        edge = _edge_blocked(r)
        findings.append(Finding(
            module=NAME,
            title=(f"Blocked probe: /{path.lstrip('/')}" if edge
                   else f"Access-denied path: /{path.lstrip('/')}"),
            severity="INFO" if edge else "LOW",
            detail=(f"HTTP {r.status_code} from the edge/WAF. This does not confirm "
                    "the path exists - managed rules often block common guesses."
                    if edge else
                    f"HTTP {r.status_code} - access denied. Existence is unconfirmed."),
            evidence=url,
            remediation="Verify manually; keep authentication strong and rate limited.",
            url=url,
        ))

    if not interesting and not redirects and not restricted:
        findings.append(Finding(NAME, "No hidden paths discovered", "INFO",
                                f"Probed {len(words)} paths with soft-404 filtering.",
                                url=ctx.base))

    findings.append(Finding(
        module=NAME,
        title="Content discovery summary",
        severity="INFO",
        detail=f"{len(words)} paths probed; {len(interesting)} reachable, "
               f"{len(redirects)} interesting redirects, {len(restricted)} restricted.",
        url=ctx.base,
    ))
    return findings


def _wordlist(ctx: Context) -> list[str]:
    words = set(DIR_WORDLIST)
    for p in ADMIN_PATHS:
        words.add(p.lstrip("/"))
    extra = wordlists.resolve_path_list(ctx.args)
    if extra:
        words.update(p.strip("/") for p in extra if p.strip("/"))
    return sorted({w.strip("/") for w in words if w and w.strip("/")})


def _is_interesting(path: str) -> bool:
    low = path.lower()
    return any(tok in low for tok in INTERESTING_TOKENS)


def _benign(path: str) -> bool:
    return path.strip("/").lower() in BENIGN


def _edge_blocked(r) -> bool:
    server = (r.headers.get("Server") or "").lower()
    return bool(
        r.headers.get("cf-ray")
        or "cloudflare" in server
        or "sucuri" in server
        or "akamai" in server
    )


def _title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip().lower() if m else ""


def _describe(r) -> str:
    bits = []
    title = _title(r.text or "")
    if title:
        bits.append(f"title: {title[:80]}")
    ctype = r.headers.get("Content-Type", "")
    if ctype:
        bits.append(ctype.split(";")[0])
    bits.append(f"{len(r.content)} bytes")
    return " | ".join(bits)


def _evidence(url: str, r) -> str:
    title = _title(r.text or "")
    return (f"{url} -> {r.status_code}" + (f" | {title[:80]}" if title else ""))[:240]


def _progress(done: int, total: int) -> None:
    sys.stdout.write(f"\r  [brute] {done}/{total} paths probed...")
    sys.stdout.flush()
