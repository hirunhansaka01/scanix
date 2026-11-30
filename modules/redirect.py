"""Open redirect probes."""
from __future__ import annotations

import re
import urllib.parse

from core.config import REDIRECT_PARAMS
from core.context import Context
from core.report import Finding

NAME = "redirect"
DESCRIPTION = "Open redirect checks on common redirect parameters"

EVIL = "https://scz-evil.example/pwned"
EVIL_HOST = "scz-evil.example"


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    targets = _candidate_urls(ctx)
    if not targets:
        findings.append(Finding(NAME, "No redirect candidates", "INFO",
                                "No redirect-style parameters found on the home page.",
                                url=ctx.base))
        return findings

    tested = 0
    for url, params in targets:
        for param in params:
            for payload in (EVIL, f"//{EVIL_HOST}/pwned", f"https:{EVIL}", f"/\\{EVIL_HOST}"):
                attack_url = _replace(url, param, payload)
                r = ctx.client.get(attack_url)
                tested += 1
                if r is None:
                    continue
                location = r.headers.get("Location", "")
                if EVIL_HOST in location:
                    findings.append(Finding(
                        module=NAME,
                        title=f"Open redirect via parameter '{param}'",
                        severity="MEDIUM",
                        detail="The application redirects to an attacker-controlled host. "
                               "Commonly chained with OAuth or phishing.",
                        evidence=f"Location: {location[:200]}",
                        remediation="Only allow relative redirects or whitelist exact destinations.",
                        url=attack_url,
                    ))
                    break
                body = r.text or ""
                if re.search(rf'<meta[^>]+http-equiv=["\']refresh["\'][^>]+{re.escape(EVIL_HOST)}', body, re.I):
                    findings.append(Finding(
                        module=NAME,
                        title=f"Client-side redirect to external host via '{param}'",
                        severity="MEDIUM",
                        detail="A meta refresh points to the injected host.",
                        evidence=_snippet(body),
                        remediation="Whitelist redirect destinations.",
                        url=attack_url,
                    ))
                    break

    if not findings:
        findings.append(Finding(NAME, "No open redirect indicators", "INFO",
                                f"{tested} probes sent.", url=ctx.base))
    return findings


def _candidate_urls(ctx: Context) -> list[tuple[str, list[str]]]:
    homepage = ctx.ensure_homepage()
    out: list[tuple[str, list[str]]] = []
    seen = set()
    hrefs = re.findall(r'(?:href|action|src)=["\']([^"\']+)["\']', homepage, re.I)
    for href in hrefs:
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urllib.parse.urljoin(ctx.base + "/", href)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.hostname and parsed.hostname != ctx.host:
            continue
        names = [n for n, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]
        hits = [n for n in names if n.lower() in REDIRECT_PARAMS]
        if not hits:
            continue
        clean = urllib.parse.urlunsplit((ctx.scheme, parsed.netloc, parsed.path, parsed.query, ""))
        key = (clean, tuple(sorted(hits)))
        if key in seen:
            continue
        seen.add(key)
        out.append((clean, hits))
    return out


def _replace(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query = [(k, value if k == param else v) for k, v in query]
    if not any(k == param for k, _ in query):
        query.append((param, value))
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query, quote_via=urllib.parse.quote), "")
    )


def _snippet(body: str, limit: int = 200) -> str:
    text = re.sub(r"\s+", " ", body or "")
    idx = text.lower().find(EVIL_HOST)
    return text[max(0, idx - 80): idx + 120][:limit] if idx != -1 else text[:limit]
