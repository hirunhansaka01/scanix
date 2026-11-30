"""Error-based SQL injection probes (non-destructive)."""
from __future__ import annotations

import re
import urllib.parse

from core.config import SQL_ERRORS
from core.context import Context
from core.report import Finding

NAME = "sqli"
DESCRIPTION = "Error-based SQL injection indicators"

PROBES = ["'", '"', "'--", "\\'", "')", "')--"]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    params = _candidate_params(ctx)
    if not params:
        return [Finding(NAME, "No SQL injection candidates", "INFO",
                        "No URL parameters discovered on the home page.", url=ctx.base)]

    tested = 0
    for url, param in params[:20]:
        baseline = ctx.client.get(url)
        if baseline is None:
            continue
        base_body = (baseline.text or "").lower()
        base_errors = {sig for sig in SQL_ERRORS if sig in base_body}

        for probe in PROBES:
            attack_url = _replace(url, param, probe)
            r = ctx.client.get(attack_url)
            tested += 1
            if r is None:
                continue
            body = (r.text or "").lower()
            if len(body) < 20:
                continue
            for sig in SQL_ERRORS:
                if sig in base_errors:
                    continue
                if sig in body:
                    findings.append(Finding(
                        module=NAME,
                        title=f"SQL error triggered via parameter '{param}'",
                        severity="HIGH",
                        detail="Database error text appears in the response after injection characters.",
                        evidence=_evidence(r.text or "", sig),
                        remediation="Use parameterized queries; suppress database errors from clients.",
                        url=attack_url,
                    ))
                    break
            else:
                continue
            break

    if not findings:
        findings.append(Finding(NAME, "No error-based SQLi indicators", "INFO",
                                f"{tested} probe requests sent.",
                                url=ctx.base))
    return findings


def _candidate_params(ctx: Context) -> list[tuple[str, str]]:
    homepage = ctx.ensure_homepage()
    found: list[tuple[str, str]] = []
    hrefs = re.findall(r'(?:href|action)=["\']([^"\']+)["\']', homepage, re.I)
    seen = set()
    for href in hrefs:
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urllib.parse.urljoin(ctx.base + "/", href)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.hostname and parsed.hostname != ctx.host:
            continue
        for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            # Prefer params that look like identifiers/search inputs - they map to queries.
            key = (parsed.path, name)
            if key in seen:
                continue
            seen.add(key)
            clean = urllib.parse.urlunsplit(
                (ctx.scheme, parsed.netloc, parsed.path, parsed.query, "")
            )
            found.append((clean, name))
    return found


def _replace(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query = [(k, value if k == param else v) for k, v in query]
    if not any(k == param for k, _ in query):
        query.append((param, value))
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query), "")
    )


def _evidence(body: str, needle: str, limit: int = 220) -> str:
    low = body.lower().find(needle)
    if low == -1:
        return ""
    start = max(0, low - 80)
    end = min(len(body), low + len(needle) + 120)
    return re.sub(r"\s+", " ", body[start:end])[:limit]
