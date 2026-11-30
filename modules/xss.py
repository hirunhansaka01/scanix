"""Non-destructive reflected XSS probes."""
from __future__ import annotations

import re
import urllib.parse

from core.context import Context
from core.report import Finding

NAME = "xss"
DESCRIPTION = "Reflected parameter probes (non-executing)"

MARKER = "sczx9q7"
# Probes are markers, not live payloads - nothing here executes against the target.
PAYLOADS = [
    f'"><svg/onload={MARKER}>',
    f"'><{MARKER}>",
    f'"><img src=x onerror={MARKER}>',
    f'javascript:{MARKER}',
]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    params = _candidate_params(ctx)
    if not params:
        return [Finding(NAME, "No reflected-XSS candidates", "INFO",
                        "No URL parameters discovered on the home page.", url=ctx.base)]

    tested = 0
    for url, param in params[:25]:
        baseline = ctx.client.get(url)
        if baseline is None:
            continue
        base_body = baseline.text or ""

        for payload in PAYLOADS:
            attack_url = _replace(url, param, payload)
            r = ctx.client.get(attack_url)
            tested += 1
            if r is None:
                continue
            body = r.text or ""
            if MARKER not in body or MARKER in base_body:
                continue

            raw = payload in body
            encoded = urllib.parse.quote(payload, safe="") in body
            if raw:
                findings.append(Finding(
                    module=NAME,
                    title=f"Reflected XSS indicator in parameter '{param}'",
                    severity="HIGH",
                    detail="The payload is reflected unencoded into the HTML response.",
                    evidence=_evidence(body, payload),
                    remediation="Context-aware output encoding; enforce a strict CSP.",
                    url=attack_url,
                ))
                break
            if encoded:
                findings.append(Finding(
                    module=NAME,
                    title=f"Marker reflected (encoded) in parameter '{param}'",
                    severity="INFO",
                    detail="Output is URL-encoded in this context - verify manually for alternate sinks.",
                    evidence=_evidence(body, MARKER),
                    url=attack_url,
                ))
                break

    if not findings:
        findings.append(Finding(NAME, "No reflected XSS indicators", "INFO",
                                f"{tested} probe requests sent, none reflected unencoded.",
                                url=ctx.base))
    return findings


def _candidate_params(ctx: Context) -> list[tuple[str, str]]:
    homepage = ctx.ensure_homepage()
    found: list[tuple[str, str]] = []

    parsed_home = urllib.parse.urlsplit(ctx.base + "/")
    for name, _ in urllib.parse.parse_qsl(parsed_home.query):
        found.append((ctx.base + "/", name))

    hrefs = re.findall(r'(?:href|action)=["\']([^"\']+)["\']', homepage, re.I)
    seen = set()
    for href in hrefs:
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urllib.parse.urljoin(ctx.base + "/", href)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.hostname and parsed.hostname != ctx.host:
            continue
        params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for name, _ in params:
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
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query, quote_via=urllib.parse.quote), "")
    )


def _evidence(body: str, needle: str, limit: int = 220) -> str:
    idx = body.find(needle)
    if idx == -1:
        return ""
    start = max(0, idx - 60)
    end = min(len(body), idx + len(needle) + 60)
    return re.sub(r"\s+", " ", body[start:end])[:limit]
