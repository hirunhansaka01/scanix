"""JavaScript secret scanning."""
from __future__ import annotations

import re
import urllib.parse

from core.config import SECRET_PATTERNS
from core.context import Context
from core.report import Finding

NAME = "jsscan"
DESCRIPTION = "Secrets, endpoints and source maps exposed in client-side JavaScript"

MAX_FILES = 20
MAX_BYTES = 2_000_000
MAX_SOURCE_MAPS = 8
SOURCE_MAP_RE = re.compile(
    r"(?://[#@]\s*sourceMappingURL=([^\s]+)|/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*/)",
    re.I,
)


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    homepage = ctx.homepage or ""
    if not homepage:
        r = ctx.client.get(ctx.base + "/")
        if r is None:
            return [Finding(NAME, "JS scan skipped", "INFO", "No homepage response.", url=ctx.base)]
        homepage = r.text or ""

    scripts = _script_urls(ctx, homepage)
    if not scripts:
        return [Finding(NAME, "No external scripts found", "INFO",
                        "Nothing to scan on the home page.", url=ctx.base)]

    scanned = 0
    total_payload = homepage
    source_maps: list[tuple[str, str]] = []
    for src in scripts[:MAX_FILES]:
        r = ctx.client.get(src)
        scanned += 1
        if r is None or r.status_code != 200:
            continue
        text = (r.text or "")[:MAX_BYTES]
        total_payload += "\n" + text
        source_maps.extend(_source_map_refs(src, text))
        findings.extend(_scan_secrets(src, text))

    findings.extend(_source_map_findings(ctx, source_maps))
    # Cloud/front-end modules reuse the same home-page + script text instead of
    # fetching every bundle a second time.
    ctx.shared["client_payload"] = total_payload

    # Deduplicate by (pattern, match) to avoid the same key from multiple bundles.
    findings = _dedupe(findings)

    # Surface API endpoints as recon info.
    endpoints = set(re.findall(
        r"""["'](/(?:api|v\d|graphql|rest|internal|admin)[/A-Za-z0-9_\-\.{}]*)["']""", total_payload))
    if endpoints:
        findings.append(Finding(
            module=NAME,
            title="API endpoints exposed in client code",
            severity="INFO",
            detail="Endpoints revealed in frontend bundles expand the test surface.",
            evidence=", ".join(sorted(endpoints)[:20]),
            remediation="Confirm every endpoint enforces authentication and authorization server-side.",
            url=ctx.base,
        ))

    if not findings:
        findings.append(Finding(NAME, "No client-side secrets matched", "INFO",
                                f"{scanned} script(s) scanned.",
                                url=ctx.base))
    return findings


def _source_map_refs(script_url: str, text: str) -> list[tuple[str, str]]:
    """Return (script_url, source-map URL) pairs from sourceMappingURL comments."""
    refs: list[tuple[str, str]] = []
    for match in SOURCE_MAP_RE.finditer(text):
        raw = (match.group(1) or match.group(2) or "").strip()
        if not raw or raw.startswith("data:"):
            continue
        resolved = urllib.parse.urljoin(script_url, raw)
        if urllib.parse.urlsplit(resolved).scheme in ("http", "https"):
            refs.append((script_url, resolved))
    return refs


def _source_map_findings(ctx: Context, refs: list[tuple[str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for script_url, map_url in refs:
        if len(seen) >= MAX_SOURCE_MAPS:
            break
        if map_url in seen:
            continue
        seen.add(map_url)
        parsed = urllib.parse.urlsplit(map_url)
        if parsed.hostname != ctx.host:
            continue
        r = ctx.client.get(map_url)
        if r is None or r.status_code != 200:
            continue
        body = (r.text or "")[:2_000_000]
        ctype = (r.headers.get("Content-Type") or "").lower()
        if "json" not in ctype and '"mappings"' not in body and '"sources"' not in body:
            continue
        findings.append(Finding(
            module=NAME,
            title="JavaScript source map publicly accessible",
            severity="LOW",
            detail=(
                "A production bundle references a readable source map. Source maps usually "
                "reconstruct original file names, comments and sometimes embedded source, "
                "which makes code review and endpoint discovery easier for an attacker."
            ),
            evidence=f"bundle: {script_url}\nmap: {map_url}",
            remediation=(
                "Do not publish source maps in production, or restrict them to authenticated "
                "build/debug environments. Remove sourceMappingURL comments from release bundles."
            ),
            url=map_url,
            confidence="firm",
            references=["https://developer.mozilla.org/en-US/docs/Web/Developer_tools/Source_maps"],
        ))
    return findings


def _scan_secrets(url: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for pattern, label, severity in SECRET_PATTERNS:
        for match in re.finditer(pattern, text):
            value = match.group(0)
            # Skip obvious placeholders.
            low = value.lower()
            if any(x in low for x in ("example", "your_", "xxxx", "changeme", "redacted", "placeholder")):
                continue
            snippet = _context(text, match.start(), match.end())
            out.append(Finding(
                module=NAME,
                title=f"Possible secret in JS: {label}",
                severity=severity,
                detail="Client-side bundles are public; anything shipped there is exposed.",
                evidence=snippet,
                remediation="Move the key server-side and rotate it immediately.",
                url=url,
            ))
            break  # one hit per pattern per file is enough
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.title, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _script_urls(ctx: Context, homepage: str) -> list[str]:
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', homepage, re.I)
    urls = []
    for src in srcs:
        if src.startswith("data:"):
            continue
        absolute = urllib.parse.urljoin(ctx.base + "/", src)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.hostname and parsed.hostname != ctx.host:
            # Third-party scripts can still leak config, but skip by default.
            continue
        urls.append(absolute)
    # dedupe preserving order
    seen = set()
    out = []
    for u in urls:
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out


def _context(text: str, start: int, end: int, limit: int = 160) -> str:
    s = max(0, start - 50)
    e = min(len(text), end + 50)
    snippet = re.sub(r"\s+", " ", text[s:e])
    # Mask the middle of the secret in evidence output.
    secret = text[start:end]
    if len(secret) > 12:
        masked = secret[:6] + "..." + secret[-4:]
        snippet = snippet.replace(secret, masked)
    return snippet[:limit]
