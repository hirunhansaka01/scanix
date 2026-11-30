"""Mixed content, subresource integrity and third-party script exposure."""
from __future__ import annotations

import re
import urllib.parse
from collections import Counter

from core.context import Context
from core.report import Finding

NAME = "mixedcontent"
DESCRIPTION = "Mixed content, SRI, third-party scripts, inline handlers"

ACTIVE_TAGS = {"script", "iframe", "link", "form", "object", "embed"}
PASSIVE_TAGS = {"img", "audio", "video", "source", "track"}

RESOURCE_RE = re.compile(
    r'<(?P<tag>script|iframe|link|form|object|embed|img|audio|video|source|track)\b'
    r'[^>]*?(?:src|href|action)\s*=\s*["\'](?P<url>http://[^"\']+)["\']',
    re.I,
)
SCRIPT_RE = re.compile(r'<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script>', re.I | re.S)
INLINE_HANDLER_RE = re.compile(r'\son[a-z]{3,}\s*=\s*["\']', re.I)
BLANK_RE = re.compile(r'<a\b[^>]*target\s*=\s*["\']_blank["\'][^>]*>', re.I)
BASE_RE = re.compile(r'<base\b[^>]*href\s*=\s*["\'](http://[^"\']+)["\']', re.I)


def run(ctx: Context) -> list[Finding]:
    html = ctx.ensure_homepage()
    if not html:
        return [Finding(NAME, "Content audit skipped", "INFO",
                        "No homepage HTML available.", url=ctx.base)]

    findings: list[Finding] = []
    resp = ctx.client.get(ctx.base + "/")
    csp = ""
    if resp is not None:
        csp = (resp.headers.get("Content-Security-Policy") or "").lower()

    if ctx.scheme == "https":
        findings.extend(_mixed_content(ctx, html))
    findings.extend(_sri(ctx, html))
    findings.extend(_inline(ctx, html, csp))
    findings.extend(_link_hygiene(ctx, html))
    return findings


# ----------------------------------------------------------------------
def _mixed_content(ctx: Context, html: str) -> list[Finding]:
    active: list[str] = []
    passive: list[str] = []
    for match in RESOURCE_RE.finditer(html):
        tag = match.group("tag").lower()
        url = match.group("url")
        if tag in ACTIVE_TAGS:
            active.append(f"<{tag}> {url}")
        elif tag in PASSIVE_TAGS:
            passive.append(f"<{tag}> {url}")

    findings: list[Finding] = []
    if active:
        findings.append(Finding(
            NAME, "Active mixed content on an HTTPS page", "HIGH",
            "Scripts, frames, stylesheets or form actions load over plain HTTP. A network "
            "attacker can modify them in transit, which gives full control of the page.",
            evidence="\n".join(active[:15]),
            remediation="Serve every subresource over HTTPS and update hard-coded http:// URLs.",
            url=ctx.base + "/",
        ))
    if passive:
        findings.append(Finding(
            NAME, "Passive mixed content on an HTTPS page", "LOW",
            "Images or media load over plain HTTP. Browsers block or warn on these and the "
            "content can be swapped in transit.",
            evidence="\n".join(passive[:15]),
            remediation="Switch image/media URLs to HTTPS or protocol-relative paths.",
            url=ctx.base + "/",
        ))
    return findings


def _sri(ctx: Context, html: str) -> list[Finding]:
    findings: list[Finding] = []
    missing: list[str] = []
    domains: Counter[str] = Counter()

    for script in SCRIPT_RE.finditer(html):
        attrs = script.group("attrs") or ""
        src_match = re.search(r'src\s*=\s*["\']([^"\']+)["\']', attrs, re.I)
        if not src_match:
            continue
        src = src_match.group(1)
        absolute = urllib.parse.urljoin(ctx.base + "/", src)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.hostname and parsed.hostname != ctx.host:
            domains[parsed.hostname] += 1
        is_external = bool(parsed.hostname and parsed.hostname != ctx.host)
        if is_external and "integrity=" not in attrs.lower():
            missing.append(absolute)

    if missing:
        findings.append(Finding(
            NAME, "Third-party scripts without Subresource Integrity", "INFO",
            f"{len(missing)} external script(s) have no integrity hash, so a compromised CDN "
            "or a DNS hijack can inject arbitrary JavaScript.",
            evidence="\n".join(missing[:15]),
            remediation="Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to pinned assets.",
            url=ctx.base + "/",
            references=["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"],
        ))

    if domains:
        findings.append(Finding(
            NAME, "Third-party script origins", "INFO",
            "Every external origin in the script chain is part of the trust boundary and must "
            "be covered by CSP and monitoring.",
            evidence=", ".join(f"{d} ({c})" for d, c in domains.most_common(15)),
            url=ctx.base + "/",
        ))
    return findings


def _inline(ctx: Context, html: str, csp: str) -> list[Finding]:
    findings: list[Finding] = []
    inline_scripts = 0
    for script in SCRIPT_RE.finditer(html):
        attrs = script.group("attrs") or ""
        if re.search(r'\bsrc\s*=', attrs, re.I):
            continue
        if (script.group("body") or "").strip():
            inline_scripts += 1

    if inline_scripts:
        if not csp:
            findings.append(Finding(
                NAME, "Inline scripts without a Content-Security-Policy", "LOW",
                f"{inline_scripts} inline script block(s) run with no CSP. Any HTML injection "
                "becomes script execution, and there is no nonce/hash boundary.",
                evidence=f"inline_scripts={inline_scripts}",
                remediation="Move scripts to files and enforce a nonce-based CSP.",
                url=ctx.base + "/",
            ))
        elif "unsafe-inline" in csp:
            findings.append(Finding(
                NAME, "CSP allows inline scripts", "INFO",
                f"{inline_scripts} inline script block(s) are permitted by 'unsafe-inline'. "
                "The policy provides little XSS mitigation while it remains.",
                evidence=f"inline_scripts={inline_scripts}",
                remediation="Replace 'unsafe-inline' with nonces or hashes.",
                url=ctx.base + "/",
            ))
        else:
            findings.append(Finding(
                NAME, "Inline scripts appear blocked by CSP", "INFO",
                f"{inline_scripts} inline script block(s) exist but the CSP does not include "
                "'unsafe-inline'; they are likely already blocked.",
                evidence=f"inline_scripts={inline_scripts}",
                url=ctx.base + "/",
            ))

    handlers = len(INLINE_HANDLER_RE.findall(html))
    if handlers:
        findings.append(Finding(
            NAME, "Inline event handlers present", "INFO",
            f"{handlers} inline on* handler(s) were found. They require 'unsafe-inline' or "
            "hashes and make CSP hardening harder.",
            evidence=f"inline_handlers={handlers}",
            remediation="Bind events in JavaScript files instead of HTML attributes.",
            url=ctx.base + "/",
        ))
    return findings


def _link_hygiene(ctx: Context, html: str) -> list[Finding]:
    findings: list[Finding] = []

    base = BASE_RE.search(html)
    if base:
        findings.append(Finding(
            NAME, "HTTP <base> URL on an HTTPS page", "HIGH",
            "A base element pointing at plain HTTP changes how every relative URL is resolved "
            "and enables mass resource substitution.",
            evidence=base.group(1),
            remediation="Use an HTTPS base URL (or remove the base element).",
            url=ctx.base + "/",
        ))

    blanks = 0
    unsafe_blanks = 0
    for match in BLANK_RE.finditer(html):
        blanks += 1
        tag = match.group(0).lower()
        if "rel=" not in tag or not re.search(r'rel\s*=\s*["\'][^"\']*noopener', tag):
            unsafe_blanks += 1
    if unsafe_blanks:
        findings.append(Finding(
            NAME, "target=_blank without rel=noopener", "INFO",
            f"{unsafe_blanks} of {blanks} new-tab link(s) omit noopener. Modern browsers imply "
            "it, but older engines allow reverse-tabnabbing.",
            evidence=f"unsafe={unsafe_blanks} total={blanks}",
            remediation="Add rel=\"noopener noreferrer\" to external _blank links.",
            url=ctx.base + "/",
        ))

    js_links = len(re.findall(r'href\s*=\s*["\']javascript:', html, re.I))
    if js_links:
        findings.append(Finding(
            NAME, "javascript: URLs in links", "LOW",
            f"{js_links} link(s) use the javascript: scheme, which turns user-controlled URLs "
            "into script execution and defeats CSP navigation rules.",
            evidence=f"javascript_links={js_links}",
            remediation="Use buttons with event listeners instead of javascript: hrefs.",
            url=ctx.base + "/",
        ))
    return findings
