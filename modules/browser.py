"""Browser cache policy and cross-origin isolation headers."""
from __future__ import annotations

from core.context import Context
from core.report import Finding

NAME = "browser"
DESCRIPTION = "Sensitive-page cache policy, COOP, CORP and COEP"

SENSITIVE_PATHS = (
    "/login", "/signin", "/account", "/profile", "/dashboard", "/admin",
    "/settings", "/checkout",
)

CROSS_ORIGIN_HEADERS = {
    "Cross-Origin-Opener-Policy": (
        "COOP is not set. Cross-origin windows can retain an opener reference; "
        "set same-origin on sensitive applications that do not need popups."
    ),
    "Cross-Origin-Resource-Policy": (
        "CORP is not set. Other sites can embed resources unless CSP or fetch metadata "
        "prevents it; set same-origin or same-site where appropriate."
    ),
    "Cross-Origin-Embedder-Policy": (
        "COEP is not set. This is optional, but it is required for cross-origin isolation "
        "and some high-risk browser features."
    ),
}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    homepage = ctx.ensure_homepage()
    home_text = homepage.strip() if homepage else ""

    for path in SENSITIVE_PATHS:
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code != 200:
            continue
        ctype = (r.headers.get("Content-Type") or "").lower()
        if "text/html" not in ctype:
            continue
        body = (r.text or "").strip()
        if not body or (home_text and body == home_text):
            continue
        findings.extend(_cache_finding(ctx, path, r))

    root = ctx.client.get(ctx.base + "/")
    if root is not None:
        headers = {key.lower(): value for key, value in root.headers.items()}
        for header, detail in CROSS_ORIGIN_HEADERS.items():
            if header.lower() not in headers:
                findings.append(Finding(
                    NAME, f"Missing browser isolation header: {header}", "INFO",
                    detail,
                    evidence=f"Checked response: {ctx.base}/",
                    remediation=f"Add {header} after testing the site's popup and embed flows.",
                    url=ctx.base + "/",
                ))

    if not findings:
        findings.append(Finding(
            NAME, "Sensitive pages use a restrictive cache policy", "INFO",
            "No cacheable sensitive HTML response and no missing cross-origin header was found.",
            url=ctx.base + "/",
        ))
    return findings


# ----------------------------------------------------------------------
def _cache_finding(ctx: Context, path: str, response) -> list[Finding]:
    headers = {key.lower(): value for key, value in response.headers.items()}
    cache = (headers.get("cache-control") or "").lower()
    set_cookie = bool(headers.get("set-cookie"))
    if "no-store" in cache or "private" in cache:
        return []
    if "public" in cache and set_cookie:
        return [Finding(
            NAME, f"Cacheable sensitive response with Set-Cookie: {path}", "HIGH",
            "The response is explicitly public and sets a cookie. A shared proxy or CDN "
            "could store and replay another user's session state.",
            evidence=f"Cache-Control: {headers.get('cache-control', '')}",
            remediation="Use Cache-Control: no-store (or private) on authenticated and "
                        "session-setting responses, and configure the CDN to bypass cookies.",
            url=ctx.link(path),
        )]
    if set_cookie:
        return [Finding(
            NAME, f"Sensitive page sets a cookie without no-store: {path}", "MEDIUM",
            "The response sets a cookie but does not explicitly prevent shared-cache storage.",
            evidence=f"Cache-Control: {headers.get('cache-control', 'not set')}",
            remediation="Add Cache-Control: no-store to login, account and admin responses.",
            url=ctx.link(path),
        )]
    return [Finding(
        NAME, f"Sensitive page lacks a no-store cache policy: {path}", "LOW",
        "A login or account page is served without an explicit no-store/private directive. "
        "Shared caches and browser history can retain sensitive HTML.",
        evidence=f"Cache-Control: {headers.get('cache-control', 'not set')}",
        remediation="Add Cache-Control: no-store to sensitive HTML responses.",
        url=ctx.link(path),
    )]
