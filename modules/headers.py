"""Security header and cookie flag audit."""
from __future__ import annotations

from core.config import SECURITY_HEADERS
from core.context import Context
from core.report import Finding

NAME = "headers"
DESCRIPTION = "Security headers, CSP strength, cookie flags, CORS basics"

WEAK_CSP_TOKENS = [
    ("unsafe-inline", "'unsafe-inline' allows inline script execution."),
    ("unsafe-eval", "'unsafe-eval' allows dynamic code execution."),
    ("*", "Wildcard source allows loading from anywhere."),
    ("data:", "data: URIs can carry inline script payloads."),
    ("http:", "Plain HTTP sources allow MITM injection."),
]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    r = ctx.client.get(ctx.base + "/")
    if r is None:
        return [Finding(NAME, "Header audit skipped", "INFO",
                        "No response from target.", url=ctx.base)]

    h = {k.lower(): v for k, v in r.headers.items()}

    # ---- required headers ------------------------------------------------
    for header, (severity, detail, fix) in SECURITY_HEADERS.items():
        key = header.lower()
        if key not in h:
            # CSP frame-ancestors can substitute for X-Frame-Options
            if key == "x-frame-options":
                csp = h.get("content-security-policy", "").lower()
                if "frame-ancestors" in csp:
                    continue
            findings.append(Finding(
                module=NAME,
                title=f"Missing security header: {header}",
                severity=severity,
                detail=detail,
                evidence=f"Checked response: {ctx.base}/",
                remediation=fix,
                url=ctx.base + "/",
            ))

    # ---- CSP quality -----------------------------------------------------
    csp = h.get("content-security-policy", "")
    if csp:
        low = csp.lower()
        for token, why in WEAK_CSP_TOKENS:
            if token in low:
                findings.append(Finding(
                    module=NAME,
                    title=f"Weak CSP directive: {token}",
                    severity="MEDIUM",
                    detail=why,
                    evidence=f"Content-Security-Policy: {csp[:300]}",
                    remediation="Remove unsafe directives; use nonces or hashes for scripts.",
                    url=ctx.base + "/",
                ))
        if "report-uri" not in low and "report-to" not in low:
            findings.append(Finding(
                module=NAME,
                title="CSP without reporting endpoint",
                severity="INFO",
                detail="Violations are not reported, so bypass attempts go unseen.",
                remediation="Add report-uri / report-to to collect CSP violations.",
                url=ctx.base + "/",
            ))

    # ---- HSTS quality ----------------------------------------------------
    hsts = h.get("strict-transport-security", "")
    if hsts:
        low = hsts.lower()
        if "max-age=0" in low:
            findings.append(Finding(NAME, "HSTS disabled (max-age=0)", "HIGH",
                                    "HSTS is present but explicitly disabled.",
                                    evidence=hsts,
                                    remediation="Set max-age of at least 31536000.",
                                    url=ctx.base + "/"))
        else:
            if "includesubdomains" not in low:
                findings.append(Finding(NAME, "HSTS missing includeSubDomains", "LOW",
                                        "Subdomains can still be downgraded to HTTP.",
                                        evidence=hsts,
                                        remediation="Add includeSubDomains to HSTS.",
                                        url=ctx.base + "/"))
            if "preload" not in low:
                findings.append(Finding(NAME, "HSTS not preloaded", "INFO",
                                        "First-visit downgrade is still possible.",
                                        evidence=hsts,
                                        remediation="Submit the domain at hstspreload.org once stable.",
                                        url=ctx.base + "/"))

    # ---- cookies ---------------------------------------------------------
    raw_cookies = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw, "headers") else []
    if not raw_cookies:
        raw_cookies = [v for k, v in r.headers.items() if k.lower() == "set-cookie"]
    for cookie in raw_cookies:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        problems = []
        if "secure" not in low and ctx.scheme == "https":
            problems.append("Secure")
        if "httponly" not in low:
            problems.append("HttpOnly")
        if "samesite" not in low:
            problems.append("SameSite")
        if problems:
            findings.append(Finding(
                module=NAME,
                title=f"Cookie missing protections: {name}",
                severity="MEDIUM" if "HttpOnly" in problems else "LOW",
                detail="Missing flag(s): " + ", ".join(problems),
                evidence=cookie[:200],
                remediation="Set Secure; HttpOnly; SameSite=Lax/Strict on session cookies.",
                url=ctx.base + "/",
            ))
        if "samesite=none" in low and "secure" not in low:
            findings.append(Finding(
                module=NAME,
                title=f"SameSite=None without Secure: {name}",
                severity="HIGH",
                detail="Modern browsers reject this cookie; if accepted, CSRF risk rises.",
                evidence=cookie[:200],
                remediation="Always pair SameSite=None with Secure.",
                url=ctx.base + "/",
            ))
        if name.lower() in {"phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid"}:
            if "httponly" not in low:
                findings.append(Finding(
                    module=NAME,
                    title=f"Session cookie readable by JavaScript: {name}",
                    severity="HIGH",
                    detail="XSS becomes instant session theft.",
                    evidence=cookie[:200],
                    remediation="Mark the session cookie HttpOnly.",
                    url=ctx.base + "/",
                ))

    # ---- server banner ---------------------------------------------------
    if "server" in h and h["server"]:
        findings.append(Finding(NAME, "Server banner present", "INFO",
                                "Server software advertised in responses.",
                                evidence=f"Server: {h['server']}",
                                remediation="Reduce banner detail at the web server level.",
                                url=ctx.base + "/"))

    # ---- HTTPS redirect --------------------------------------------------
    if ctx.scheme == "http":
        findings.append(Finding(NAME, "No HTTPS on root URL", "HIGH",
                                "The audited URL uses plain HTTP.",
                                evidence=ctx.base,
                                remediation="Serve the site over HTTPS and redirect HTTP to it.",
                                url=ctx.base))
    else:
        http_alt = ctx.base.replace("https://", "http://", 1)
        rr = ctx.client.get(http_alt)
        if rr is not None and rr.status_code < 400:
            findings.append(Finding(NAME, "HTTP does not redirect to HTTPS", "HIGH",
                                    "The plain-HTTP endpoint serves content instead of redirecting.",
                                    evidence=f"{http_alt} -> {rr.status_code}",
                                    remediation="Force a 301 redirect from HTTP to HTTPS.",
                                    url=http_alt))
    return findings
