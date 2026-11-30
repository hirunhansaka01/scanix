"""Cookie hardening audit: prefixes, lifetime, scope and SameSite pairing.

Generic missing-flag checks live in the headers module. This module goes after
the mistakes that are easy to miss: __Host-/__Secure- violations, SameSite=None
without Secure, over-broad Domain scopes, long-lived session cookies and
auth-looking cookies without HttpOnly.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie

from core.context import Context
from core.report import Finding

NAME = "cookieaudit"
DESCRIPTION = "Cookie prefixes, lifetime and scope"

SESSION_NAME = re.compile(
    r"(session|sess|sid|auth|token|jwt|remember|login|access|refresh)", re.I
)
MAX_LIFETIME_DAYS = 30


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    jar: dict[tuple[str, str], list[dict]] = {}

    for path in ("/", "/login"):
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code >= 400:
            continue
        for raw in _set_cookie_headers(r):
            cookie = _parse(raw)
            if cookie:
                key = (cookie["name"], cookie["path"] or "/")
                jar.setdefault(key, []).append(cookie)

    if not jar:
        return [Finding(NAME, "No cookies issued to anonymous visitors", "INFO",
                        "The scanned pages did not set any cookies, so there was nothing to audit.",
                        url=ctx.base)]

    seen_names: dict[str, int] = {}
    for (name, _path), cookies in jar.items():
        seen_names[name] = seen_names.get(name, 0) + 1
        cookie = cookies[0]
        findings.extend(_prefix_checks(cookie))
        findings.extend(_samesite_check(cookie))
        findings.extend(_lifetime_check(cookie))
        findings.extend(_scope_check(cookie))
        findings.extend(_httponly_check(cookie))

    for name, count in seen_names.items():
        if count > 1:
            findings.append(Finding(
                NAME, f"Cookie name reused across paths: {name}", "INFO",
                "The same cookie name is set for different paths with potentially different "
                "attributes; clients can send ambiguous or duplicate values.",
                evidence=f"{name} set {count} times",
                remediation="Use one path and one attribute set per cookie name.",
                url=ctx.base,
            ))
    return findings


# ----------------------------------------------------------------------
def _set_cookie_headers(resp) -> list[str]:
    values: list[str] = []
    raw = getattr(resp, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and hasattr(headers, "getlist"):
        values = list(headers.getlist("Set-Cookie") or [])
    if not values:
        single = resp.headers.get("Set-Cookie")
        if single:
            values = [single]
    return values


def _parse(raw: str) -> dict | None:
    jar = SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return None
    if not jar:
        return None
    name = next(iter(jar))
    morsel = jar[name]
    return {
        "name": name,
        "value_len": len(morsel.value or ""),
        "secure": bool(morsel["secure"]),
        "httponly": bool(morsel["httponly"]),
        "samesite": (morsel["samesite"] or "").strip().lower(),
        "domain": (morsel["domain"] or "").strip().lower(),
        "path": (morsel["path"] or "").strip(),
        "max_age": (morsel["max-age"] or "").strip(),
        "expires": (morsel["expires"] or "").strip(),
    }


def _evidence(cookie: dict) -> str:
    bits = [f"name={cookie['name']}", f"path={cookie['path'] or '/'}"]
    if cookie["domain"]:
        bits.append(f"domain={cookie['domain']}")
    bits.append("Secure" if cookie["secure"] else "no-Secure")
    bits.append("HttpOnly" if cookie["httponly"] else "no-HttpOnly")
    if cookie["samesite"]:
        bits.append(f"SameSite={cookie['samesite']}")
    return "  ".join(bits)


def _prefix_checks(cookie: dict) -> list[Finding]:
    name = cookie["name"]
    low = name.lower()
    findings: list[Finding] = []

    if low.startswith("__host-"):
        problems = []
        if not cookie["secure"]:
            problems.append("missing Secure")
        if cookie["domain"]:
            problems.append("has a Domain attribute")
        if (cookie["path"] or "/") != "/":
            problems.append("Path is not /")
        if problems:
            findings.append(Finding(
                NAME, "__Host- cookie violates prefix rules", "MEDIUM",
                "Browsers reject __Host- cookies unless they are Secure, Path=/ and have no "
                "Domain. The cookie will silently disappear: " + ", ".join(problems) + ".",
                evidence=_evidence(cookie),
                remediation="Set Secure; Path=/; and remove Domain.",
                url="",
            ))
    elif low.startswith("__secure-") and not cookie["secure"]:
        findings.append(Finding(
            NAME, "__Secure- cookie is missing Secure", "MEDIUM",
            "The __Secure- prefix requires the Secure attribute; browsers will reject this cookie.",
            evidence=_evidence(cookie),
            remediation="Add the Secure attribute.",
        ))
    return findings


def _samesite_check(cookie: dict) -> list[Finding]:
    if cookie["samesite"] == "none" and not cookie["secure"]:
        return [Finding(
            NAME, "SameSite=None cookie without Secure", "MEDIUM",
            "Browsers reject SameSite=None unless the cookie is also Secure, so the cookie "
            "will not be stored in modern clients.",
            evidence=_evidence(cookie),
            remediation="Add Secure, or use SameSite=Lax/Strict if cross-site use is not required.",
        )]
    return []


def _lifetime_check(cookie: dict) -> list[Finding]:
    days = None
    if cookie["max_age"].lstrip("-").isdigit():
        days = int(cookie["max_age"]) / 86400
    elif cookie["expires"]:
        try:
            expires = parsedate_to_datetime(cookie["expires"])
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            days = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        except (TypeError, ValueError, OverflowError):
            return []

    if days is None:
        return []
    if days < 0:
        return [Finding(
            NAME, "Cookie expires in the past", "LOW",
            "The cookie is set with an expiry that has already passed, so clients discard it "
            "immediately. This is usually a sign of a bad clock or a hard-coded date.",
            evidence=_evidence(cookie),
            remediation="Compute expiry relative to the current time.",
        )]
    if days > MAX_LIFETIME_DAYS:
        return [Finding(
            NAME, "Long-lived cookie", "LOW",
            f"The cookie lasts about {days:.0f} days. Long sessions widen the window for stolen "
            "cookies to be replayed.",
            evidence=_evidence(cookie),
            remediation="Shorten the lifetime and rotate the session on privilege changes.",
        )]
    return []


def _scope_check(cookie: dict) -> list[Finding]:
    if not cookie["domain"] or cookie["name"].lower().startswith("__host-"):
        return []
    # Evidence carries the domain; a leading dot or a parent domain is broad scope.
    domain = cookie["domain"].lstrip(".")
    if domain.count(".") >= 1 and SESSION_NAME.search(cookie["name"]):
        return [Finding(
            NAME, "Session cookie scoped to a parent domain", "LOW",
            "A session-looking cookie is valid for every subdomain, so an XSS or takeover on "
            "any sibling host can read or overwrite it.",
            evidence=_evidence(cookie),
            remediation="Host-only cookies (no Domain attribute) keep the session on one origin.",
        )]
    return []


def _httponly_check(cookie: dict) -> list[Finding]:
    name = cookie["name"]
    if cookie["httponly"]:
        return []
    if not SESSION_NAME.search(name):
        return []
    return [Finding(
        NAME, "Auth-looking cookie is readable by JavaScript", "MEDIUM",
        f"Cookie '{name}' appears to carry authentication state but lacks HttpOnly, so any "
        "XSS can exfiltrate it.",
        evidence=_evidence(cookie),
        remediation="Add HttpOnly (and Secure, SameSite=Lax or Strict).",
    )]
