"""Admin panel discovery: finds login forms at hidden paths."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from core.config import ADMIN_PATHS, ADMIN_LOGIN_PATHS
from core.context import Context
from core.report import Finding

NAME = "adminfind"
DESCRIPTION = "Admin panel discovery with login-form detection"

MAX_WORKERS = 10
PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']password[\"']", re.I)
FORM_TAG = re.compile(r"<form[^>]*>", re.I)
FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.I | re.S)
TITLE_TAG = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

ADMIN_HINTS = [
    "admin", "administrator", "login", "sign in", "signin", "control panel",
    "dashboard", "backoffice", "back office", "management", "console",
    "cpanel", "webmail", "portal", "authentication",
]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    paths = sorted({p.rstrip("/") for p in (ADMIN_PATHS + ADMIN_LOGIN_PATHS)})
    paths = [p for p in paths if p]

    def probe(path: str):
        url = ctx.link(path)
        r = ctx.client.get(url)
        return path, url, r

    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for item in pool.map(probe, paths):
            results.append(item)

    ctx.client.calibrate_soft404(2)
    found_forms: list[tuple[str, str]] = []
    found_form_html: list[tuple[str, str]] = []
    found_panels: list[tuple[str, str, int]] = []
    restricted: list[tuple[str, str, int]] = []

    for path, url, r in results:
        if r is None:
            continue
        status = r.status_code
        body = r.text or ""
        title = _title(body)

        if status in (401, 403):
            if _adminish(path, title):
                restricted.append((path, url, status))
            continue
        if status not in (200, 201):
            continue
        if ctx.client.looks_like_soft404(r):
            continue
        if not _adminish(path, title) and not PASSWORD_INPUT.search(body):
            continue

        has_password = bool(PASSWORD_INPUT.search(body))
        form_action = _form_action(body)

        if has_password:
            found_forms.append((url, form_action))
            form_html = _form_html(body)
            if form_html:
                found_form_html.append((url, form_html))
            findings.append(Finding(
                module=NAME,
                title=f"Login form found: {path}",
                severity="HIGH",
                detail=f"The page at {path} contains a password field"
                       + (f" posting to {form_action}." if form_action else "."),
                evidence=f"{url} | title: {title[:80] or 'none'}",
                remediation="Protect with MFA, rate limiting, lockouts and monitoring; "
                            "move admin surfaces off predictable paths.",
                url=url,
            ))
        else:
            found_panels.append((path, url, status))
            findings.append(Finding(
                module=NAME,
                title=f"Admin-looking page: {path}",
                severity="MEDIUM",
                detail=f"HTTP {status}, title '{title[:60]}'. No password field, but the path signals an admin area.",
                evidence=url,
                remediation="Confirm the page requires authentication and is not indexable.",
                url=url,
            ))

    for path, url, status in restricted:
        findings.append(Finding(
            module=NAME,
            title=f"Protected admin path: {path}",
            severity="LOW",
            detail=f"HTTP {status} - the panel exists behind authentication.",
            evidence=url,
            remediation="Keep authentication strong and monitor failed logins.",
            url=url,
        ))

    ctx.shared["admin_pages"] = found_forms
    ctx.shared["admin_forms"] = found_form_html

    if not found_forms and not found_panels and not restricted:
        findings.append(Finding(NAME, "No admin panels discovered", "INFO",
                                f"Probed {len(paths)} admin paths with soft-404 filtering.",
                                url=ctx.base))
    else:
        findings.append(Finding(
            module=NAME,
            title="Admin discovery summary",
            severity="INFO",
            detail=f"{len(found_forms)} login form(s), {len(found_panels)} admin-looking page(s), "
                   f"{len(restricted)} protected path(s).",
            url=ctx.base,
        ))
    return findings


def _title(html: str) -> str:
    m = TITLE_TAG.search(html or "")
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _adminish(path: str, title: str) -> bool:
    low_path = path.lower()
    low_title = (title or "").lower()
    return any(h in low_path for h in ("admin", "login", "panel", "dashboard",
                                       "console", "manager", "cpanel", "portal",
                                       "staff", "manage", "control")) \
        or any(h in low_title for h in ADMIN_HINTS)


def _form_action(html: str) -> str:
    for tag in FORM_TAG.findall(html or ""):
        m = re.search(r"action\s*=\s*[\"']([^\"']*)", tag, re.I)
        if m:
            return m.group(1)[:120]
    return ""


def _form_html(html: str) -> str:
    match = FORM_RE.search(html or "")
    return match.group(0) if match else ""
