"""
Admin login surface review + default credential test.

Tests a small, fixed list of well-known default pairs against login forms
on the target host. Intended only for systems you own or are authorized
to assess. Attempt volume is capped to avoid account lockouts.
"""
from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser

from core.config import (
    ADMIN_LOGIN_PATHS,
    ADMIN_PATHS,
    DEFAULT_CREDENTIALS,
    LOGIN_FAILURE_MARKERS,
    LOGIN_SUCCESS_MARKERS,
)
from core.context import Context
from core.report import Finding

NAME = "login"
DESCRIPTION = "Admin login discovery and default credential testing"

MAX_ATTEMPTS = 10
MAX_LOGIN_PAGES = 6
PAUSE = 0.4


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    pages = _find_login_pages(ctx)

    if not pages:
        findings.append(Finding(NAME, "No login form found", "INFO",
                                f"Checked {len(ADMIN_LOGIN_PATHS)} common admin/login paths.",
                                url=ctx.base))
        return findings

    for page_url, form in pages[:MAX_LOGIN_PAGES]:
        findings.append(Finding(
            module=NAME,
            title=f"Admin login form discovered: {urllib.parse.urlsplit(page_url).path or '/'}",
            severity="INFO",
            detail="A password form is reachable. Login surfaces should be rate limited, "
                   "MFA-protected and monitored.",
            evidence=_describe_form(page_url, form),
            remediation="Enable MFA, rate limiting, lockouts and alerting on this endpoint.",
            url=page_url,
        ))

    # Test defaults against the most promising form only, and only with the
    # explicit credential-testing opt-in.
    page_url, form = pages[0]
    tested = bool(ctx.args and getattr(ctx.args, "brute_login", False))
    confirmed = _test_defaults(ctx, page_url, form) if tested else None

    if not tested:
        findings.append(Finding(
            module=NAME,
            title="Default credential testing skipped",
            severity="INFO",
            detail="Login discovery is enabled, but default-pair testing is opt-in. "
                   "Pass --brute-login (or --credential-testing) only on systems you own "
                   "or have written permission to test.",
            url=page_url,
        ))
    elif confirmed:
        username, password, evidence = confirmed
        findings.append(Finding(
            module=NAME,
            title="DEFAULT ADMIN CREDENTIALS ACCEPTED",
            severity="CRITICAL",
            detail=f"The pair {username}:{password} grants access. Anyone can log in.",
            evidence=evidence,
            remediation="Change the password immediately, enable MFA, and audit login logs for prior abuse.",
            url=page_url,
        ))
    else:
        findings.append(Finding(
            module=NAME,
            title="Default credentials rejected",
            severity="INFO",
            detail=f"Tested {min(MAX_ATTEMPTS, len(DEFAULT_CREDENTIALS))} common default pairs with no success.",
            url=page_url,
        ))

    return findings


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------
class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self._current = {
                "action": attrs.get("action", ""),
                "method": (attrs.get("method") or "get").lower(),
                "inputs": [],
                "text": [],
            }
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            if attrs.get("name"):
                self._current["inputs"].append(attrs)
        elif tag.lower() == "button" and self._current is not None:
            if attrs.get("name"):
                self._current["inputs"].append(attrs)

    def handle_data(self, data):
        if self._current is not None:
            self._current["text"].append(data)


def _find_login_pages(ctx: Context) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    seen: set[str] = set()

    # 1. Pages the crawler or admin finder already confirmed.
    for page_url, _action in (ctx.shared.get("admin_pages") or []):
        if page_url in seen:
            continue
        r = ctx.client.get(page_url)
        if r is None or r.status_code >= 400:
            continue
        form = _pick_password_form(r.text or "")
        if form:
            seen.add(page_url)
            out.append((str(r.url), form))

    # 2. Standard admin paths, expanded list.
    paths = sorted({p.rstrip("/") for p in (ADMIN_PATHS + ADMIN_LOGIN_PATHS) if p})
    for path in paths:
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code >= 400:
            continue
        if "password" not in (r.text or "").lower():
            continue
        url = str(r.url)
        if url in seen:
            continue
        seen.add(url)
        form = _pick_password_form(r.text or "")
        if form:
            out.append((url, form))
    return out


def _pick_password_form(html: str) -> dict | None:
    parser = _FormParser()
    try:
        parser.feed(html)
    except Exception:
        return None
    candidates = []
    for form in parser.forms:
        if any(i.get("type", "").lower() == "password" for i in form["inputs"]):
            candidates.append(form)
    if not candidates:
        return None
    # Prefer forms with a username-ish field.
    return max(candidates, key=lambda f: (len(f["inputs"]), "user" in _input_names(f)))


def _input_names(form: dict) -> str:
    return " ".join(i.get("name", "") for i in form["inputs"]).lower()


def _username_field(form: dict) -> str | None:
    for candidate in form["inputs"]:
        itype = candidate.get("type", "text").lower()
        name = candidate.get("name", "")
        low = name.lower()
        if itype in ("text", "email", "tel") and any(
            k in low for k in ("user", "email", "login", "account", "name", "id")
        ):
            return name
    for candidate in form["inputs"]:
        if candidate.get("type", "text").lower() in ("text", "email"):
            return candidate.get("name")
    return None


def _password_field(form: dict) -> str | None:
    for candidate in form["inputs"]:
        if candidate.get("type", "").lower() == "password":
            return candidate.get("name")
    return None


def _describe_form(page_url: str, form: dict) -> str:
    names = ", ".join(i.get("name", "?") for i in form["inputs"]) or "no named inputs"
    return f"{form['method'].upper()} {form['action'] or page_url} | fields: {names}"


# --------------------------------------------------------------------------
# Credential testing
# --------------------------------------------------------------------------
def _test_defaults(ctx: Context, page_url: str, form: dict) -> tuple[str, str, str] | None:
    user_field = _username_field(form)
    pass_field = _password_field(form)
    if not user_field or not pass_field:
        return None

    action = urllib.parse.urljoin(page_url, form["action"] or page_url)
    method = form["method"] if form["method"] in ("get", "post") else "post"

    baseline = ctx.client.get(page_url)
    baseline_body = (baseline.text or "") if baseline else ""

    import time
    for username, password in DEFAULT_CREDENTIALS[:MAX_ATTEMPTS]:
        time.sleep(PAUSE)
        # Refresh the page so hidden CSRF tokens are current.
        fresh = ctx.client.get(page_url)
        if fresh is None:
            continue
        fields = _hidden_fields(fresh.text or "")
        fields[user_field] = username
        fields[pass_field] = password

        try:
            if method == "post":
                r = ctx.client.post(action, data=fields,
                                    headers={"Content-Type": "application/x-www-form-urlencoded",
                                             "Referer": page_url})
            else:
                r = ctx.client.get(action + ("&" if "?" in action else "?") + urllib.parse.urlencode(fields),
                                   headers={"Referer": page_url})
        except Exception:
            continue
        if r is None:
            continue

        if _looks_successful(r, baseline_body):
            evidence = (f"{method.upper()} {action} with {username}:{password} -> "
                        f"HTTP {r.status_code}, {len(r.content)} bytes")
            return username, password, evidence
    return None


def _hidden_fields(html: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for m in re.finditer(r"<input\b[^>]*>", html, re.I):
        tag = m.group(0)
        if not re.search(r'type\s*=\s*["\']hidden["\']', tag, re.I):
            continue
        name = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.I)
        value = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        if name:
            fields[name.group(1)] = value.group(1) if value else ""
    return fields


def _looks_successful(r, baseline_body: str) -> bool:
    body = (r.text or "").lower()
    location = (r.headers.get("Location") or "").lower()

    if r.status_code in (301, 302, 303, 307, 308) and location:
        if any(k in location for k in ("login", "signin", "error", "fail", "denied", "invalid")):
            return False
        return True

    if any(marker in body for marker in LOGIN_FAILURE_MARKERS):
        return False

    has_success = any(marker in body for marker in LOGIN_SUCCESS_MARKERS)
    if not has_success:
        return False

    # Avoid flagging a page that simply already contained the markers.
    if baseline_body:
        base_low = baseline_body.lower()
        new_markers = [m for m in LOGIN_SUCCESS_MARKERS if m in body and m not in base_low]
        if not new_markers and len(body) == len(base_low):
            return False
    return True
