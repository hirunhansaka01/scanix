"""
Credential testing against discovered login forms.

Disabled unless --brute-login is passed. Uses wordlists, stops on lockout,
and reports every valid pair it finds.
"""
from __future__ import annotations

import time
import urllib.parse

from core import wordlists
from core.context import Context
from core.report import Finding
from modules.login import (
    _hidden_fields,
    _looks_successful,
    _password_field,
    _pick_password_form,
    _username_field,
)

NAME = "spray"
DESCRIPTION = "Login credential testing with lockout detection"

LOCKOUT_MARKERS = [
    "too many attempts", "too many failed", "account locked", "account has been locked",
    "temporarily locked", "temporarily blocked", "try again later", "rate limit",
    "rate-limit", "captcha", "security check", "unusual activity", "locked out",
]


def run(ctx: Context) -> list[Finding]:
    args = ctx.args
    if not args or not getattr(args, "brute_login", False):
        return [Finding(NAME, "Credential testing disabled", "INFO",
                        "Pass --brute-login to test discovered login forms with wordlists.",
                        url=ctx.base)]

    findings: list[Finding] = []
    forms = _login_forms(ctx)
    if not forms:
        return [Finding(NAME, "No login form for credential testing", "INFO",
                        "No password form discovered on the target.", url=ctx.base)]

    usernames = _candidate_users(ctx)
    passwords = wordlists.resolve_passwords(args)
    budget = int(getattr(args, "max_attempts", 300) or 300)
    budget = max(1, min(budget, 5000))

    findings.append(Finding(
        module=NAME,
        title="Credential testing started",
        severity="INFO",
        detail=f"{len(usernames)} username(s) x {len(passwords)} password(s), capped at {budget} attempts.",
        url=forms[0][0],
    ))

    attempts = 0
    valid: list[tuple[str, str, str, str]] = []
    locked_out = False

    for page_url, action, form in forms[:3]:
        user_field = _username_field(form)
        pass_field = _password_field(form)
        if not user_field or not pass_field:
            continue
        method = form.get("method") if form.get("method") in ("get", "post") else "post"

        for username in usernames:
            for password in passwords:
                if attempts >= budget:
                    break
                attempts += 1
                time.sleep(max(0.35, float(getattr(args, "delay", 0.05) or 0.05)))
                fresh = ctx.client.get(page_url)
                if fresh is None:
                    continue
                fields = _hidden_fields(fresh.text or "")
                fields[user_field] = username
                fields[pass_field] = password
                if method == "post":
                    r = ctx.client.post(action, data=fields,
                                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                                 "Referer": page_url})
                else:
                    sep = "&" if "?" in action else "?"
                    r = ctx.client.get(action + sep + urllib.parse.urlencode(fields),
                                       headers={"Referer": page_url})
                if r is None:
                    continue

                if _looks_successful(r, fresh.text or ""):
                    valid.append((username, password, page_url, action))
                    findings.append(Finding(
                        module=NAME,
                        title=f"VALID CREDENTIALS: {username}:{password}",
                        severity="CRITICAL",
                        detail="A working login was found. Treat the account as compromised.",
                        evidence=f"{method.upper()} {action} -> HTTP {r.status_code}, {len(r.content)} bytes",
                        remediation="Rotate the password, enable MFA, and review access logs for abuse.",
                        url=page_url,
                    ))
                    if len(valid) >= 3:
                        break

                body = (r.text or "").lower()
                if any(marker in body for marker in LOCKOUT_MARKERS):
                    locked_out = True
                    findings.append(Finding(
                        module=NAME,
                        title="Lockout / rate limiting triggered",
                        severity="MEDIUM",
                        detail="The application started blocking attempts. Testing stopped to avoid denying access to real users.",
                        evidence=f"Stopped after {attempts} attempt(s).",
                        remediation="Keep lockouts and rate limits enabled - they are working.",
                        url=page_url,
                    ))
                    break
            if attempts >= budget or locked_out or len(valid) >= 3:
                break
        if attempts >= budget or locked_out or len(valid) >= 3:
            break

    if not valid and not locked_out:
        findings.append(Finding(
            module=NAME,
            title="No valid credentials found",
            severity="INFO",
            detail=f"{attempts} attempt(s) made with the configured lists.",
            remediation="Enforce MFA everywhere, monitor failed logins, and use unique passwords.",
            url=forms[0][0],
        ))
    return findings


def _login_forms(ctx: Context) -> list[tuple[str, str, dict]]:
    out: list[tuple[str, str, dict]] = []
    seen: set[str] = set()

    for page_url, action in (ctx.shared.get("admin_pages") or []):
        r = ctx.client.get(page_url)
        if r is None:
            continue
        form = _pick_password_form(r.text or "")
        if not form:
            continue
        absolute_action = urllib.parse.urljoin(page_url, action or form.get("action") or page_url)
        key = (page_url, absolute_action)
        if key in seen:
            continue
        seen.add(key)
        out.append((page_url, absolute_action, form))

    if out:
        return out

    for page_url, form_html in (ctx.shared.get("forms") or [])[:10]:
        form = _pick_password_form(form_html)
        if not form:
            continue
        action = urllib.parse.urljoin(page_url, form.get("action") or page_url)
        key = (page_url, action)
        if key in seen:
            continue
        seen.add(key)
        out.append((page_url, action, form))
    return out


def _candidate_users(ctx: Context) -> list[str]:
    args = ctx.args
    users = list(wordlists.resolve_usernames(args))
    for name in (ctx.shared.get("users") or []):
        users.append(name)
    for email in (ctx.shared.get("emails") or []):
        users.append(email.split("@")[0])
    # Keep order stable and unique.
    seen: set[str] = set()
    out: list[str] = []
    for user in users:
        if user and user not in seen:
            seen.add(user)
            out.append(user)
    return out[:50]
