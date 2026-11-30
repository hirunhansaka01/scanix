"""Cross-site request forgery (CSRF) token coverage for discovered forms.

The check is deliberately conservative: it inspects the HTML that the crawler
already fetched, looks for a recognisable anti-CSRF field, and marks anything
else as a *possible* gap. Modern applications often validate a custom header,
Origin/Referer or a double-submit cookie in JavaScript, so the report says to
confirm server-side behaviour before treating a form as vulnerable.
"""
from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser

from core.context import Context
from core.report import Finding

NAME = "csrf"
DESCRIPTION = "POST form anti-CSRF token coverage"

TOKEN_NAME_RE = re.compile(
    r"(csrf|xsrf|anti[-_]?forgery|requestverification|authenticity|"
    r"__requestverificationtoken|_token|token|nonce)",
    re.I,
)
SENSITIVE_RE = re.compile(
    r"(delete|remove|update|edit|create|add|save|password|transfer|payment|"
    r"order|checkout|admin|role|permission|settings|upload|profile|account)",
    re.I,
)
MAX_FORMS = 80


class _FormParser(HTMLParser):
    """Small form parser; no network access and no script execution."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {str(k).lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "form":
            self._current = {
                "action": attrs.get("action", ""),
                "method": (attrs.get("method") or "get").strip().lower(),
                "fields": [],
            }
            self.forms.append(self._current)
            return
        if self._current is None:
            return
        if tag in ("input", "button", "textarea", "select"):
            name = attrs.get("name", "")
            ident = attrs.get("id", "")
            if name or ident:
                self._current["fields"].append({
                    "name": name,
                    "id": ident,
                    "type": (attrs.get("type") or tag).lower(),
                })

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._current = None


def run(ctx: Context) -> list[Finding]:
    forms = _discovered_forms(ctx)
    if not forms:
        return [Finding(
            NAME, "CSRF form audit skipped", "INFO",
            "No HTML forms were found in the crawled pages.",
            url=ctx.base,
        )]

    post_forms = [form for form in forms if form["method"] == "post"]
    if not post_forms:
        return [Finding(
            NAME, "No POST forms to audit", "INFO",
            f"{len(forms)} form(s) found; all use GET, so there is no form-body CSRF target.",
            url=ctx.base,
        )]

    findings: list[Finding] = []
    protected = 0
    skipped = 0
    seen: set[tuple[str, str, str]] = set()

    for form in post_forms[:MAX_FORMS]:
        page_url = form["page"]
        action = form["action"]
        target = urllib.parse.urljoin(page_url, action or page_url)
        if urllib.parse.urlsplit(target).hostname != ctx.host:
            skipped += 1
            continue

        names = [field["name"] or field["id"] for field in form["fields"]]
        joined = " ".join(names)
        if TOKEN_NAME_RE.search(joined):
            protected += 1
            continue

        has_password = any(field["type"] == "password" for field in form["fields"])
        sensitive = bool(SENSITIVE_RE.search(joined + " " + action))
        if not has_password and not sensitive:
            # Search, newsletter and other read-only forms are not useful CSRF
            # targets. Stay quiet instead of inflating the report.
            skipped += 1
            continue

        title = (
            "Login form has no visible anti-CSRF token"
            if has_password
            else "State-changing POST form has no visible anti-CSRF token"
        )
        key = (page_url, target, title)
        if key in seen:
            continue
        seen.add(key)

        findings.append(Finding(
            module=NAME,
            title=title,
            severity="LOW" if has_password else "MEDIUM",
            detail=(
                "No hidden CSRF/XSRF/anti-forgery field was found in the form HTML. "
                "The application may still validate a custom header, Origin/Referer or a "
                "double-submit cookie in JavaScript, so confirm server-side behaviour before "
                "treating this as a vulnerability."
            ),
            evidence=(
                f"POST {target}\n"
                f"page: {page_url}\n"
                f"fields: {', '.join(names[:15]) or '(none)'}"
            ),
            remediation=(
                "Use a synchronizer token or double-submit cookie for state-changing forms, "
                "validate Origin/Referer, and keep session cookies SameSite=Lax or Strict."
            ),
            url=page_url,
            confidence="possible",
            references=[
                "https://owasp.org/www-community/attacks/csrf",
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            ],
        ))

    if protected:
        findings.append(Finding(
            NAME, "POST forms include anti-CSRF fields", "INFO",
            f"{protected} POST form(s) contained a recognisable CSRF/anti-forgery field.",
            url=ctx.base,
        ))
    if skipped and not findings:
        findings.append(Finding(
            NAME, "CSRF form audit completed", "INFO",
            f"{skipped} POST form(s) were read-only or outside the target host.",
            url=ctx.base,
        ))
    return findings


def _discovered_forms(ctx: Context) -> list[dict]:
    """Use crawl/admin-finder output when available; otherwise fetch the homepage."""
    sources = list(ctx.shared.get("forms") or [])
    sources.extend(ctx.shared.get("admin_forms") or [])
    if sources:
        forms: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for page_url, form_html in sources:
            key = (page_url, form_html)
            if key in seen:
                continue
            seen.add(key)
            forms.extend(_parse(page_url, form_html))
            if len(forms) >= MAX_FORMS:
                break
        return forms

    homepage = ctx.ensure_homepage()
    if homepage:
        return _parse(ctx.base + "/", homepage)
    return []


def _parse(page_url: str, html: str) -> list[dict]:
    parser = _FormParser()
    try:
        parser.feed(html or "")
    except Exception:
        return []
    for form in parser.forms:
        form["page"] = page_url
    return parser.forms


__all__ = ["NAME", "DESCRIPTION", "run"]
