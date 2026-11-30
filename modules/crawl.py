"""Crawler: maps the site, finds forms, params, emails and endpoints."""
from __future__ import annotations

import re
import urllib.parse
from collections import deque

from core.context import Context
from core.report import Finding

NAME = "crawl"
DESCRIPTION = "Depth-limited crawl: links, forms, params, emails, JS endpoints"

MAX_PAGES = 120
MAX_DEPTH = 2

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']password[\"']", re.I)
LINK_RE = re.compile(r"(?:href|src|action)\s*=\s*[\"']([^\"'#]+)[\"']", re.I)
JS_ENDPOINT_RE = re.compile(r"[\"'](/[A-Za-z0-9_\-/]{3,}(?:/[A-Za-z0-9_\-{}.]+)*)[\"']")


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    start = ctx.base + "/"
    home = ctx.client.get(start)
    if home is None:
        return [Finding(NAME, "Crawl skipped", "INFO", "No homepage response.", url=start)]

    ctx.homepage = home.text or ""
    sitemap_urls = _sitemap_seeds(ctx)
    seen: set[str] = {start.rstrip("/")}
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    pages: dict[str, str] = {start: ctx.homepage}
    emails: set[str] = set()
    params: set[str] = set()
    forms: list[tuple[str, str]] = []  # every HTML form: (page_url, form_html)
    password_forms: list[tuple[str, str]] = []  # forms containing a password field
    endpoints: set[str] = set()

    # Seed real routes from sitemap.xml; SPAs rarely link them in raw HTML.
    for seed_url in sitemap_urls:
        parsed = urllib.parse.urlsplit(seed_url)
        if parsed.scheme not in ("http", "https") or parsed.hostname != ctx.host:
            continue
        clean = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, "")
        )
        key = clean.rstrip("/")
        if key not in seen:
            seen.add(key)
            queue.append((clean, 0))
        if len(queue) >= MAX_PAGES:
            break

    while queue and len(pages) < MAX_PAGES:
        url, depth = queue.popleft()
        html = pages.get(url)
        if html is None:
            r = ctx.client.get(url)
            if r is None or r.status_code != 200 or "html" not in (r.headers.get("content-type") or "").lower():
                continue
            html = r.text or ""
            pages[url] = html

        emails.update(EMAIL_RE.findall(html))

        for match in FORM_RE.finditer(html):
            form_html = match.group(0)
            if len(forms) < 300:
                forms.append((url, form_html))
            if PASSWORD_RE.search(form_html):
                password_forms.append((url, form_html))

        for href in LINK_RE.findall(html):
            absolute = urllib.parse.urljoin(url, href)
            parsed = urllib.parse.urlsplit(absolute)
            if parsed.scheme not in ("http", "https"):
                continue
            if parsed.hostname != ctx.host:
                continue
            clean = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
            for name, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                params.add(name)
            key = clean.rstrip("/")
            if key not in seen and depth + 1 <= MAX_DEPTH:
                seen.add(key)
                if len(pages) + len(queue) < MAX_PAGES * 2:
                    queue.append((clean, depth + 1))

        for endpoint in JS_ENDPOINT_RE.findall(html):
            if any(tok in endpoint.lower() for tok in ("api", "admin", "auth", "user", "login", "internal")):
                endpoints.add(endpoint)

    # Harvest emails and forms into shared state for other modules.
    ctx.shared["crawled"] = sorted(seen)
    ctx.shared["params"] = sorted(params)
    ctx.shared["emails"] = sorted(emails)
    ctx.shared["forms"] = forms
    ctx.shared["password_forms"] = password_forms

    if emails:
        findings.append(Finding(
            module=NAME,
            title="Email addresses exposed in page content",
            severity="LOW",
            detail="Addresses are account-name candidates for login testing and phishing.",
            evidence=", ".join(sorted(emails)[:15]),
            remediation="Obfuscate or remove address lists; use contact forms instead.",
            url=start,
        ))

    if params:
        findings.append(Finding(
            module=NAME,
            title="URL parameters discovered",
            severity="INFO",
            detail="Parameters expand the injection test surface.",
            evidence=", ".join(sorted(params)[:30]),
            url=start,
        ))

    if endpoints:
        findings.append(Finding(
            module=NAME,
            title="Internal endpoints referenced in pages",
            severity="INFO",
            detail="Front-end references reveal API and admin routes.",
            evidence=", ".join(sorted(endpoints)[:20]),
            url=start,
        ))

    if sitemap_urls:
        findings.append(Finding(
            module=NAME,
            title="Sitemap routes seeded into the crawl",
            severity="INFO",
            detail=f"{len(sitemap_urls)} URL(s) taken from sitemap.xml to reach SPA routes.",
            evidence=", ".join(sitemap_urls[:10]),
            url=ctx.link("/sitemap.xml"),
        ))

    for page_url, form_html in password_forms[:10]:
        action = _form_action(form_html) or page_url
        findings.append(Finding(
            module=NAME,
            title="Login form discovered during crawl",
            severity="HIGH",
            detail="A password field was found on a crawled page.",
            evidence=f"{page_url} -> {action}",
            remediation="Protect with MFA, rate limiting and monitoring; keep admin areas off predictable paths.",
            url=page_url,
        ))

    findings.append(Finding(
        module=NAME,
        title="Crawl summary",
        severity="INFO",
        detail=f"{len(pages)} pages fetched, {len(seen)} links mapped, "
               f"{len(forms)} form(s) ({len(password_forms)} password), "
               f"{len(emails)} email(s), {len(params)} param(s).",
        url=start,
    ))
    return findings


def _form_action(form_html: str) -> str:
    m = re.search(r"action\s*=\s*[\"']([^\"']*)", form_html, re.I)
    return m.group(1)[:200] if m else ""


def _sitemap_seeds(ctx: Context) -> list[str]:
    """Collect <loc> URLs from sitemap.xml, including robots.txt declarations."""
    seeds = ["/sitemap.xml"]
    robots = ctx.client.get(ctx.link("/robots.txt"))
    if robots is not None and robots.status_code == 200:
        for m in re.finditer(r"(?im)^\s*Sitemap:\s*(\S+)", robots.text or ""):
            seeds.append(m.group(1))

    urls: list[str] = []
    for seed in dict.fromkeys(seeds):
        target = seed if seed.lower().startswith(("http://", "https://")) else ctx.link(seed)
        r = ctx.client.get(target)
        if r is None or r.status_code != 200:
            continue
        body = r.text or ""
        if "<urlset" not in body and "<sitemapindex" not in body:
            continue
        urls.extend(re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.I))
    return list(dict.fromkeys(urls))
