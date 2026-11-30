"""Account and username enumeration across common platforms."""
from __future__ import annotations

import json
import re
import urllib.parse

from core.context import Context
from core.report import Finding

NAME = "enum"
DESCRIPTION = "Username/account enumeration (WordPress, author scans, sitemaps)"

WP_USERS = ["/wp-json/wp/v2/users?per_page=100", "/?rest_route=/wp/v2/users&per_page=100"]
WP_AUTHOR = ["/?author={}", "/?author={}", "/author/{}"]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    users: set[str] = set()

    # 1. WordPress REST API user listing
    for path in WP_USERS:
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code != 200:
            continue
        try:
            data = json.loads(r.text or "")
        except ValueError:
            continue
        if not isinstance(data, list):
            continue
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name = entry.get("slug") or entry.get("name")
            if name:
                users.add(str(name))
        if users:
            findings.append(Finding(
                module=NAME,
                title="WordPress user enumeration via REST API",
                severity="HIGH",
                detail="The REST API lists usernames to anonymous visitors.",
                evidence=", ".join(sorted(users)[:25]),
                remediation="Disable /wp/v2/users for anonymous users; block author archives if unused.",
                url=ctx.link(path),
            ))
            break

    # 2. Author ID scan
    if not users:
        author_hits = set()
        for i in range(1, 6):
            r = ctx.client.get(ctx.link(f"/?author={i}"))
            if r is None:
                continue
            location = r.headers.get("Location", "")
            m = re.search(r"/author/([A-Za-z0-9_.\-]+)", location or "")
            if m:
                author_hits.add(m.group(1))
            elif r.status_code == 200:
                m2 = re.search(r"/author/([A-Za-z0-9_.\-]+)", r.text or "")
                if m2:
                    author_hits.add(m2.group(1))
        if author_hits:
            users.update(author_hits)
            findings.append(Finding(
                module=NAME,
                title="WordPress author enumeration via numeric IDs",
                severity="HIGH",
                detail="Author archives reveal usernames by incrementing ?author=N.",
                evidence=", ".join(sorted(author_hits)),
                remediation="Disable author archives or force author slugs to not reveal logins.",
                url=ctx.link("/?author=1"),
            ))

    # 3. Emails harvested by the crawler become account-name candidates.
    emails = ctx.shared.get("emails") or []
    if emails:
        for email in emails[:30]:
            users.add(email.split("@")[0])
        findings.append(Finding(
            module=NAME,
            title="Account-name candidates from public emails",
            severity="LOW",
            detail="Local parts of published addresses are likely login names.",
            evidence=", ".join(sorted(users)[:25]),
            remediation="Avoid publishing personal addresses; use role-based aliases.",
            url=ctx.base,
        ))

    # 4. Sitemaps often leak author/account URLs.
    sitemap_users = _sitemap_users(ctx)
    if sitemap_users:
        users.update(sitemap_users)
        findings.append(Finding(
            module=NAME,
            title="Account names in sitemap",
            severity="LOW",
            detail="Sitemap entries expose author or profile routes.",
            evidence=", ".join(sorted(sitemap_users)[:25]),
            url=ctx.link("/sitemap.xml"),
        ))

    # 5. JSON-LD / meta author fields
    home = ctx.ensure_homepage()
    meta_authors = set(re.findall(r'"author"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"', home)) \
        or set(re.findall(r'<meta[^>]+name=["\']author["\'][^>]+content=["\']([^"\']+)', home, re.I))
    if meta_authors:
        users.update(meta_authors)
        findings.append(Finding(
            module=NAME,
            title="Author identity disclosed in page metadata",
            severity="INFO",
            detail="Structured data or meta tags expose author names.",
            evidence=", ".join(sorted(meta_authors)[:20]),
            url=ctx.base,
        ))

    ctx.shared["users"] = sorted(users)

    if not users:
        findings.append(Finding(NAME, "No accounts enumerated", "INFO",
                                "No public user listings, author archives or metadata leaked names.",
                                url=ctx.base))
    else:
        findings.append(Finding(
            module=NAME,
            title="Enumerated account candidates",
            severity="INFO",
            detail=f"{len(users)} candidate username(s) collected for authorized login testing.",
            evidence=", ".join(sorted(users)[:40]),
            url=ctx.base,
        ))
    return findings


def _sitemap_users(ctx: Context) -> set[str]:
    names: set[str] = set()
    for path in ("/sitemap.xml", "/sitemap_index.xml", "/author-sitemap.xml"):
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code != 200:
            continue
        text = r.text or ""
        if "<urlset" not in text and "<sitemapindex" not in text:
            continue
        for m in re.finditer(r"/author/([A-Za-z0-9_.\-]+)", text):
            names.add(m.group(1))
        for m in re.finditer(r"/users?/([A-Za-z0-9_.\-]+)", text):
            names.add(m.group(1))
    return names
