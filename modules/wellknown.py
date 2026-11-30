"""Well-known endpoints and machine-readable policy files."""
from __future__ import annotations

import json
import re
import urllib.parse

from core.context import Context
from core.report import Finding

NAME = "wellknown"
DESCRIPTION = "security.txt, OpenAPI, GraphQL, robots, sitemap, crossdomain"

OPENAPI_PATHS = (
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json",
    "/api-docs", "/v3/api-docs", "/api/openapi.json",
)
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
SENSITIVE_ROBOTS = (
    "admin", "backup", "private", "config", "internal", "secret", "db",
    "database", "test", "staging", "old", "upload", "api", ".git", ".env",
    "dashboard", "portal", "dev",
)


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for check in (
        _robots, _sitemap, _security_txt, _openapi, _graphql,
        _crossdomain, _misc_wellknown,
    ):
        try:
            findings.extend(check(ctx))
        except Exception as exc:  # a broken endpoint must not kill the module
            findings.append(Finding(
                NAME, f"{check.__name__.lstrip('_')} check failed", "INFO",
                f"{type(exc).__name__}: {exc}", url=ctx.base, confidence="possible",
            ))
    return findings


# ----------------------------------------------------------------------
def _fetch(ctx: Context, path: str, method: str = "GET", **kwargs):
    url = ctx.link(path)
    r = ctx.client.request(method, url, **kwargs)
    if r is not None and r.status_code in (301, 302, 303, 307, 308):
        location = r.headers.get("Location")
        if location:
            target = urllib.parse.urljoin(url, location)
            if urllib.parse.urlsplit(target).hostname == ctx.host:
                r = ctx.client.request(method, target, **kwargs)
    return r


def _json(resp):
    try:
        data = resp.json()
    except ValueError:
        return None
    return data if isinstance(data, (dict, list)) else None


def _robots(ctx: Context) -> list[Finding]:
    r = _fetch(ctx, "/robots.txt")
    if r is None or r.status_code != 200:
        return []
    body = (r.text or "")[:200_000]
    if "user-agent" not in body.lower():
        return []

    disallowed = []
    for line in body.splitlines():
        line = line.strip()
        if line.lower().startswith("disallow:"):
            path = line.split(":", 1)[1].strip()
            if path and path != "/":
                disallowed.append(path)

    sensitive = sorted({
        path for path in disallowed
        if any(token in path.lower() for token in SENSITIVE_ROBOTS)
    })
    if not disallowed:
        return []
    if sensitive:
        return [Finding(
            NAME, "robots.txt advertises sensitive paths", "INFO",
            f"{len(disallowed)} disallowed path(s) are public hints, and {len(sensitive)} of "
            "them look sensitive. Attackers check these first, so secrecy must come from "
            "authentication, not robots.txt.",
            evidence="\n".join(sensitive[:25]),
            remediation="Remove sensitive paths from robots.txt and enforce access control.",
            url=ctx.link("/robots.txt"),
        )]
    return [Finding(
        NAME, "robots.txt crawl rules enumerated", "INFO",
        f"{len(disallowed)} disallowed path(s) published.",
        evidence=", ".join(disallowed[:20]),
        url=ctx.link("/robots.txt"),
    )]


def _sitemap(ctx: Context) -> list[Finding]:
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        r = _fetch(ctx, path)
        if r is None or r.status_code != 200:
            continue
        body = (r.text or "")[:2_000_000]
        if "<urlset" not in body.lower() and "<sitemapindex" not in body.lower():
            continue
        count = len(re.findall(r"<loc>\s*([^<\s]+)", body, re.I))
        return [Finding(
            NAME, "XML sitemap published", "INFO",
            f"{count} URL(s) listed. Sitemaps map the application's public surface and speed "
            "up route discovery.",
            evidence=ctx.link(path),
            remediation="Keep staging and internal routes out of the public sitemap.",
            url=ctx.link(path),
        )]
    return []


def _security_txt(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    resp = None
    used_path = ""
    for path in ("/.well-known/security.txt", "/security.txt"):
        r = _fetch(ctx, path)
        if r is not None and r.status_code == 200 and "contact:" in (r.text or "").lower():
            resp = r
            used_path = path
            break

    if resp is None:
        return [Finding(
            NAME, "No security.txt published", "INFO",
            "There is no machine-readable security contact at /.well-known/security.txt, so "
            "researchers have no guaranteed way to report a vulnerability.",
            evidence="checked /.well-known/security.txt and /security.txt",
            remediation="Publish an RFC 9116 security.txt with Contact, Expires and Policy.",
            url=ctx.link("/.well-known/security.txt"),
            references=["https://www.rfc-editor.org/rfc/rfc9116"],
        )]

    body = (resp.text or "")[:100_000]
    fields = {}
    for line in body.splitlines():
        if ":" in line and not line.strip().startswith("#"):
            key, value = line.split(":", 1)
            fields.setdefault(key.strip().lower(), value.strip())

    contact = fields.get("contact", "")
    expires = fields.get("expires", "")
    findings.append(Finding(
        NAME, "security.txt published", "INFO",
        f"Contact: {contact or 'not set'}" + (f" | Expires: {expires}" if expires else ""),
        evidence=used_path,
        url=ctx.link(used_path),
    ))

    if expires:
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", expires)
        if m:
            from datetime import date
            try:
                exp = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                if exp < date.today():
                    findings.append(Finding(
                        NAME, "security.txt has expired", "LOW",
                        f"The Expires date ({expires}) is in the past, so the file is technically "
                        "stale for researchers and tooling.",
                        evidence=body[:400],
                        remediation="Refresh Expires and re-sign if the file is PGP-signed.",
                        url=ctx.link(used_path),
                    ))
            except ValueError:
                pass
    else:
        findings.append(Finding(
            NAME, "security.txt has no Expires field", "INFO",
            "RFC 9116 expects an Expires field so consumers know when the file is stale.",
            evidence=body[:400],
            remediation="Add Expires: YYYY-MM-DD and update it at least yearly.",
            url=ctx.link(used_path),
        ))
    return findings


def _openapi(ctx: Context) -> list[Finding]:
    for path in OPENAPI_PATHS:
        r = _fetch(ctx, path)
        if r is None or r.status_code != 200:
            continue
        ctype = (r.headers.get("Content-Type") or "").lower()
        data = _json(r)
        if isinstance(data, dict) and any(k in data for k in ("openapi", "swagger", "paths")):
            version = data.get("openapi") or data.get("swagger") or "unknown"
            paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
            schemes = data.get("components", {}).get("securitySchemes", {}) if isinstance(
                data.get("components"), dict) else {}
            detail = (f"API schema version {version} exposes {len(paths)} documented path(s) "
                      f"and {len(schemes)} security scheme(s).")
            if any(k in data for k in ("servers", "host", "basePath")):
                detail += " Server/base URLs are included."
            return [Finding(
                NAME, "OpenAPI schema publicly exposed", "MEDIUM",
                detail + " Schemas reveal parameter names, auth flows and sometimes internal hosts.",
                evidence=path,
                remediation="Require authentication for the schema, or publish a trimmed spec.",
                url=ctx.link(path),
                references=["https://spec.openapis.org/oas/latest.html"],
            )]
        body = (r.text or "")[:20_000].lower()
        if "swagger-ui" in body or "redoc" in body:
            return [Finding(
                NAME, "Interactive API documentation exposed", "LOW",
                "A Swagger/Redoc UI is reachable without authentication. Even without the raw "
                "schema it advertises every endpoint and parameter.",
                evidence=path,
                remediation="Put API docs behind SSO or restrict them to internal networks.",
                url=ctx.link(path),
            )]
    return []


def _graphql(ctx: Context) -> list[Finding]:
    query = {"query": "query ScanixProbe { __schema { queryType { name } types { name kind } } }"}
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    for path in GRAPHQL_PATHS:
        r = _fetch(ctx, path, method="POST", json=query, headers=headers)
        if r is None or r.status_code != 200:
            continue
        data = _json(r)
        if not isinstance(data, dict):
            continue
        schema = (data.get("data") or {}).get("__schema") if isinstance(data.get("data"), dict) else None
        if isinstance(schema, dict):
            types = schema.get("types") if isinstance(schema.get("types"), list) else []
            return [Finding(
                NAME, "GraphQL introspection enabled", "MEDIUM",
                f"Unauthenticated introspection returned {len(types)} schema types. Attackers "
                "can enumerate every query, mutation and field without guessing.",
                evidence=path,
                remediation="Disable introspection in production or require authentication.",
                url=ctx.link(path),
                references=["https://graphql.org/learn/introspection/"],
            )]
        errors = data.get("errors")
        if errors and "introspection" in json.dumps(errors).lower():
            return [Finding(
                NAME, "GraphQL endpoint present with introspection disabled", "INFO",
                "The endpoint exists and refused introspection, which is the safer configuration.",
                evidence=path,
                url=ctx.link(path),
            )]
    return []


def _crossdomain(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    r = _fetch(ctx, "/crossdomain.xml")
    if r is not None and r.status_code == 200:
        body = (r.text or "")[:100_000]
        if re.search(r'allow-access-from[^>]*domain\s*=\s*["\']\*["\']', body, re.I):
            findings.append(Finding(
                NAME, "Permissive crossdomain.xml", "HIGH",
                "Adobe cross-domain policy allows any origin to read responses from this host. "
                "Legacy Flash/PDF clients will honour it.",
                evidence=body[:500],
                remediation="Restrict allow-access-from to specific trusted domains, or remove the file.",
                url=ctx.link("/crossdomain.xml"),
            ))
        else:
            findings.append(Finding(
                NAME, "crossdomain.xml present", "INFO",
                "A cross-domain policy exists but is not a blanket wildcard.",
                evidence=body[:300],
                url=ctx.link("/crossdomain.xml"),
            ))

    r = _fetch(ctx, "/clientaccesspolicy.xml")
    if r is not None and r.status_code == 200:
        body = (r.text or "")[:100_000]
        if re.search(r'allow-from[^>]*uri\s*=\s*["\']\*["\']', body, re.I):
            findings.append(Finding(
                NAME, "Permissive clientaccesspolicy.xml", "HIGH",
                "Silverlight access policy allows every origin to call this service.",
                evidence=body[:500],
                remediation="Restrict allow-from URIs or remove the policy file.",
                url=ctx.link("/clientaccesspolicy.xml"),
            ))
    return findings


def _misc_wellknown(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []

    r = _fetch(ctx, "/.well-known/change-password")
    if r is not None and r.status_code in (200, 302):
        findings.append(Finding(
            NAME, "Change-password discovery endpoint present", "INFO",
            "Browsers can send users straight to the password-change flow.",
            evidence=f"HTTP {r.status_code}",
            url=ctx.link("/.well-known/change-password"),
        ))

    r = _fetch(ctx, "/.well-known/openid-configuration")
    if r is not None and r.status_code == 200:
        data = _json(r)
        if isinstance(data, dict) and data.get("issuer"):
            findings.append(Finding(
                NAME, "OpenID Connect discovery document exposed", "INFO",
                f"Issuer: {data.get('issuer')}",
                evidence=json.dumps({k: data.get(k) for k in
                                     ("issuer", "authorization_endpoint", "token_endpoint")
                                     if data.get(k)})[:500],
                url=ctx.link("/.well-known/openid-configuration"),
            ))
    return findings
