"""Technology, CMS and WAF fingerprinting."""
from __future__ import annotations

import re

from core.context import Context
from core.report import Finding

NAME = "fingerprint"
DESCRIPTION = "Server, framework, CMS and WAF fingerprinting"

SERVER_SIGNATURES = {
    "nginx": "Nginx",
    "apache": "Apache",
    "iis": "Microsoft IIS",
    "cloudflare": "Cloudflare",
    "openresty": "OpenResty",
    "litespeed": "LiteSpeed",
    "caddy": "Caddy",
    "gunicorn": "Gunicorn",
    "werkzeug": "Werkzeug (Flask)",
    "kestrel": "ASP.NET Kestrel",
}

TECH_SIGNATURES = {
    "wordpress": ("WordPress", "CMS"),
    "wp-content": ("WordPress", "CMS"),
    "drupal": ("Drupal", "CMS"),
    "joomla": ("Joomla", "CMS"),
    "shopify": ("Shopify", "E-commerce"),
    "magento": ("Magento", "E-commerce"),
    "woocommerce": ("WooCommerce", "E-commerce"),
    "react": ("React", "JavaScript"),
    "reactdom": ("React", "JavaScript"),
    "__next_data__": ("Next.js", "JavaScript"),
    "vue.js": ("Vue.js", "JavaScript"),
    "angular": ("Angular", "JavaScript"),
    "svelte": ("Svelte", "JavaScript"),
    "jquery": ("jQuery", "JavaScript"),
    "bootstrap": ("Bootstrap", "CSS"),
    "laravel": ("Laravel", "Backend"),
    "django": ("Django", "Backend"),
    "rails": ("Ruby on Rails", "Backend"),
    "csrfmiddlewaretoken": ("Django", "Backend"),
    "phpmyadmin": ("phpMyAdmin", "Tooling"),
    "grafana": ("Grafana", "Tooling"),
    "jenkins": ("Jenkins", "Tooling"),
    "gitlab": ("GitLab", "Tooling"),
    "jira": ("Jira", "Tooling"),
    "tomcat": ("Apache Tomcat", "Server"),
    "express": ("Express.js", "Backend"),
}

WAF_SIGNATURES = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "imperva": "Imperva Incapsula",
    "incap_ses": "Imperva Incapsula",
    "sucuri": "Sucuri",
    "f5": "F5 BIG-IP",
    "bigip": "F5 BIG-IP",
    "barracuda": "Barracuda",
    "awsalb": "AWS ALB",
    "awselb": "AWS ELB",
    "fastly": "Fastly",
    "azure": "Azure Front Door",
}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    r = ctx.client.get(ctx.base + "/")
    if r is None:
        findings.append(Finding(
            module=NAME,
            title="Target unreachable",
            severity="INFO",
            detail="No HTTP response received from the target root URL.",
            url=ctx.base + "/",
        ))
        return findings

    ctx.homepage = r.text or ""
    headers_lower = {k.lower(): v for k, v in r.headers.items()}
    server = headers_lower.get("server", "")
    powered = headers_lower.get("x-powered-by", "")
    generator = ""
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text or "", re.I)
    if m:
        generator = m.group(1)

    detected: list[str] = []
    for sig, label in SERVER_SIGNATURES.items():
        if sig in server.lower() or sig in powered.lower():
            detected.append(label)
    if generator:
        detected.append(generator)

    body_lower = (r.text or "").lower()
    for sig, (label, category) in TECH_SIGNATURES.items():
        if sig in body_lower:
            detected.append(label)

    detected = sorted(set(detected))
    if detected:
        findings.append(Finding(
            module=NAME,
            title="Technology stack disclosed",
            severity="INFO",
            detail="Detected: " + ", ".join(detected),
            evidence=" | ".join(filter(None, [
                f"Server: {server}" if server else "",
                f"X-Powered-By: {powered}" if powered else "",
                f"Generator: {generator}" if generator else "",
            ])),
            remediation="Remove version banners (ServerTokens Prod, expose_php Off) where possible.",
            url=ctx.base + "/",
        ))

    # Version disclosure is a real fingerprinting aid.
    version_leaks = []
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers_lower.get(header, "")
        if re.search(r"\d+\.\d+", value):
            version_leaks.append(f"{header}: {value}")
    if version_leaks:
        findings.append(Finding(
            module=NAME,
            title="Software version numbers exposed",
            severity="LOW",
            detail="Version strings help attackers match known CVEs to the stack.",
            evidence="; ".join(version_leaks),
            remediation="Suppress version numbers in server/framework banners.",
            url=ctx.base + "/",
        ))

    waf = None
    haystack = " ".join(f"{k}:{v}" for k, v in headers_lower.items()).lower() + " " + body_lower[:4000]
    for sig, label in WAF_SIGNATURES.items():
        if sig in haystack:
            waf = label
            break
    if waf:
        findings.append(Finding(
            module=NAME,
            title="WAF / CDN detected",
            severity="INFO",
            detail=f"Edge protection appears to be {waf}.",
            remediation="Keep WAF rules current and test them against real payloads.",
            url=ctx.base + "/",
        ))

    # Interesting exposed headers
    for header in ("x-debug-token", "x-debug-token-link", "x-aspnetmvc-version",
                   "x-runtime", "x-request-id", "x-backend-server"):
        if header in headers_lower:
            findings.append(Finding(
                module=NAME,
                title=f"Debug/infra header exposed ({header})",
                severity="LOW",
                detail="Internal implementation detail leaked via response header.",
                evidence=f"{header}: {headers_lower[header]}",
                remediation="Strip internal headers at the reverse proxy.",
                url=ctx.base + "/",
            ))

    return findings
