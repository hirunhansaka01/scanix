"""Passive subdomain takeover fingerprints.

Looks for CNAMEs that point at providers where a deleted app can be re-claimed
by anyone. DNS-only by design: a matching CNAME is a warning, not proof, so the
finding stays at LOW confidence until an owner verifies the backing service.
"""
from __future__ import annotations

from core.context import Context
from core.opsec import dns_cnames
from core.report import Finding

NAME = "takeover"
DESCRIPTION = "Subdomain takeover fingerprints"

CANDIDATES = (
    "www", "mail", "api", "dev", "staging", "app", "cdn", "static", "blog",
    "shop", "admin", "portal", "vpn", "test", "beta", "docs", "support",
    "status", "m", "old", "demo", "uat", "qa", "assets", "media",
)

# suffix -> provider label. vercel.app is deliberately excluded: a CNAME to it
# is normal hosting for Vercel projects, not a dangling claim.
PROVIDERS = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "ghost.io": "Ghost",
    "myshopify.com": "Shopify",
    "wordpress.com": "WordPress.com",
    "tumblr.com": "Tumblr",
    "readme.io": "ReadMe",
    "statuspage.io": "Statuspage",
    "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk",
    "teamwork.com": "Teamwork",
    "unbounce.com": "Unbounce",
    "wpengine.com": "WP Engine",
    "pantheonsite.io": "Pantheon",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.azure.com": "Azure",
    "trafficmanager.net": "Azure Traffic Manager",
    "cloudfront.net": "CloudFront",
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 website",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "firebaseapp.com": "Firebase",
    "web.app": "Firebase",
    "appspot.com": "Google App Engine",
    "blogspot.com": "Blogger",
    "fastly.net": "Fastly",
    "fly.dev": "Fly.io",
    "onrender.com": "Render",
}


def run(ctx: Context) -> list[Finding]:
    domain = (ctx.domain or "").lower()
    if not domain:
        return [Finding(NAME, "Takeover check skipped", "INFO",
                        "No registrable domain available.", url=ctx.base)]

    names = _candidate_names(ctx, domain)
    findings: list[Finding] = []
    checked = 0
    matches = 0

    for name in names:
        chain = dns_cnames(ctx.client, name)
        if not chain:
            continue
        checked += 1
        provider = _provider(chain)
        if not provider:
            continue
        matches += 1
        findings.append(Finding(
            module=NAME,
            title=f"Subdomain points at takeover-prone service: {name}",
            severity="LOW",
            detail=f"CNAME chain ends at {chain[-1]} ({provider}). If the hosted app was deleted "
                   "and the provider still considers the name unclaimed, a third party can "
                   "register it and serve content on your origin.",
            evidence=f"{name} -> {' -> '.join(chain)}",
            remediation="Verify the backing service still exists; otherwise remove the DNS record. "
                        "Keep an inventory of every CNAME and the account that owns it.",
            url=f"https://{name}",
            confidence="possible",
            references=["https://owasp.org/www-community/attacks/Subdomain_takeover"],
        ))

    if not findings:
        findings.append(Finding(
            NAME, "No takeover-prone CNAMEs observed", "INFO",
            f"Checked {checked} hostname(s) with CNAME records; none pointed at a known "
            "claimable provider.",
            evidence=", ".join(names[:20]) + (" ..." if len(names) > 20 else ""),
            url=f"https://{domain}",
        ))
    return findings


# ----------------------------------------------------------------------
def _candidate_names(ctx: Context, domain: str) -> list[str]:
    names = set()
    for name in (ctx.shared.get("subdomains") or []):
        name = str(name).strip().lower().rstrip(".")
        if name.endswith("." + domain) and "*" not in name:
            names.add(name)
    for prefix in CANDIDATES:
        names.add(f"{prefix}.{domain}")
    names.add(domain)
    return sorted(names)[:300]


def _provider(chain: list[str]) -> str:
    for hop in reversed(chain):
        low = hop.lower().rstrip(".")
        for suffix, label in PROVIDERS.items():
            if low == suffix or low.endswith("." + suffix) or suffix in low:
                return label
    return ""
