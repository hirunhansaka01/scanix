"""Module catalogue and pacing profiles shared by the CLI and the UI."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    description: str
    category: str = "General"
    aggressive: bool = False
    default: bool = True


MODULE_SPECS: tuple[ModuleSpec, ...] = (
    ModuleSpec("fingerprint", "Technology, CDN and WAF fingerprint", "Recon"),
    ModuleSpec("headers", "Security headers, CSP, cookies", "Web hardening"),
    ModuleSpec("dnsmail", "SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA and mail posture", "DNS & mail"),
    ModuleSpec("tls", "Certificate and protocol audit", "Transport"),
    ModuleSpec("ports", "Common TCP port scan", "Network"),
    ModuleSpec("subdomains", "Certificate transparency subdomains", "Recon"),
    ModuleSpec("subbrute", "DNS subdomain brute force", "Recon"),
    ModuleSpec("wayback", "Wayback Machine URL mining", "Recon"),
    ModuleSpec("crawl", "Depth-limited crawl: links, forms, emails", "Recon"),
    ModuleSpec("enum", "Username/account enumeration", "Recon"),
    ModuleSpec("adminfind", "Admin panel discovery", "Exposure"),
    ModuleSpec("csrf", "POST form anti-CSRF token coverage", "Web hardening"),
    ModuleSpec("brute", "Content discovery: dirs, files, backups", "Exposure"),
    ModuleSpec("paths", "Sensitive path discovery", "Exposure"),
    ModuleSpec("disclosure", "Sensitive file content validation", "Exposure"),
    ModuleSpec("creds", "Leaked credentials in config and dumps", "Exposure"),
    ModuleSpec("xss", "Reflected XSS indicators", "Injection"),
    ModuleSpec("sqli", "Error-based SQLi indicators", "Injection"),
    ModuleSpec("redirect", "Open redirect probes", "Injection"),
    ModuleSpec("lfi", "Path traversal indicators", "Injection"),
    ModuleSpec("jsscan", "Client-side secrets, endpoints and source maps", "Client-side"),
    ModuleSpec("privacy", "Trackers, consent, session replay and third-party data flows", "Privacy"),
    ModuleSpec("cloud", "Firebase/Supabase config, service keys and public storage references", "Cloud & data"),
    ModuleSpec("frontend", "Outdated jQuery, Bootstrap, Lodash, Vue, AngularJS and Moment.js", "Client-side"),
    ModuleSpec("wellknown", "security.txt, OpenAPI, GraphQL, robots, crossdomain", "Exposure"),
    ModuleSpec("cookieaudit", "Cookie prefixes, lifetime and scope", "Web hardening"),
    ModuleSpec("mixedcontent", "Mixed content, SRI, third-party scripts", "Client-side"),
    ModuleSpec("browser", "Sensitive-page cache policy, COOP, CORP and COEP", "Web hardening"),
    ModuleSpec("takeover", "Subdomain takeover fingerprints", "DNS & mail"),
    ModuleSpec("login", "Admin login discovery and defaults", "Auth"),
    ModuleSpec(
        "spray",
        "Credential testing with lockout detection (opt-in)",
        "Auth",
        aggressive=True,
    ),
    ModuleSpec("cors", "CORS policy audit", "Web hardening"),
    ModuleSpec("methods", "HTTP method exposure", "Web hardening"),
    ModuleSpec(
        "external",
        "External toolchain wrappers (nmap/nuclei/sqlmap)",
        "Integrations",
        aggressive=True,
        default=True,
    ),
)

MODULES: list[tuple[str, str]] = [(m.name, m.description) for m in MODULE_SPECS]

QUICK_MODULES: list[str] = [
    "fingerprint", "headers", "dnsmail", "tls", "crawl", "csrf", "jsscan",
    "privacy", "cloud", "frontend", "wellknown", "cookieaudit", "mixedcontent",
    "cors", "methods",
]

DEFAULT_MODULES: list[str] = [m.name for m in MODULE_SPECS if m.default]

PROFILES: dict[str, dict] = {
    "fast":   {"rps": 25.0, "jitter": 0.0,  "retries": 1, "label": "fast"},
    "normal": {"rps": 10.0, "jitter": 0.05, "retries": 2, "label": "normal"},
    "polite": {"rps": 3.0,  "jitter": 0.30, "retries": 2, "label": "polite"},
    "stealth": {"rps": 1.0, "jitter": 0.90, "retries": 1, "label": "stealth"},
}

_BY_NAME = {m.name: m for m in MODULE_SPECS}


def get_spec(name: str) -> ModuleSpec | None:
    return _BY_NAME.get(name)


def known_modules() -> set[str]:
    return set(_BY_NAME)


def resolve_modules(
    requested: list[str] | None = None,
    quick: bool = False,
    include_external: bool = True,
) -> tuple[list[str], list[str]]:
    """
    Return (selected, unknown).

    An explicit list wins over `quick`. Unknown names are returned separately so
    the caller can surface a warning without silently dropping the rest.
    """
    if requested:
        selected = []
        unknown = []
        for name in requested:
            name = name.strip()
            if not name:
                continue
            if name in _BY_NAME:
                selected.append(name)
            else:
                unknown.append(name)
        return selected, unknown
    if quick:
        return list(QUICK_MODULES), []
    selected = [
        spec.name for spec in MODULE_SPECS
        if spec.default and (include_external or spec.name != "external")
    ]
    if include_external and "external" not in selected:
        selected.append("external")
    return selected, []
