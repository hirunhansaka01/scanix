"""DNS subdomain brute force with wildcard detection."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from core import opsec
from core.config import SUBDOMAIN_WORDLIST
from core.context import Context
from core.report import Finding

NAME = "subbrute"
DESCRIPTION = "DNS subdomain brute force (wildcard-aware)"

MAX_WORKERS = 40


def run(ctx: Context) -> list[Finding]:
    domain = ctx.domain
    if not domain or domain.replace(".", "").isdigit():
        return [Finding(NAME, "Subdomain brute force skipped", "INFO",
                        "Target is an IP address.", url=ctx.base)]

    if _wildcard(ctx, domain):
        return [Finding(NAME, "DNS wildcard detected", "INFO",
                        "Every subdomain resolves; brute force would produce only false positives.",
                        url=domain)]

    candidates = sorted({f"{word}.{domain}" for word in SUBDOMAIN_WORDLIST})

    def resolve(name: str):
        ip = opsec.dns_lookup(
            name,
            client=ctx.client if ctx.opsec_active else None,
            allow_local=not ctx.opsec_active,
        )
        return name, ip

    live: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=8 if ctx.opsec_active else MAX_WORKERS) as pool:
        for name, ip in pool.map(resolve, candidates):
            if ip:
                live.append((name, ip))

    findings: list[Finding] = []
    for name, ip in sorted(live):
        severity = "LOW"
        title = f"Live subdomain: {name}"
        if any(k in name for k in ("dev", "staging", "test", "qa", "uat", "demo",
                                   "old", "legacy", "beta", "sandbox", "admin",
                                   "panel", "api", "internal", "git", "jenkins")):
            severity = "MEDIUM"
            title = f"Sensitive subdomain exposed: {name}"
        findings.append(Finding(
            module=NAME,
            title=title,
            severity=severity,
            detail=f"{name} resolves to {ip}.",
            evidence=name,
            remediation="Review every host: patch, authenticate and monitor.",
            url=f"https://{name}",
        ))

    if not live:
        findings.append(Finding(NAME, "No brute-forced subdomains", "INFO",
                                f"{len(candidates)} names tested, none resolved.",
                                url=domain))
    findings.append(Finding(
        module=NAME,
        title="Subdomain brute summary",
        severity="INFO",
        detail=f"{len(candidates)} candidates tested, {len(live)} resolved.",
        url=domain,
    ))
    return findings


def _wildcard(ctx: Context, domain: str) -> bool:
    import random
    import string
    probe = "".join(random.choices(string.ascii_lowercase, k=12)) + "." + domain
    ip = opsec.dns_lookup(
        probe,
        client=ctx.client if ctx.opsec_active else None,
        allow_local=not ctx.opsec_active,
    )
    return ip is not None
