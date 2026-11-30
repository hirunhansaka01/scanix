"""Passive subdomain discovery via certificate transparency (crt.sh)."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from core import opsec
from core.context import Context
from core.report import Finding

NAME = "subdomains"
DESCRIPTION = "Certificate transparency subdomain enumeration"

CERTSPOTTER = "https://api.certspotter.com/v1/issuances"


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    domain = ctx.domain
    if not domain or domain.replace(".", "").isdigit():
        return [Finding(NAME, "Subdomain enumeration skipped", "INFO",
                        "Target is an IP address or has no registrable domain.", url=ctx.base)]

    names = _crtsh(ctx, domain)
    source = "crt.sh"
    if not names:
        # crt.sh is frequently unreachable or blocks Tor exits.
        names = _certspotter(ctx, domain)
        source = "certspotter"
    if not names:
        findings.append(Finding(NAME, "No subdomains found in CT logs", "INFO",
                                "crt.sh and certspotter returned nothing or were unreachable.",
                                url=domain))
        return findings

    names = sorted({n for n in names if n.endswith(domain) and "*" not in n})
    ctx.shared["subdomains"] = names
    findings.append(Finding(NAME, "Certificate transparency entries", "INFO",
                            f"{len(names)} unique hostnames observed in CT logs ({source}).",
                            evidence=", ".join(names[:25]) + (" ..." if len(names) > 25 else ""),
                            url=domain,
                            remediation="Review the list; every live host is part of your attack surface."))

    def resolve(name: str) -> tuple[str, str | None]:
        ip = opsec.dns_lookup(
            name,
            client=ctx.client if ctx.opsec_active else None,
            allow_local=not ctx.opsec_active,
        )
        return name, ip

    live: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=8 if ctx.opsec_active else 20) as pool:
        for name, ip in pool.map(resolve, names[:200]):
            if ip:
                live.append((name, ip))

    for name, ip in sorted(live):
        is_apex = name == domain
        severity = "INFO" if is_apex else "LOW"
        title = f"Live subdomain: {name}"
        if any(k in name for k in ("dev", "staging", "test", "uat", "qa", "demo", "old", "beta")):
            severity = "MEDIUM"
            title = f"Non-production host exposed: {name}"
        findings.append(Finding(
            module=NAME,
            title=title,
            severity=severity,
            detail=f"Resolves to {ip}.",
            evidence=name,
            remediation="Ensure every exposed host is patched, authenticated, and in scope for monitoring.",
            url=f"https://{name}",
        ))

    if not live:
        findings.append(Finding(NAME, "No resolvable subdomains", "INFO",
                                "CT names found but none resolved from this network.", url=domain))
    return findings


def _certspotter(ctx: Context, domain: str) -> list[str]:
    params = {
        "domain": domain,
        "include_subdomains": "true",
        "expand": "dns_names",
    }
    resp = ctx.client.request(
        "GET", CERTSPOTTER, params=params, timeout=30, scope=False,
        headers={"User-Agent": "SCANIX/1.0", "Accept": "application/json"},
    )
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
    except ValueError:
        return []
    names: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for name in entry.get("dns_names") or []:
                name = str(name).strip().lower()
                if name:
                    names.add(name)
    return sorted(names)


def _crtsh(ctx: Context, domain: str) -> list[str]:
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    for attempt in range(2):
        resp = ctx.client.request(
            "GET", url, params=params, timeout=25, scope=False,
            headers={"User-Agent": "SCANIX/1.0"},
        )
        if resp is None:
            if attempt == 0:
                time.sleep(2)
            continue
        if resp.status_code != 200:
            return []
        try:
            data = resp.json()
        except ValueError:
            return []
        names: list[str] = []
        for entry in data:
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower()
                if name:
                    names.append(name)
        return names
    return []
