"""TCP port discovery on the target host (safe connect scan)."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from core.config import COMMON_PORTS, SENSITIVE_PORTS
from core.context import Context
from core.report import Finding

NAME = "ports"
DESCRIPTION = "Common TCP port scan with service and risk mapping"


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.opsec_active and not ctx.allow_direct:
        return [Finding(
            module=NAME,
            title="Port scan skipped in OPSEC mode",
            severity="INFO",
            detail=("Raw TCP connects bypass the proxy and would reveal your real IP. "
                    "Run this module unwrapped from a trusted network, through "
                    "proxychains/nmap, or pass --allow-direct explicitly."),
            remediation="Scan ports from a VPS or with proxychains: proxychains nmap -sT ...",
            url=ctx.host,
        )]
    host = ctx.host
    ports = list(COMMON_PORTS.keys())
    open_ports: list[int] = []

    def probe(port: int) -> tuple[int, bool]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.2)
                if s.connect_ex((host, port)) == 0:
                    return port, True
        except OSError:
            pass
        return port, False

    workers = min(64, max(8, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for port, is_open in pool.map(probe, ports):
            if is_open:
                open_ports.append(port)

    if not open_ports:
        findings.append(Finding(NAME, "No common ports answered", "INFO",
                                "Either firewalled or filtered. Not a verdict on security.",
                                url=ctx.base))
        return findings

    open_ports.sort()
    for port in open_ports:
        service = COMMON_PORTS.get(port, "unknown")
        if port in SENSITIVE_PORTS:
            detail, severity = SENSITIVE_PORTS[port]
            findings.append(Finding(
                module=NAME,
                title=f"Sensitive service exposed: {port}/{service}",
                severity=severity,
                detail=detail,
                evidence=f"TCP connect to {host}:{port} succeeded.",
                remediation=f"Restrict {service} to trusted networks; never expose it publicly.",
                url=f"{host}:{port}",
            ))
        else:
            findings.append(Finding(
                module=NAME,
                title=f"Open port: {port}/{service}",
                severity="INFO",
                detail="Service is reachable from the scanner network.",
                evidence=f"TCP connect to {host}:{port} succeeded.",
                remediation="Close unused ports; whitelist the rest at the firewall.",
                url=f"{host}:{port}",
            ))

    # Web ports other than the audited one matter for scope.
    web_ports = [p for p in open_ports if p in {80, 443, 8000, 8080, 8081, 8443, 8888, 9000}]
    if len(web_ports) > 1:
        findings.append(Finding(
            module=NAME,
            title="Multiple web services exposed",
            severity="MEDIUM",
            detail="Extra HTTP listeners widen the attack surface and often run stale builds.",
            evidence="Open web ports: " + ", ".join(map(str, web_ports)),
            remediation="Decommission unused listeners; keep only production web ports.",
            url=host,
        ))

    return findings
