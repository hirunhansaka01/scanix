"""HTTP method exposure checks (OPTIONS / TRACE / dangerous verbs)."""
from __future__ import annotations

from core.context import Context
from core.report import Finding

NAME = "methods"
DESCRIPTION = "HTTP method exposure and TRACE reflection"

DANGEROUS = {"PUT", "DELETE", "PATCH", "CONNECT", "TRACE"}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    url = ctx.base + "/"

    r = ctx.client.request("OPTIONS", url)
    if r is not None:
        allow = r.headers.get("Allow", "") or r.headers.get("Access-Control-Allow-Methods", "")
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        if methods:
            findings.append(Finding(NAME, "Allowed HTTP methods advertised", "INFO",
                                    "Allow: " + ", ".join(methods),
                                    url=url))
            risky = [m for m in methods if m in DANGEROUS]
            if risky:
                findings.append(Finding(
                    module=NAME,
                    title="Risky HTTP methods advertised",
                    severity="MEDIUM" if "TRACE" not in risky else "HIGH",
                    detail="Methods that can aid tampering or cross-site tracing: " + ", ".join(risky),
                    evidence=f"Allow: {allow}",
                    remediation="Disable unused verbs at the web server or reverse proxy.",
                    url=url,
                ))

    # TRACE reflection (Cross-Site Tracing)
    tr = ctx.client.request("TRACE", url, headers={"X-Scanix-Probe": "scz-trace-marker"})
    if tr is not None and tr.status_code < 400 and "scz-trace-marker" in (tr.text or ""):
        findings.append(Finding(
            module=NAME,
            title="TRACE method enabled",
            severity="HIGH",
            detail="The server echoes request bodies, enabling Cross-Site Tracing (XST).",
            evidence=f"HTTP {tr.status_code} with reflected header",
            remediation="Disable TRACE (Apache: TraceEnable off; Nginx: return 405).",
            url=url,
        ))

    # Preflight misconfig: overly permissive CORS methods
    pre = ctx.client.request("OPTIONS", url, headers={
        "Origin": "https://scz-evil.example",
        "Access-Control-Request-Method": "PUT",
    })
    if pre is not None:
        acao = pre.headers.get("Access-Control-Allow-Origin", "")
        acam = pre.headers.get("Access-Control-Allow-Methods", "")
        if acao in {"*", "https://scz-evil.example"} and "PUT" in acam.upper():
            findings.append(Finding(
                module=NAME,
                title="CORS preflight permits arbitrary PUT",
                severity="HIGH",
                detail="A malicious origin is allowed to send state-changing requests.",
                evidence=f"ACAO={acao}; ACAM={acam}",
                remediation="Restrict CORS origins to trusted domains and only the methods you need.",
                url=url,
            ))
    return findings
