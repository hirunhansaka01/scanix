"""CORS misconfiguration checks."""
from __future__ import annotations

from core.context import Context
from core.report import Finding

NAME = "cors"
DESCRIPTION = "Cross-origin resource sharing policy audit"

EVIL = "https://scz-evil.example"


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    url = ctx.base + "/"

    for origin in (EVIL, "null"):
        r = ctx.client.get(url, headers={"Origin": origin})
        if r is None:
            continue
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
        if not acao:
            continue

        reflected = acao == origin or (origin == "null" and acao == "null")
        wildcard = acao == "*"

        if reflected and acac == "true":
            findings.append(Finding(
                module=NAME,
                title="CORS reflects arbitrary origin with credentials",
                severity="CRITICAL",
                detail=f"Origin '{origin}' is reflected while credentials are allowed. "
                       "Any site can read authenticated responses.",
                evidence=f"Origin: {origin} -> ACAO: {acao}, ACAC: {acac}",
                remediation="Whitelist exact trusted origins; never reflect Origin with credentials enabled.",
                url=url,
            ))
        elif reflected:
            findings.append(Finding(
                module=NAME,
                title="CORS reflects arbitrary origin",
                severity="HIGH",
                detail=f"Origin '{origin}' is echoed back, so any site can read responses.",
                evidence=f"Origin: {origin} -> ACAO: {acao}",
                remediation="Whitelist exact trusted origins.",
                url=url,
            ))
        elif wildcard and acac == "true":
            findings.append(Finding(
                module=NAME,
                title="CORS wildcard with credentials",
                severity="HIGH",
                detail="Wildcard origin with credentials is invalid per spec but signals a broken policy.",
                evidence=f"ACAO: {acao}, ACAC: {acac}",
                remediation="Use explicit origins when credentials are required.",
                url=url,
            ))
        elif wildcard:
            findings.append(Finding(
                module=NAME,
                title="CORS wildcard origin",
                severity="LOW",
                detail="Any origin can read public responses.",
                evidence=f"ACAO: {acao}",
                remediation="Confirm the data is truly public; otherwise restrict origins.",
                url=url,
            ))

    if not findings:
        findings.append(Finding(NAME, "CORS policy looks restrictive", "INFO",
                                "Arbitrary origins were not reflected.", url=url))
    return findings
