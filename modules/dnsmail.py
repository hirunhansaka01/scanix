"""Email and DNS posture: SPF, DMARC, DKIM, CAA, MX and DNSSEC.

All lookups go through DNS-over-HTTPS so they follow the same proxy/Tor egress
as the rest of the scan and never leak a local resolver query.
"""
from __future__ import annotations

import re

from core.context import Context
from core.opsec import dns_query, dns_records
from core.report import Finding

NAME = "dnsmail"
DESCRIPTION = "SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA and mail posture"

# Hosts under these suffixes are shared platforms: the site owner cannot edit
# the apex SPF/DMARC records, so grading them would be misleading.
SHARED_PLATFORMS = (
    "vercel.app", "netlify.app", "github.io", "gitlab.io", "pages.dev",
    "workers.dev", "herokuapp.com", "web.app", "firebaseapp.com",
    "azurewebsites.net", "cloudfront.net", "amplifyapp.com", "onrender.com",
    "fly.dev", "surge.sh", "blogspot.com", "wordpress.com", "wixsite.com",
    "myshopify.com", "repl.co", "glitch.me", "ngrok.io", "ngrok-free.app",
)

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "s1", "s2",
    "k1", "mail", "dkim", "mandrill", "sendgrid", "amazonses",
)

def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    host = (ctx.host or "").lower()
    domain = (ctx.domain or "").lower()

    if not domain or re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
        return [Finding(NAME, "Mail posture skipped", "INFO",
                        "Target is an IP address; no DNS mail records to inspect.",
                        url=ctx.base)]

    if any(host == p or host.endswith("." + p) for p in SHARED_PLATFORMS) and host != domain:
        return [Finding(
            NAME, "Mail posture inherited from a shared platform", "INFO",
            f"{host} sits under {domain}, which is operated by a hosting platform. "
            "SPF/DMARC for that apex are outside the site owner's control.",
            evidence=f"host={host} apex={domain}",
            url=ctx.base,
        )]

    findings.extend(_spf(ctx, domain))
    findings.extend(_dmarc(ctx, domain))
    findings.extend(_dkim(ctx, domain))
    findings.extend(_mta_sts(ctx, domain))
    findings.extend(_tls_rpt(ctx, domain))
    findings.extend(_caa(ctx, domain))
    findings.extend(_mx(ctx, domain))
    findings.extend(_dnssec(ctx, domain))
    return findings


# ----------------------------------------------------------------------
def _clean_txt(values: list[str]) -> list[str]:
    out = []
    for raw in values:
        value = str(raw).strip().strip('"').replace('" "', "")
        if value:
            out.append(value)
    return out


def _spf(ctx: Context, domain: str) -> list[Finding]:
    records = [r for r in _clean_txt(dns_records(ctx.client, domain, "TXT"))
               if r.lower().startswith("v=spf1")]
    findings: list[Finding] = []

    if not records:
        findings.append(Finding(
            module=NAME,
            title="No SPF record published",
            severity="MEDIUM",
            detail="Without SPF, anyone can send mail claiming to come from this domain. "
                   "Receivers cannot distinguish forged envelopes from legitimate ones.",
            evidence=f"TXT {domain}: no v=spf1 record",
            remediation=f'Publish a TXT record such as "v=spf1 include:your-provider -all".',
            url=f"https://{domain}",
            references=["https://www.rfc-editor.org/rfc/rfc7208"],
        ))
        return findings

    if len(records) > 1:
        findings.append(Finding(
            module=NAME,
            title="Multiple SPF records",
            severity="MEDIUM",
            detail="More than one v=spf1 record causes a permanent SPF error on most receivers.",
            evidence=" | ".join(records[:4]),
            remediation="Merge every sender into a single SPF record and remove the extras.",
            url=f"https://{domain}",
        ))

    record = records[0]
    low = record.lower()
    if re.search(r"(?:^|\s)\+all(?:\s|$)", low):
        findings.append(Finding(
            module=NAME,
            title="SPF allows every sender (+all)",
            severity="HIGH",
            detail="+all authorises any server on the internet to send mail as this domain, "
                   "which defeats the purpose of SPF and enables trivial spoofing.",
            evidence=record[:500],
            remediation="Replace +all with -all after confirming every legitimate sender is listed.",
            url=f"https://{domain}",
            references=["https://www.rfc-editor.org/rfc/rfc7208#section-5.1"],
        ))
    elif re.search(r"(?:^|\s)\?all(?:\s|$)", low):
        findings.append(Finding(
            module=NAME,
            title="SPF uses neutral policy (?all)",
            severity="LOW",
            detail="?all explicitly declines to judge unauthorised senders, so spoofed mail "
                   "is treated as neutral rather than failing.",
            evidence=record[:500],
            remediation="Move to ~all while tuning, then -all once the sender list is complete.",
            url=f"https://{domain}",
        ))
    elif re.search(r"(?:^|\s)~all(?:\s|$)", low):
        findings.append(Finding(
            module=NAME,
            title="SPF is in soft-fail mode (~all)",
            severity="INFO",
            detail="Soft-fail marks spoofed mail but still allows delivery. Acceptable during "
                   "migration; -all is the stronger end state.",
            evidence=record[:500],
            remediation="After validating all legitimate senders, switch ~all to -all.",
            url=f"https://{domain}",
        ))

    if "redirect=" not in low and "include:" not in low and "ip4:" not in low and "ip6:" not in low:
        findings.append(Finding(
            module=NAME,
            title="SPF record authorises no senders",
            severity="LOW",
            detail="An SPF record without include/ip4/ip6/redirect mechanisms fails legitimate "
                   "mail unless the domain genuinely sends none.",
            evidence=record[:500],
            remediation="Add the sending providers or remove the record if the domain never sends mail.",
            url=f"https://{domain}",
        ))

    return findings


def _dmarc(ctx: Context, domain: str) -> list[Finding]:
    name = f"_dmarc.{domain}"
    records = [r for r in _clean_txt(dns_records(ctx.client, name, "TXT"))
               if r.lower().startswith("v=dmarc1")]
    findings: list[Finding] = []

    if not records:
        findings.append(Finding(
            module=NAME,
            title="No DMARC record published",
            severity="MEDIUM",
            detail="DMARC tells receivers what to do when SPF and DKIM fail. Without it, "
                   "forged mail has no domain-level enforcement path.",
            evidence=f"TXT {name}: no v=DMARC1 record",
            remediation=f'Publish "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}" '
                        "and move to p=reject after reviewing reports.",
            url=f"https://{domain}",
            references=["https://www.rfc-editor.org/rfc/rfc7489"],
        ))
        return findings

    record = records[0]
    low = record.lower()
    policy_match = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", low)
    policy = policy_match.group(1) if policy_match else "none"

    if policy == "none":
        findings.append(Finding(
            module=NAME,
            title="DMARC is monitor-only (p=none)",
            severity="LOW",
            detail="p=none asks receivers to report failures but take no action, so spoofed "
                   "mail is still delivered.",
            evidence=record[:500],
            remediation="Review aggregate reports, then move to p=quarantine and p=reject.",
            url=f"https://{domain}",
        ))

    if re.search(r"(?:^|;)\s*sp\s*=\s*none", low) and policy in ("quarantine", "reject"):
        findings.append(Finding(
            module=NAME,
            title="DMARC subdomain policy is weaker than the apex",
            severity="LOW",
            detail="sp=none lets attackers spoof any subdomain even though the apex is protected.",
            evidence=record[:500],
            remediation="Set sp=reject (or remove sp so the apex policy applies to subdomains).",
            url=f"https://{domain}",
        ))

    if "rua=" not in low:
        findings.append(Finding(
            module=NAME,
            title="DMARC has no aggregate reporting address",
            severity="INFO",
            detail="Without rua= you get no visibility into forged mail or misconfigured senders.",
            evidence=record[:500],
            remediation=f"Add rua=mailto:dmarc-reports@{domain}.",
            url=f"https://{domain}",
        ))

    return findings


def _dkim(ctx: Context, domain: str) -> list[Finding]:
    found: list[str] = []
    for selector in DKIM_SELECTORS:
        values = _clean_txt(dns_records(ctx.client, f"{selector}._domainkey.{domain}", "TXT"))
        for value in values:
            if "v=dkim1" in value.lower() or re.search(r"(?:^|;)\s*p\s*=", value.lower()):
                found.append(selector)
                break
        if len(found) >= 3:
            break

    if found:
        return [Finding(
            NAME, "DKIM signing selectors discovered", "INFO",
            f"Active DKIM selector(s): {', '.join(found)}. Selectors are public by design; "
            "they confirm signing is configured.",
            evidence=", ".join(found),
            url=f"https://{domain}",
        )]
    return [Finding(
        NAME, "No DKIM record at common selectors", "INFO",
        "No v=DKIM1 record answered at common selector names. This does not prove DKIM is "
        "missing - custom selectors are common - but it is worth confirming.",
        evidence="checked: " + ", ".join(DKIM_SELECTORS),
        remediation="Confirm DKIM signing is enabled for every outbound mail provider.",
        url=f"https://{domain}",
        confidence="possible",
    )]


def _mta_sts(ctx: Context, domain: str) -> list[Finding]:
    """MTA-STS tells senders to require TLS when delivering mail."""
    name = f"_mta-sts.{domain}"
    records = [r for r in _clean_txt(dns_records(ctx.client, name, "TXT"))
               if r.lower().startswith("v=stsv1")]
    if records:
        return [Finding(
            NAME, "MTA-STS policy advertised", "INFO",
            "Senders can discover the MTA-STS policy and require authenticated TLS for mail delivery.",
            evidence=records[0][:500],
            url=f"https://{domain}",
            references=["https://www.rfc-editor.org/rfc/rfc8461"],
        )]
    return [Finding(
        NAME, "No MTA-STS policy", "LOW",
        "Without MTA-STS, opportunistic TLS can be stripped by a network attacker and mail "
        "can be delivered over plaintext without the sender noticing.",
        evidence=f"TXT {name}: no v=STSv1 record",
        remediation=(
            "Publish an MTA-STS TXT record and a policy at "
            f"https://mta-sts.{domain}/.well-known/mta-sts.txt, then move the policy to enforce."
        ),
        url=f"https://{domain}",
        references=["https://www.rfc-editor.org/rfc/rfc8461"],
    )]


def _tls_rpt(ctx: Context, domain: str) -> list[Finding]:
    """TLS-RPT gives the domain owner visibility into delivery TLS failures."""
    name = f"_smtp._tls.{domain}"
    records = [r for r in _clean_txt(dns_records(ctx.client, name, "TXT"))
               if r.lower().startswith("v=tlsrptv1")]
    if records:
        return [Finding(
            NAME, "TLS-RPT reporting record published", "INFO",
            "Senders can report TLS delivery failures to the configured address.",
            evidence=records[0][:500],
            url=f"https://{domain}",
            references=["https://www.rfc-editor.org/rfc/rfc8460"],
        )]
    return [Finding(
        NAME, "No TLS-RPT reporting record", "INFO",
        "Without TLS-RPT you get no feedback when mail is delivered without the TLS policy "
        "you expect. This is a visibility gap rather than a direct vulnerability.",
        evidence=f"TXT {name}: no v=TLSRPTv1 record",
        remediation=f'Publish "v=TLSRPTv1; rua=mailto:tls-reports@{domain}".',
        url=f"https://{domain}",
        references=["https://www.rfc-editor.org/rfc/rfc8460"],
    )]


def _caa(ctx: Context, domain: str) -> list[Finding]:
    records = dns_records(ctx.client, domain, "CAA")
    if records:
        return [Finding(
            NAME, "CAA record restricts certificate issuance", "INFO",
            "Only the listed certificate authorities may issue certificates for this domain.",
            evidence="; ".join(records)[:500],
            url=f"https://{domain}",
        )]
    return [Finding(
        NAME, "No CAA record", "LOW",
        "Without CAA, any public certificate authority may issue a certificate for this "
        "domain if someone passes their validation checks.",
        evidence=f"CAA {domain}: none",
        remediation='Add CAA records for your CA, e.g. 0 issue "letsencrypt.org".',
        url=f"https://{domain}",
        references=["https://www.rfc-editor.org/rfc/rfc8659"],
    )]


def _mx(ctx: Context, domain: str) -> list[Finding]:
    records = dns_records(ctx.client, domain, "MX")
    if not records:
        return [Finding(
            NAME, "No MX records", "INFO",
            f"{domain} does not advertise a mail exchanger. Confirm this is intentional; "
            "if mail is expected, inbound delivery will fail.",
            url=f"https://{domain}",
        )]
    return [Finding(
        NAME, "Mail exchangers published", "INFO",
        f"{len(records)} MX record(s) configured.",
        evidence="; ".join(records)[:500],
        url=f"https://{domain}",
    )]


def _dnssec(ctx: Context, domain: str) -> list[Finding]:
    data = dns_query(ctx.client, domain, "DNSKEY") or {}
    status = data.get("Status")
    ad = bool(data.get("AD"))
    if status == 0 and not ad:
        return [Finding(
            NAME, "DNSSEC not validated", "INFO",
            "The resolver returned no authenticated-data flag for this zone, so DNS answers "
            "are not cryptographically signed against tampering.",
            evidence=f"DNSKEY status={status} AD={ad}",
            remediation="Enable DNSSEC at the registrar and publish DS at the parent zone.",
            url=f"https://{domain}",
            confidence="possible",
        )]
    if ad:
        return [Finding(
            NAME, "DNSSEC validated", "INFO",
            "The resolver validated signed DNS answers for this zone.",
            evidence=f"DNSKEY status={status} AD={ad}",
            url=f"https://{domain}",
        )]
    return []
