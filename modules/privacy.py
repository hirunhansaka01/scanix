"""Privacy and third-party data-flow audit.

This module stays on the target's home page. It does not load third-party
scripts or pixels; it only inspects the HTML and same-origin script text that
the site already serves.
"""
from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict

from core.context import Context
from core.report import Finding

NAME = "privacy"
DESCRIPTION = "Trackers, consent, session replay, third-party forms and data flows"

# domain fragment -> (vendor label, category)
TRACKERS: dict[str, tuple[str, str]] = {
    "googletagmanager.com": ("Google Tag Manager", "analytics"),
    "google-analytics.com": ("Google Analytics", "analytics"),
    "analytics.google.com": ("Google Analytics", "analytics"),
    "doubleclick.net": ("Google Ads / DoubleClick", "advertising"),
    "googlesyndication.com": ("Google AdSense", "advertising"),
    "connect.facebook.net": ("Meta Pixel", "advertising"),
    "facebook.net": ("Meta Pixel", "advertising"),
    "static.hotjar.com": ("Hotjar", "session replay"),
    "hotjar.com": ("Hotjar", "session replay"),
    "hotjar.io": ("Hotjar", "session replay"),
    "fullstory.com": ("FullStory", "session replay"),
    "clarity.ms": ("Microsoft Clarity", "session replay"),
    "logrocket.com": ("LogRocket", "session replay"),
    "logrocket.io": ("LogRocket", "session replay"),
    "smartlook.com": ("Smartlook", "session replay"),
    "mouseflow.com": ("Mouseflow", "session replay"),
    "luckyorange.com": ("Lucky Orange", "session replay"),
    "segment.com": ("Segment", "analytics"),
    "segment.io": ("Segment", "analytics"),
    "mixpanel.com": ("Mixpanel", "analytics"),
    "mxpnl.com": ("Mixpanel", "analytics"),
    "amplitude.com": ("Amplitude", "analytics"),
    "heap.io": ("Heap", "analytics"),
    "heapanalytics.com": ("Heap", "analytics"),
    "matomo.cloud": ("Matomo", "analytics"),
    "matomo.org": ("Matomo", "analytics"),
    "plausible.io": ("Plausible", "analytics"),
    "posthog.com": ("PostHog", "analytics"),
    "intercom.io": ("Intercom", "support"),
    "intercomcdn.com": ("Intercom", "support"),
    "drift.com": ("Drift", "support"),
    "driftt.com": ("Drift", "support"),
    "hubspot.com": ("HubSpot", "marketing"),
    "hs-scripts.com": ("HubSpot", "marketing"),
    "hsforms.net": ("HubSpot", "marketing"),
    "snap.licdn.com": ("LinkedIn Insight Tag", "advertising"),
    "px.ads.linkedin.com": ("LinkedIn Insight Tag", "advertising"),
    "analytics.tiktok.com": ("TikTok Pixel", "advertising"),
    "ads-twitter.com": ("X / Twitter Pixel", "advertising"),
    "static.ads-twitter.com": ("X / Twitter Pixel", "advertising"),
    "ct.pinterest.com": ("Pinterest Tag", "advertising"),
    "sc-static.net": ("Snap Pixel", "advertising"),
    "criteo.com": ("Criteo", "advertising"),
    "criteo.net": ("Criteo", "advertising"),
    "taboola.com": ("Taboola", "advertising"),
    "outbrain.com": ("Outbrain", "advertising"),
    "adroll.com": ("AdRoll", "advertising"),
    "amazon-adsystem.com": ("Amazon Ads", "advertising"),
    "mc.yandex.ru": ("Yandex Metrica", "analytics"),
    "hm.baidu.com": ("Baidu Analytics", "analytics"),
    "quantserve.com": ("Quantcast", "advertising"),
    "scorecardresearch.com": ("Comscore", "analytics"),
}

CONSENT_MANAGERS: dict[str, str] = {
    "onetrust.com": "OneTrust",
    "cookielaw.org": "OneTrust",
    "cookiebot.com": "Cookiebot",
    "cookiebot.eu": "Cookiebot",
    "osano.com": "Osano",
    "cookieyes.com": "CookieYes",
    "iubenda.com": "Iubenda",
    "termly.io": "Termly",
    "quantcast.com": "Quantcast Choice",
    "usercentrics.eu": "Usercentrics",
    "usercentrics.com": "Usercentrics",
    "complianz.io": "Complianz",
    "tarteaucitron.io": "tarteaucitron.js",
    "klaro.org": "Klaro",
    "cookie-script.com": "CookieScript",
    "borlabs.io": "Borlabs Cookie",
    "didomi.io": "Didomi",
    "sourcepoint.com": "Sourcepoint",
    "privacy-mgmt.com": "Sourcepoint",
    "trustarc.com": "TrustArc",
    "secureprivacy.ai": "Secure Privacy",
    "consentmanager.net": "Consentmanager",
}

PAYMENT_HOSTS = {
    "stripe.com", "paypal.com", "paypalobjects.com", "checkout.com",
    "squareup.com", "adyen.com", "braintreepayments.com", "paddle.com",
    "lemonsqueezy.com", "razorpay.com", "mollie.com", "klarna.com",
    "authorize.net", "2checkout.com", "worldpay.com", "sagepay.com",
}

RESOURCE_RE = re.compile(
    r'<(script|iframe|img|link)\b[^>]*?(?:src|href)\s*=\s*["\']([^"\']+)["\']',
    re.I,
)
SCRIPT_BODY_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
FORM_RE = re.compile(r"<form\b[^>]*>", re.I | re.S)
ATTR_RE = re.compile(r'(action|method)\s*=\s*["\']([^"\']*)["\']', re.I)
IFRAME_RE = re.compile(r'<iframe\b[^>]*src\s*=\s*["\']([^"\']+)["\']', re.I)
PASSWORD_RE = re.compile(r'<input\b[^>]*type\s*=\s*["\']password["\']', re.I)

CATEGORY_SEVERITY = {
    "session replay": "MEDIUM",
    "advertising": "LOW",
    "analytics": "INFO",
    "support": "INFO",
    "marketing": "INFO",
}
CATEGORY_TITLE = {
    "session replay": "Session replay / interaction recording detected",
    "advertising": "Advertising or conversion tracking detected",
    "analytics": "Third-party analytics detected",
    "support": "Third-party support widget detected",
    "marketing": "Third-party marketing widget detected",
}


def run(ctx: Context) -> list[Finding]:
    html = ctx.ensure_homepage()
    if not html:
        return [Finding(NAME, "Privacy audit skipped", "INFO",
                        "No homepage HTML available.", url=ctx.base)]

    findings: list[Finding] = []
    resources = _resource_text(html)
    low = resources.lower()

    groups: dict[str, set[str]] = defaultdict(set)
    for domain, (label, category) in TRACKERS.items():
        if domain in low:
            groups[category].add(label)

    for category, vendors in sorted(groups.items()):
        severity = CATEGORY_SEVERITY.get(category, "INFO")
        findings.append(Finding(
            module=NAME,
            title=CATEGORY_TITLE.get(category, "Third-party data collection detected"),
            severity=severity,
            detail=(
                "The home page loads one or more third-party services in this category. "
                "Confirm that each vendor is covered by your privacy notice, consent flow, "
                "data-processing agreement and retention policy."
            ),
            evidence=", ".join(sorted(vendors)),
            remediation=(
                "Load non-essential services only after consent, mask or exclude sensitive "
                "fields from session recording, and review vendor data-processing terms."
            ),
            url=ctx.base + "/",
            confidence="likely",
            references=[
                "https://gdpr.eu/cookies/",
                "https://oag.ca.gov/privacy/ccpa",
            ],
        ))

    consent = sorted({label for domain, label in CONSENT_MANAGERS.items() if domain in low})
    if consent:
        findings.append(Finding(
            NAME, "Consent manager detected", "INFO",
            "A recognised consent management platform is present. Verify that non-essential "
            "scripts are actually blocked before consent, not merely covered by a banner.",
            evidence=", ".join(consent),
            url=ctx.base + "/",
            confidence="likely",
        ))
    elif groups:
        findings.append(Finding(
            NAME, "Third-party tracking without a detected consent manager", "LOW",
            "Tracking or marketing services are present, but no common consent management "
            "platform was detected. A custom or server-side consent flow may still exist; "
            "verify the live behaviour with a clean browser profile.",
            evidence=", ".join(sorted({v for values in groups.values() for v in values})),
            remediation=(
                "Add a consent manager, block non-essential scripts until opt-in, and keep a "
                "record of consent where required."
            ),
            url=ctx.base + "/",
            confidence="possible",
        ))

    findings.extend(_form_findings(ctx, html))
    findings.extend(_iframe_findings(ctx, html))

    if ctx.scheme == "http" and PASSWORD_RE.search(html):
        findings.append(Finding(
            NAME, "Password field on a plain-HTTP page", "HIGH",
            "A password input is served over HTTP. Credentials and session data can be read "
            "or modified by anyone on the network path.",
            evidence=ctx.base + "/",
            remediation="Serve the entire authentication flow over HTTPS and redirect HTTP.",
            url=ctx.base + "/",
        ))

    if not findings:
        findings.append(Finding(
            NAME, "No common third-party trackers detected", "INFO",
            "The home page did not reference the common analytics, advertising, session-replay "
            "or consent vendors in this check. Dynamic loading can still occur.",
            url=ctx.base + "/",
        ))
    return findings


# ----------------------------------------------------------------------
def _resource_text(html: str) -> str:
    """Collect resource URLs and inline script text, excluding visible page text."""
    parts: list[str] = []
    for match in RESOURCE_RE.finditer(html):
        parts.append(match.group(2))
    for match in SCRIPT_BODY_RE.finditer(html):
        parts.append(match.group(1) or "")
    return "\n".join(parts).replace("\\/", "/")


def _form_findings(ctx: Context, html: str) -> list[Finding]:
    findings: list[Finding] = []
    external: dict[str, int] = defaultdict(int)
    payment: dict[str, int] = defaultdict(int)
    insecure_action = 0

    for tag in FORM_RE.findall(html):
        attrs = {k.lower(): v for k, v in ATTR_RE.findall(tag)}
        action = (attrs.get("action") or "").strip()
        method = (attrs.get("method") or "get").strip().lower()
        if not action or action.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        absolute = urllib.parse.urljoin(ctx.base + "/", action)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.scheme == "http" and ctx.scheme == "https":
            insecure_action += 1
        host = (parsed.hostname or "").lower()
        if not host or host == ctx.host.lower():
            continue
        if method != "post":
            continue
        if _host_matches(host, PAYMENT_HOSTS):
            payment[host] += 1
        else:
            external[host] += 1

    if insecure_action:
        findings.append(Finding(
            NAME, "Form submits over plain HTTP", "HIGH",
            f"{insecure_action} form action(s) use HTTP on an HTTPS page. Submitted data can "
            "be intercepted or altered in transit.",
            evidence=f"insecure_form_actions={insecure_action}",
            remediation="Change every form action to HTTPS.",
            url=ctx.base + "/",
        ))
    if external:
        findings.append(Finding(
            NAME, "Form posts data to a third-party origin", "MEDIUM",
            "Customer data leaves your origin when the form is submitted. This may be "
            "intentional, but it must be covered by a processor agreement and privacy notice.",
            evidence=", ".join(f"{host} ({count})" for host, count in sorted(external.items())),
            remediation=(
                "Confirm the processor, document the data flow, and avoid sending more personal "
                "data than the third party needs."
            ),
            url=ctx.base + "/",
            confidence="likely",
        ))
    if payment:
        findings.append(Finding(
            NAME, "Payment form posts to a payment provider", "INFO",
            "A form action points at a recognised payment processor. Confirm the integration "
            "uses the provider's hosted fields or redirect flow rather than collecting card "
            "data on your origin.",
            evidence=", ".join(f"{host} ({count})" for host, count in sorted(payment.items())),
            url=ctx.base + "/",
        ))
    return findings


def _iframe_findings(ctx: Context, html: str) -> list[Finding]:
    hosts: dict[str, int] = defaultdict(int)
    for src in IFRAME_RE.findall(html):
        absolute = urllib.parse.urljoin(ctx.base + "/", src)
        host = (urllib.parse.urlsplit(absolute).hostname or "").lower()
        if host and host != ctx.host.lower():
            hosts[host] += 1
    if not hosts:
        return []
    return [Finding(
        NAME, "Third-party iframes embedded", "INFO",
        "Embedded third-party frames can read or set cookies in their own origin and may "
        "receive user data through URL parameters or postMessage.",
        evidence=", ".join(f"{host} ({count})" for host, count in sorted(hosts.items())),
        remediation="Review each embed, restrict postMessage origins, and add a CSP frame-src allow-list.",
        url=ctx.base + "/",
    )]


def _host_matches(host: str, domains: set[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)
