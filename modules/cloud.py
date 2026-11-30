"""Cloud backend and storage configuration exposed in client-side code.

The checks are passive: they inspect HTML and JavaScript that the site already
serves. No bucket, database or cloud API is queried.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from core.context import Context
from core.report import Finding

NAME = "cloud"
DESCRIPTION = "Firebase/Supabase config, service keys and public storage references"

FIREBASE_FIELD_RE = re.compile(
    r"""(apiKey|authDomain|projectId|storageBucket|messagingSenderId|appId|databaseURL)"""
    r"""\s*[:=]\s*["']([^"']+)["']""",
    re.I,
)
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9-]+)\.supabase\.co", re.I)
SUPABASE_KEY_RE = re.compile(
    r"(?:SUPABASE_(?:ANON|SERVICE_ROLE)_KEY|supabase(?:Key|AnonKey))\s*[:=]\s*"
    r"""["'](eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)["']""",
    re.I,
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
COGNITO_RE = re.compile(r"\b[a-z]{2}-[a-z]+-\d:[0-9a-f-]{36}\b", re.I)
SERVICE_ROLE_RE = re.compile(r"\bSUPABASE_SERVICE_ROLE_KEY\b|\bservice_role\b", re.I)
SERVICE_ACCOUNT_RE = re.compile(
    r"""["']type["']\s*:\s*["']service_account["']|"""
    r"""client_email["']?\s*[:=]\s*["'][^"']+@[^"']+\.iam\.gserviceaccount\.com["']""",
    re.I,
)
FIREBASE_PRIVATE_RE = re.compile(
    r"""["']private_key["']\s*:\s*["']-----BEGIN (?:RSA )?PRIVATE KEY-----""",
    re.I,
)

STORAGE_PATTERNS = (
    (re.compile(r"https://([a-z0-9.-]+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", re.I),
     "AWS S3"),
    (re.compile(r"https://storage\.googleapis\.com/([^/\"'?#\s]+)", re.I),
     "Google Cloud Storage"),
    (re.compile(r"https://([a-z0-9-]+)\.blob\.core\.windows\.net/([^/\"'?#\s]+)", re.I),
     "Azure Blob Storage"),
    (re.compile(r"https://([a-z0-9-]+)\.supabase\.co/storage/v1/object/public/([^/\"'?#\s]+)",
                re.I), "Supabase Storage"),
    (re.compile(r"https://firebasestorage\.googleapis\.com/v0/b/([^/\"'?#\s]+)", re.I),
     "Firebase Storage"),
)


def run(ctx: Context) -> list[Finding]:
    html = ctx.ensure_homepage()
    if not html:
        return [Finding(NAME, "Cloud configuration audit skipped", "INFO",
                        "No homepage HTML available.", url=ctx.base)]

    # jsscan runs earlier in the default order and caches the combined
    # home-page + same-origin script text. Standalone runs still work with HTML.
    payload = ctx.shared.get("client_payload") or html
    payload = payload.replace("\\/", "/")
    findings: list[Finding] = []

    findings.extend(_firebase(ctx, payload))
    findings.extend(_supabase(ctx, payload))
    findings.extend(_cognito(ctx, payload))
    findings.extend(_storage(ctx, payload))
    findings.extend(_dangerous_keys(ctx, payload))

    if not findings:
        findings.append(Finding(
            NAME, "No common cloud backend configuration found", "INFO",
            "No Firebase, Supabase, Cognito or public storage reference was visible in the "
            "home page and same-origin scripts.",
            url=ctx.base + "/",
        ))
    return findings


# ----------------------------------------------------------------------
def _firebase(ctx: Context, text: str) -> list[Finding]:
    fields = {key.lower(): value for key, value in FIREBASE_FIELD_RE.findall(text)}
    if not fields:
        return []
    if not any(key in fields for key in ("projectid", "authdomain", "appid")):
        return []
    project = fields.get("projectid") or fields.get("authdomain") or "unknown"
    bucket = fields.get("storagebucket") or "not set"
    database = fields.get("databaseurl") or "not set"
    return [Finding(
        NAME, "Firebase client configuration exposed", "INFO",
        "Firebase client configuration is visible in the browser, which is normal for this "
        "architecture. Security depends entirely on Firebase Security Rules and Storage "
        "Rules; the client config is not a server secret.",
        evidence=(
            f"project={project}; storageBucket={bucket}; databaseURL={database}; "
            f"apiKey={_mask(fields.get('apikey', ''))}"
        ),
        remediation=(
            "Review Firestore, Realtime Database and Storage rules with the Firebase Rules "
            "Playground. Deny by default and test unauthenticated reads/writes."
        ),
        url=ctx.base + "/",
        confidence="firm",
        references=[
            "https://firebase.google.com/docs/rules",
            "https://firebase.google.com/docs/storage/security",
        ],
    )]


def _supabase(ctx: Context, text: str) -> list[Finding]:
    findings: list[Finding] = []
    projects = sorted(set(SUPABASE_URL_RE.findall(text)))
    keys = SUPABASE_KEY_RE.findall(text)
    roles: dict[str, str] = {}
    for token in keys:
        role = _jwt_role(token)
        if role:
            roles[role] = token

    for token in JWT_RE.findall(text):
        role = _jwt_role(token)
        if role:
            roles.setdefault(role, token)

    if projects:
        findings.append(Finding(
            NAME, "Supabase project URL exposed", "INFO",
            "The browser can see the Supabase project URL. The anon key is designed to be "
            "public, but only when Row Level Security is enabled on every table.",
            evidence=", ".join(projects[:5]),
            remediation=(
                "Enable RLS on every exposed table, test with the anon key, and never ship "
                "the service_role key to a browser."
            ),
            url=ctx.base + "/",
            references=["https://supabase.com/docs/guides/database/postgres/row-level-security"],
        ))

    if "service_role" in roles:
        findings.append(Finding(
            NAME, "Supabase service_role key exposed in client code", "CRITICAL",
            "The service_role JWT bypasses Row Level Security and usually has full database "
            "access. Anyone who can read the page can use it.",
            evidence=f"role=service_role; key={_mask(roles['service_role'])}",
            remediation=(
                "Remove the key from the client immediately, rotate it in the Supabase "
                "dashboard, and audit database logs for unexpected access."
            ),
            url=ctx.base + "/",
            confidence="firm",
            references=["https://supabase.com/docs/guides/api/api-keys"],
        ))
    elif "anon" in roles and projects:
        findings.append(Finding(
            NAME, "Supabase anon key exposed in client code", "INFO",
            "The anon key is expected in browser clients, but it is only safe when RLS is "
            "enforced on every table and storage bucket.",
            evidence=f"role=anon; key={_mask(roles['anon'])}",
            remediation="Enable RLS and test every table and bucket with the anon key.",
            url=ctx.base + "/",
            confidence="firm",
            references=["https://supabase.com/docs/guides/database/postgres/row-level-security"],
        ))

    if "SUPABASE_SERVICE_ROLE_KEY" in text.upper():
        findings.append(Finding(
            NAME, "Supabase service-role variable name exposed", "HIGH",
            "The client bundle contains the service-role variable name. Even if the value is "
            "blank or injected at build time, this usually means a server secret reached the "
            "front-end build.",
            evidence=_context(text, "SUPABASE_SERVICE_ROLE_KEY"),
            remediation="Move server-only variables out of client bundles and rotate the key.",
            url=ctx.base + "/",
            confidence="likely",
        ))
    return findings


def _cognito(ctx: Context, text: str) -> list[Finding]:
    pools = sorted(set(COGNITO_RE.findall(text)))
    if not pools:
        return []
    return [Finding(
        NAME, "AWS Cognito identity pool ID exposed", "INFO",
        "Cognito identity pool IDs are public by design, but the unauthenticated IAM role "
        "must be tightly scoped. A permissive role can grant access to other AWS resources.",
        evidence=", ".join(pools[:5]),
        remediation="Review the unauthenticated role policy and disable guest access if unused.",
        url=ctx.base + "/",
        references=["https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html"],
    )]


def _storage(ctx: Context, text: str) -> list[Finding]:
    found: dict[str, set[str]] = {}
    for pattern, provider in STORAGE_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            found.setdefault(provider, set()).add(value)
    if not found:
        return []
    evidence = []
    for provider, urls in sorted(found.items()):
        for url in sorted(urls)[:3]:
            evidence.append(f"{provider}: {url}")
    return [Finding(
        NAME, "Public cloud storage reference exposed", "INFO",
        "The page references cloud storage URLs. Public object URLs are fine for marketing "
        "assets, but customer documents, exports and backups must not be publicly readable.",
        evidence="\n".join(evidence[:12]),
        remediation=(
            "Block public bucket access by default, use short-lived signed URLs for private "
            "objects, and review object-level permissions and retention."
        ),
        url=ctx.base + "/",
        references=[
            "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
            "https://cloud.google.com/storage/docs/access-control",
        ],
    )]


def _dangerous_keys(ctx: Context, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if SERVICE_ACCOUNT_RE.search(text):
        findings.append(Finding(
            NAME, "Cloud service-account credential in client code", "CRITICAL",
            "A service-account JSON structure or IAM service-account email is visible in the "
            "browser. Service-account credentials are server-side secrets.",
            evidence=_context(text, "service_account"),
            remediation="Remove the credential from the client, rotate it, and use a backend "
                        "with least-privilege IAM.",
            url=ctx.base + "/",
            confidence="firm",
        ))
    if FIREBASE_PRIVATE_RE.search(text):
        findings.append(Finding(
            NAME, "Firebase private key in client code", "CRITICAL",
            "A private key was found next to Firebase configuration. It can be used to "
            "authenticate as a service account.",
            evidence=_context(text, "private_key"),
            remediation="Revoke the service-account key, remove it from the bundle, and "
                        "rotate all dependent secrets.",
            url=ctx.base + "/",
            confidence="firm",
        ))
    if SERVICE_ROLE_RE.search(text) and "SUPABASE_SERVICE_ROLE_KEY" not in text.upper():
        # The Supabase-specific path reports the variable name; this catches
        # other frameworks that use the same service-role concept.
        findings.append(Finding(
            NAME, "Service-role secret referenced in client code", "HIGH",
            "A service-role secret name is present in browser code. Verify that the value "
            "is not shipped to users.",
            evidence=_context(text, "service_role"),
            remediation="Move service-role secrets to the server and rotate them.",
            url=ctx.base + "/",
            confidence="possible",
        ))
    return findings


def _jwt_role(token: str) -> str:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, TypeError, KeyError, binascii.Error):
        return ""
    role = data.get("role")
    return str(role).lower() if role else ""


def _mask(value: str) -> str:
    if not value:
        return "not set"
    if len(value) <= 12:
        return value[:4] + "..."
    return value[:8] + "..." + value[-4:]


def _context(text: str, needle: str, limit: int = 180) -> str:
    low = text.lower()
    index = low.find(needle.lower())
    if index < 0:
        return needle
    start = max(0, index - 60)
    end = min(len(text), index + len(needle) + 90)
    snippet = re.sub(r"\s+", " ", text[start:end])
    snippet = re.sub(
        r"-----BEGIN[^-]+-----.*?(?:-----END[^-]+-----|$)",
        "[private key redacted]", snippet, flags=re.S,
    )
    snippet = re.sub(r"eyJ[A-Za-z0-9_.-]{20,}", "[jwt redacted]", snippet)
    return snippet[:limit]
