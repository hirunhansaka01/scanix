"""
Credential exposure checks: leaked passwords, keys and hashes in
web-reachable configuration and dump files.
"""
from __future__ import annotations

import re

from core.config import CREDENTIAL_FILES, CREDENTIAL_KEYS
from core.context import Context
from core.report import Finding

NAME = "creds"
DESCRIPTION = "Leaked credentials in exposed config, env and dump files"

DUMP_PATHS = ["/backup.sql", "/db.sql", "/dump.sql", "/database.sql"]
DUMP_MAX_BYTES = 8 * 1024 * 1024

# key = value  |  key: value  |  define('KEY', 'value')
KV_PATTERNS = [
    re.compile(r"^\s*([A-Za-z0-9_\-\.]+)\s*=\s*(.+?)\s*$"),
    re.compile(r"^\s*[\"']?([A-Za-z0-9_\-\.]+)[\"']?\s*:\s*(.+?)\s*$"),
    re.compile(r"""define\s*\(\s*["']([A-Za-z0-9_\-\.]+)["']\s*,\s*["']([^"']*)["']\s*\)""", re.I),
    re.compile(r"""<\s*add\s+key=["']([^"']+)["']\s+value=["']([^"']*)["']""", re.I),
]

HASH_PATTERNS = [
    (r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt"),
    (r"\$apr1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}", "Apache MD5"),
    (r"\{SHA\}[A-Za-z0-9+/=]{28}", "SHA1 base64"),
    (r"\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}", "MD5 crypt"),
    (r"\$5\$[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{43}", "SHA256 crypt"),
    (r"\$6\$[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{86}", "SHA512 crypt"),
    (r"\$argon2(id|i|d)\$[^\s\"']+", "Argon2"),
]

PLACEHOLDERS = {
    "", "changeme", "change_me", "your_password", "password_here",
    "xxxxxxxx", "todo", "null", "none", "false", "true", "example",
    "your-password", "secret", "********",
}


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    found_any_file = False

    for path in CREDENTIAL_FILES:
        r = ctx.client.get(ctx.link(path))
        if r is None or r.status_code != 200:
            continue
        body = r.text or ""
        if not body or len(body) < 10:
            continue
        if ctx.client.looks_like_soft404(r):
            continue
        if "<html" in body[:200].lower() and "password" not in body.lower():
            continue

        pairs = _extract_pairs(body)
        hash_hits = _extract_hashes(body)

        if not pairs and not hash_hits:
            continue

        found_any_file = True
        for key, value in pairs:
            low_key = key.lower()
            is_admin_secret = "admin" in low_key and ("pass" in low_key or "pwd" in low_key)
            findings.append(Finding(
                module=NAME,
                title=(f"Admin password exposed in {path}" if is_admin_secret
                       else f"Credential exposed in {path}"),
                severity="CRITICAL",
                detail=(f"The value of {key} is readable from the public web root."
                        if is_admin_secret else f"{key} = {_mask(value)}"),
                evidence=f"{path}: {key}={value[:160]}",
                remediation=("Change the admin password now and remove the file."
                             if is_admin_secret else
                             "Remove the file from the web root, rotate the credential, and audit access logs."),
                url=ctx.link(path),
            ))

        for hash_value, kind in hash_hits:
            findings.append(Finding(
                module=NAME,
                title=f"Password hash exposed in {path}",
                severity="HIGH",
                detail=f"{kind} hash reachable. Offline cracking may recover the password.",
                evidence=f"{path}: {hash_value[:120]}",
                remediation="Remove the file from the web root and reset affected accounts.",
                url=ctx.link(path),
            ))

    dump_findings = _scan_dumps(ctx)
    if dump_findings:
        found_any_file = True
        findings.extend(dump_findings)

    if not found_any_file:
        findings.append(Finding(NAME, "No credentials exposed in checked files", "INFO",
                                f"Checked {len(CREDENTIAL_FILES)} known config/dump paths.",
                                url=ctx.base))
    return findings


# --------------------------------------------------------------------------
# SQL dump account extraction
# --------------------------------------------------------------------------
def _scan_dumps(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for path in DUMP_PATHS:
        text = _download_text(ctx, ctx.link(path))
        if not text or not _looks_sql(text):
            continue
        out.append(Finding(
            module=NAME,
            title=f"Database dump exposed: {path}",
            severity="CRITICAL",
            detail=f"{len(text):,} characters of SQL are downloadable.",
            evidence=text[:200].replace("\n", " "),
            remediation="Delete the dump, rotate every credential it contains, and audit access logs.",
            url=ctx.link(path),
        ))
        out.extend(_extract_accounts(ctx, path, text))
    return out


def _download_text(ctx: Context, url: str) -> str | None:
    try:
        r = ctx.client.session.get(
            url, timeout=ctx.client.timeout, stream=True,
            allow_redirects=False, verify=False,
        )
        if r.status_code != 200:
            r.close()
            return None
        chunks: list[bytes] = []
        total = 0
        for chunk in r.iter_content(65536):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= DUMP_MAX_BYTES:
                break
        r.close()
        data = b"".join(chunks)
        if not data:
            return None
        return data.decode("utf-8", "ignore")
    except Exception:
        return None


def _looks_sql(text: str) -> bool:
    head = text[:300].lower()
    if "<!doctype html" in head or "<html" in head:
        return False
    return any(k in text.lower() for k in (
        "insert into", "create table", "-- mysql dump", "drop table", "/*!40",
    ))


def _extract_accounts(ctx: Context, path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    insert_re = re.compile(
        r"INSERT\s+INTO\s+[`\"']?(\w*(?:user|admin|member|account|staff)\w*)[`\"']?"
        r"\s*(\(([^)]*)\))?\s*VALUES\s*(.+?);",
        re.I | re.S,
    )
    seen: set[str] = set()
    emitted = 0

    for match in insert_re.finditer(text):
        table = match.group(1)
        columns = []
        if match.group(3):
            columns = [c.strip().strip("`\"[]") for c in match.group(3).split(",")]
        values_blob = match.group(4)

        for row in _split_rows(values_blob):
            values = re.findall(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", row)
            flat = [a or b for a, b in values]
            if not flat:
                continue
            username = _pick_username(columns, flat)
            secret = _pick_secret(columns, flat, username)
            if not username and not secret:
                continue
            key = f"{username}|{secret}"
            if key in seen:
                continue
            seen.add(key)

            is_hash = bool(secret and _hash_kind(secret))
            severity = "CRITICAL" if secret and not is_hash else "HIGH"
            detail_bits = [f"table={table}"]
            if username:
                detail_bits.append(f"user={username}")
            if secret:
                detail_bits.append(f"password_hash={secret}" if is_hash else f"password={secret}")
            findings.append(Finding(
                module=NAME,
                title=f"Account exposed in dump: {username or table}",
                severity=severity,
                detail="; ".join(detail_bits),
                evidence=(f"{username or '?'} : {secret or 'no secret column'}" )[:200],
                remediation=(
                    "Reset the account password, invalidate sessions, and remove the dump. "
                    "Hashes can be cracked offline (hashcat -m 0/3200/1800) - assume compromise."
                    if is_hash else
                    "Plaintext credential exposed - reset it now and remove the dump."
                ),
                url=ctx.link(path),
            ))
            emitted += 1
            if emitted >= 15:
                return findings
    return findings


def _split_rows(blob: str) -> list[str]:
    rows: list[str] = []
    depth = 0
    quote = None
    start = 0
    i = 0
    while i < len(blob):
        ch = blob[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            if depth == 0:
                start = i + 1
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                rows.append(blob[start:i])
        i += 1
    return rows


def _pick_username(columns: list[str], values: list[str]) -> str | None:
    if columns:
        for idx, col in enumerate(columns):
            low = col.lower()
            if idx < len(values) and any(k in low for k in ("user", "login", "email", "account", "name")):
                if "pass" not in low:
                    return values[idx]
    # No column map: prefer a short login-like string over an email or a hash.
    for value in values:
        if not value or _hash_kind(value):
            continue
        if re.fullmatch(r"[A-Za-z0-9_.\-]{3,32}", value):
            return value
    for value in values:
        if re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", value):
            return value
    return None


def _pick_secret(columns: list[str], values: list[str], username: str | None) -> str | None:
    if columns:
        for idx, col in enumerate(columns):
            low = col.lower()
            if idx < len(values) and any(k in low for k in ("pass", "pwd", "hash", "secret")):
                return values[idx]
    for value in values:
        if _hash_kind(value):
            return value
    for value in values:
        if not value or value == username:
            continue
        if re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", value):
            continue
        if len(value) >= 6 and " " not in value:
            return value
    return None


def _hash_kind(value: str) -> str | None:
    for pattern, kind in HASH_PATTERNS:
        if re.fullmatch(pattern, value):
            return kind
    if value.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if value.startswith(("$apr1$", "$1$", "$5$", "$6$", "$argon2")):
        return "password hash"
    if re.fullmatch(r"[a-f0-9]{32}", value):
        return "MD5"
    if re.fullmatch(r"[a-f0-9]{40}", value):
        return "SHA1"
    if re.fullmatch(r"[a-f0-9]{64}", value):
        return "SHA256"
    return None


def _extract_pairs(body: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    seen = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "//", ";", "<!--")):
            continue
        for pattern in KV_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            key, value = m.group(1), _clean_value(m.group(2))
            low_key = key.lower()
            if not any(marker in low_key for marker in CREDENTIAL_KEYS):
                continue
            if value.lower() in PLACEHOLDERS:
                continue
            if len(value) < 3:
                continue
            # Skip references to env vars / constants rather than literal values.
            if re.fullmatch(r"[A-Z_][A-Z0-9_]{2,}", value):
                continue
            if value.startswith(("$", "${", "%(", "{{")):
                continue
            ident = (key, value)
            if ident in seen:
                continue
            seen.add(ident)
            pairs.append((key, value))
            break
    return pairs


def _extract_hashes(body: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    seen = set()
    for pattern, kind in HASH_PATTERNS:
        for m in re.finditer(pattern, body):
            value = m.group(0)
            if value in seen:
                continue
            seen.add(value)
            hits.append((value, kind))
            if len(hits) >= 5:
                return hits
    return hits


def _clean_value(value: str) -> str:
    value = value.strip().rstrip(",;")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 6) + value[-3:]
