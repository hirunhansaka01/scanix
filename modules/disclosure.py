"""Content-validated disclosure checks for sensitive files."""
from __future__ import annotations

import re

from core.config import DISCLOSURE_FILES
from core.context import Context
from core.report import Finding

NAME = "disclosure"
DESCRIPTION = "Sensitive file content validation (git, env, dumps, actuator)"

# Content markers that prove a file is real rather than an HTML error page.
VALIDATORS = {
    "/.git/HEAD": lambda t: t.startswith("ref:") or re.match(r"^[0-9a-f]{40}", t.strip()),
    "/.git/config": lambda t: "[core]" in t or "repositoryformatversion" in t,
    "/.svn/entries": lambda t: re.search(r"^\d+\s*$", t) or "dir" in t,
    "/.env": lambda t: bool(re.search(r"^[A-Z0-9_]+\s*=", t, re.M)),
    "/.env.local": lambda t: bool(re.search(r"^[A-Z0-9_]+\s*=", t, re.M)),
    "/.env.production": lambda t: bool(re.search(r"^[A-Z0-9_]+\s*=", t, re.M)),
    "/wp-config.php": lambda t: "DB_PASSWORD" in t or "DB_NAME" in t or "wp-settings" in t,
    "/config.php": lambda t: "${" in t or "password" in t.lower() or "<?" in t,
    "/composer.json": lambda t: '"name"' in t or '"require"' in t,
    "/composer.lock": lambda t: '"packages"' in t,
    "/package.json": lambda t: '"name"' in t and '"version"' in t,
    "/phpinfo.php": lambda t: "phpinfo()" in t or "PHP Version" in t,
    "/server-status": lambda t: "Apache Server Status" in t or "Server Status" in t,
    "/server-info": lambda t: "Apache Server Information" in t,
    "/Dockerfile": lambda t: "FROM " in t.upper(),
    "/docker-compose.yml": lambda t: "services:" in t,
    "/actuator/env": lambda t: '"propertySources"' in t or '"activeProfiles"' in t,
    "/actuator/heapdump": lambda t: len(t) > 500000,
    "/.bash_history": lambda t: bool(re.search(r"^(ls|cd|cat|sudo|ssh|git)\b", t, re.M)),
    "/.DS_Store": lambda t: "Bud1" in t[:32] or len(t) > 100,
    # Archives and dumps: require real file signatures, never an HTML page.
    "/backup.zip": lambda t: False,   # binary - handled by magic check
    "/site.zip": lambda t: False,
    "/www.zip": lambda t: False,
    "/backup.tar.gz": lambda t: False,
    "/backup.rar": lambda t: False,
    "/backup.sql": lambda t: _sql_text(t),
    "/db.sql": lambda t: _sql_text(t),
    "/dump.sql": lambda t: _sql_text(t),
    "/database.sql": lambda t: _sql_text(t),
}

BINARY_MAGIC = {
    "/backup.zip": b"PK\x03\x04",
    "/site.zip": b"PK\x03\x04",
    "/www.zip": b"PK\x03\x04",
    "/backup.tar.gz": b"\x1f\x8b",
    "/backup.rar": b"Rar!",
}

# Paths where an HTML response can never be the real file.
NEVER_HTML = {
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.env", "/.env.local",
    "/.env.production", "/wp-config.php", "/composer.lock", "/server-status",
    "/server-info", "/actuator/env", "/actuator/heapdump", "/.DS_Store",
    "/.bash_history", "/backend.sql", "/db.sql", "/dump.sql", "/database.sql",
    "/backup.zip", "/site.zip", "/www.zip", "/backup.tar.gz", "/backup.rar",
}

_OUTPUT_LEAK_PATTERNS = [
    (r"(?i)<title>index of /", "Directory listing enabled"),
    (r"(?i)sql syntax.*mysql", "Database error page exposed"),
    (r"(?i)stack trace", "Stack trace exposed"),
    (r"(?i)at [\w\.]+\([\w\.]+\.java:\d+\)", "Java stack trace exposed"),
    (r"(?i)Traceback \(most recent call last\)", "Python traceback exposed"),
    (r"(?i)Fatal error.*on line \d+", "PHP fatal error exposed"),
]


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    checked = 0
    ctx.client.calibrate_soft404(2)

    for path, (title, detail, severity) in DISCLOSURE_FILES.items():
        r = ctx.client.get(ctx.link(path))
        checked += 1
        if r is None or r.status_code != 200:
            continue
        if ctx.client.looks_like_soft404(r):
            continue
        body = r.text or ""
        content = r.content or b""
        ctype = (r.headers.get("content-type") or "").lower()

        # Binary files must carry their real magic bytes.
        if path in BINARY_MAGIC:
            magic = BINARY_MAGIC[path]
            if not content.startswith(magic):
                continue
            findings.append(Finding(
                module=NAME,
                title=f"Downloadable archive: {path}",
                severity=severity,
                detail="The file begins with a valid archive signature.",
                evidence=f"{len(content)} bytes, magic {magic!r}",
                remediation="Remove backups from the web root and block archive extensions.",
                url=ctx.link(path),
            ))
            continue

        # A file that should never be HTML is not real if the server returns HTML.
        if path in NEVER_HTML and "text/html" in ctype:
            continue

        validator = VALIDATORS.get(path)
        if validator is None:
            # Unknown file type: require a non-HTML content type at minimum.
            if "text/html" in ctype:
                continue
        elif not _safe_validate(validator, body):
            continue

        if path == "/.DS_Store" and "Bud1" not in content[:16].decode("latin-1", "ignore"):
            continue

        findings.append(Finding(
            module=NAME,
            title=f"{title}: {path}",
            severity=severity,
            detail=detail,
            evidence=_snippet(body),
            remediation=_fix_for(path),
            url=ctx.link(path),
        ))

    # Error page leakage on intentionally malformed requests.
    r = ctx.client.get(ctx.link("/scz-error-" + "x" * 40 + "%00'"))
    if r is not None:
        body = r.text or ""
        for pattern, label in _OUTPUT_LEAK_PATTERNS:
            if re.search(pattern, body):
                findings.append(Finding(
                    module=NAME,
                    title=f"Error output leakage: {label}",
                    severity="MEDIUM",
                    detail="Internal errors reach the client, aiding reconnaissance.",
                    evidence=_snippet(body),
                    remediation="Disable verbose errors in production; log them server-side only.",
                    url=ctx.base,
                ))
                break

    # Directory listing on the root of common folders
    for folder in ("/uploads/", "/images/", "/files/", "/assets/"):
        r = ctx.client.get(ctx.link(folder))
        checked += 1
        if r is not None and r.status_code == 200 and not ctx.client.looks_like_soft404(r):
            body = (r.text or "").lower()
            if "<title>index of" in body or "directory listing for" in body or "parent directory" in body:
                findings.append(Finding(
                    module=NAME,
                    title=f"Directory listing enabled: {folder}",
                    severity="MEDIUM",
                    detail="File names are browsable, easing data harvesting.",
                    evidence=_snippet(r.text or ""),
                    remediation="Disable autoindex (Nginx: autoindex off; Apache: Options -Indexes).",
                    url=ctx.link(folder),
                ))

    if not findings:
        findings.append(Finding(NAME, "No sensitive files validated", "INFO",
                                f"Checked {checked} paths with content validation.",
                                url=ctx.base))
    return findings


def _sql_text(text: str) -> bool:
    """A real SQL dump, not an HTML error page."""
    if len(text) < 50:
        return False
    head = text[:300].lower()
    if "<!doctype html" in head or "<html" in head:
        return False
    low = text.lower()
    return any(k in low for k in (
        "insert into", "create table", "-- mysql dump", "drop table",
        "/*!40", "postgresql database dump", "sqlite format",
    ))


def _safe_validate(fn, text: str) -> bool:
    try:
        return bool(fn(text))
    except Exception:
        return False


def _snippet(body: str, limit: int = 240) -> str:
    clean = re.sub(r"\s+", " ", (body or "").strip())
    return clean[:limit]


def _fix_for(path: str) -> str:
    if path.startswith("/.git") or path.startswith("/.svn"):
        return "Remove VCS metadata from the web root; block dotfiles at the proxy."
    if path.startswith("/.env") or "config" in path:
        return "Remove the file from the web root and rotate any exposed secrets."
    if path.endswith((".zip", ".gz", ".sql")):
        return "Delete backups from the web root and block archive extensions."
    if path.startswith("/actuator"):
        return "Disable or authenticate Spring Actuator endpoints."
    return "Restrict the resource to trusted networks and remove from the public root."
