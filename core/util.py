"""Small shared helpers used by the CLI, the scanner API and the UI."""
from __future__ import annotations

import os
import re
import time
import urllib.parse


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("empty URL")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("only http and https are supported")
    if not parsed.hostname:
        raise ValueError("URL has no host")
    return raw.rstrip("/")


def safe_host(url: str) -> str:
    host = urllib.parse.urlsplit(url).hostname or "target"
    return re.sub(r"[^A-Za-z0-9._-]", "_", host)


def default_report_base(url: str, base_dir: str) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    reports_dir = os.path.join(base_dir, "reports")
    try:
        os.makedirs(reports_dir, exist_ok=True)
    except OSError:
        fallback = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        # Keep the legacy folder so existing fallback reports stay discoverable.
        reports_dir = os.path.join(fallback, "SiteCheck", "reports")
        os.makedirs(reports_dir, exist_ok=True)
    return os.path.join(reports_dir, f"scanix_{safe_host(url)}_{stamp}")


def parse_headers(items) -> dict[str, str]:
    """Accept a dict or a list of NAME:VALUE strings."""
    if isinstance(items, dict):
        return {str(k): str(v) for k, v in items.items()}
    out: dict[str, str] = {}
    for item in items or []:
        if ":" in item:
            name, value = item.split(":", 1)
            name = name.strip()
            if name:
                out[name] = value.strip()
    return out


def parse_cookies(items) -> dict[str, str]:
    """Accept a dict, repeated NAME=VALUE items, or a full Cookie header."""
    if isinstance(items, dict):
        return {str(k): str(v) for k, v in items.items()}
    out: dict[str, str] = {}
    for item in items or []:
        raw = str(item).strip()
        if raw.lower().startswith("cookie:"):
            raw = raw.split(":", 1)[1]
        for part in raw.split(";"):
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            name = name.strip()
            if name:
                out[name] = value.strip()
    return out


def parse_basic(raw: str | None) -> tuple[str, str] | None:
    if not raw or ":" not in raw:
        return None
    user, password = raw.split(":", 1)
    return (user, password)
