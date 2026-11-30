"""Scan options shared by the CLI and the desktop UI."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields

from .config import DEFAULT_THREADS
from .registry import PROFILES
from .report import DEFAULT_FORMATS
from .util import parse_basic, parse_cookies, parse_headers


def _as_float(value, default=None) -> float | None:
    """Accept numbers or numeric strings; blank/invalid values use default."""
    if value is None or isinstance(value, bool):
        return default
    try:
        text = str(value).strip()
        if not text:
            return default
        return float(text)
    except (TypeError, ValueError):
        return default


def _as_int(value, default=None) -> int | None:
    number = _as_float(value, None)
    if number is None:
        return default
    return int(number)


@dataclass
class ScanOptions:
    # Target and tool selection
    url: str = ""
    modules: list[str] = field(default_factory=list)
    quick: bool = False
    external: bool = True
    external_tools: list[str] = field(default_factory=list)  # empty = all installed
    profile: str = "normal"

    # Pacing
    max_rps: float | None = None
    delay: float | None = None
    jitter: float | None = None
    burst: float | None = None
    retries: int | None = None
    retry_after_cap: float = 30.0
    trip_after: int = 5
    timeout: float = 8.0
    threads: int = DEFAULT_THREADS

    # Egress / privacy
    proxies: list[str] = field(default_factory=list)
    proxy_file: str | None = None
    tor: bool = False
    allow_direct: bool = False
    rotate_on_block: bool = False
    random_ua: bool = False
    user_agent: str | None = None
    vercel_bypass: str | None = None

    # Request identity / auth
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    bearer: str | None = None
    basic: tuple[str, str] | None = None
    allow_subdomains: bool = False

    # Scan behaviour
    redact: bool = False
    verbose: bool = False
    brute_login: bool = False
    max_attempts: int = 300
    wordlist: str | None = None
    userlist: str | None = None
    wordlist_paths: str | None = None

    # Report output (used by the UI; the CLI resolves its own flags)
    formats: list[str] = field(default_factory=lambda: list(DEFAULT_FORMATS))
    output_dir: str = "reports"
    open_report: bool = True
    baseline: str | None = None
    fail_on: str = "none"

    def __post_init__(self) -> None:
        """Normalize UI/CLI values before the engine starts.

        CustomTkinter entries produce strings. Blank optional fields must stay
        ``None`` rather than becoming ``""`` and crashing pacing setup.
        """
        self.max_rps = _as_float(self.max_rps, None)
        self.delay = _as_float(self.delay, None)
        self.jitter = _as_float(self.jitter, None)
        self.burst = _as_float(self.burst, None)
        self.retries = _as_int(self.retries, None)
        if self.max_rps is not None and self.max_rps <= 0:
            self.max_rps = None
        if self.delay is not None and self.delay < 0:
            self.delay = None
        if self.jitter is not None and self.jitter < 0:
            self.jitter = None
        if self.burst is not None and self.burst <= 0:
            self.burst = None
        if self.retries is not None and self.retries < 0:
            self.retries = None
        self.retry_after_cap = _as_float(self.retry_after_cap, 30.0)
        if self.retry_after_cap is None or self.retry_after_cap < 0:
            self.retry_after_cap = 30.0
        self.trip_after = _as_int(self.trip_after, 5)
        if self.trip_after is None or self.trip_after < 0:
            self.trip_after = 5
        self.timeout = _as_float(self.timeout, 8.0)
        if self.timeout is None or self.timeout <= 0:
            self.timeout = 8.0
        self.threads = _as_int(self.threads, DEFAULT_THREADS)
        if self.threads is None or self.threads < 1:
            self.threads = DEFAULT_THREADS
        self.max_attempts = _as_int(self.max_attempts, 300)
        if self.max_attempts is None or self.max_attempts < 1:
            self.max_attempts = 300
        if isinstance(self.formats, str):
            self.formats = [item.strip().lower() for item in self.formats.split(",")
                            if item.strip()]
        if not self.formats:
            self.formats = list(DEFAULT_FORMATS)
        if self.modules is None:
            self.modules = []

    @classmethod
    def from_namespace(cls, ns) -> "ScanOptions":
        """Build options from an argparse namespace without leaking CLI-only keys."""
        data: dict = {}
        for item in fields(cls):
            if hasattr(ns, item.name):
                data[item.name] = getattr(ns, item.name)

        modules = data.get("modules")
        if isinstance(modules, str):
            data["modules"] = [m.strip() for m in modules.split(",") if m.strip()]
        elif modules is None:
            data["modules"] = []

        if hasattr(ns, "proxy") and ns.proxy:
            data["proxies"] = [ns.proxy]

        if hasattr(ns, "header"):
            data["headers"] = parse_headers(ns.header)
        if hasattr(ns, "cookie"):
            data["cookies"] = parse_cookies(ns.cookie)
        if hasattr(ns, "basic"):
            data["basic"] = parse_basic(ns.basic)

        external_tools = data.get("external_tools")
        if isinstance(external_tools, str):
            data["external_tools"] = [t.strip() for t in external_tools.split(",") if t.strip()]

        formats = data.get("formats")
        if isinstance(formats, str):
            data["formats"] = [f.strip().lower() for f in formats.split(",") if f.strip()]
        elif not formats:
            data["formats"] = list(DEFAULT_FORMATS)

        if not data.get("vercel_bypass"):
            data["vercel_bypass"] = os.environ.get("VERCEL_PROTECTION_BYPASS")

        valid = {item.name for item in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in valid})

    # ------------------------------------------------------------------
    def pacing(self) -> tuple[float, float, int]:
        profile = PROFILES.get(self.profile, PROFILES["normal"])
        max_rps = _as_float(self.max_rps, None)
        delay = _as_float(self.delay, None)
        if max_rps is not None and max_rps > 0:
            rps = max_rps
        elif delay is not None and delay >= 0:
            rps = 1.0 / max(0.001, delay)
        else:
            rps = _as_float(profile["rps"], 10.0) or 10.0
        jitter = _as_float(self.jitter, None)
        if jitter is None:
            jitter = _as_float(profile["jitter"], 0.0) or 0.0
        retries = _as_int(self.retries, None)
        if retries is None:
            retries = _as_int(profile["retries"], 0) or 0
        return max(0.05, min(100.0, rps)), max(0.0, jitter), max(0, retries)

    def request_headers(self) -> dict[str, str]:
        headers = dict(self.headers)
        if self.vercel_bypass:
            headers["x-vercel-protection-bypass"] = self.vercel_bypass
        return headers

    def proxy_pool(self) -> tuple[list[str], str | None]:
        pool = [p for p in self.proxies if p]
        if not self.proxy_file:
            return pool, None
        try:
            with open(self.proxy_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        pool.append(line)
        except OSError as exc:
            return pool, f"cannot read proxy file: {exc}"
        return pool, None

    def has_auth(self) -> bool:
        return bool(self.bearer or self.basic or self.cookies or self.headers)
