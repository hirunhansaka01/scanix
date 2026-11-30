"""
SCANIX - shared scan context passed to every module.
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .http import Client


@dataclass
class Context:
    url: str
    client: Client
    args: Any = None
    scheme: str = "http"
    host: str = ""
    port: int = 80
    domain: str = ""
    homepage: str = ""
    opsec_active: bool = False
    allow_direct: bool = False
    shared: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)

    @classmethod
    def build(cls, url: str, client: Client, args: Any = None) -> "Context":
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or parsed.netloc
        port = parsed.port or (443 if scheme == "https" else 80)
        domain = _registrable(host)
        return cls(
            url=url.rstrip("/"),
            client=client,
            args=args,
            scheme=scheme,
            host=host,
            port=port,
            domain=domain,
        )

    @property
    def base(self) -> str:
        port_part = ""
        if (self.scheme == "http" and self.port != 80) or (
            self.scheme == "https" and self.port != 443
        ):
            port_part = f":{self.port}"
        return f"{self.scheme}://{self.host}{port_part}"

    def link(self, path: str) -> str:
        return f"{self.base}/{path.lstrip('/')}"

    def ensure_homepage(self) -> str:
        """Fetch and cache the homepage if a module needs it standalone."""
        if not self.homepage:
            r = self.client.get(self.base + "/")
            if r is not None:
                self.homepage = r.text or ""
        return self.homepage


def _registrable(host: str) -> str:
    """Best-effort registrable domain (handles common multi-part TLDs)."""
    if not host:
        return ""
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    known_second_level = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.nz", "co.za", "com.br", "com.cn", "com.mx", "co.jp", "co.in",
        "com.tr", "com.sg", "com.hk", "com.tw", "co.kr",
    }
    last_two = ".".join(parts[-2:])
    if last_two in known_second_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
