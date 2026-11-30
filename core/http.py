"""
SCANIX - HTTP client with adaptive pacing, block-aware retries, scoped
crawling, optional proxy rotation and stable browser identity.

OPSEC:
- every request can rotate through a proxy pool
- Tor circuits can be renewed on demand (see core.opsec.tor_newnym)
- User-Agent can be held stable or rotated per request
- jitter breaks fixed timing patterns
- DNS resolution stays remote for socks5h proxies (no local leak)

The governor is politeness-first: when a target answers 429 / 503 / bot-check
403 the client backs off and honours Retry-After instead of hammering through
the limit.
"""
from __future__ import annotations

import random
import threading
import time
import urllib.parse

import requests
import urllib3

from .config import DEFAULT_UA, REQUEST_TIMEOUT, USER_AGENTS
from .limiter import Governor, retry_after_seconds

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BLOCK_HINTS = (
    "rate limit", "too many requests", "just a moment", "attention required",
    "access denied", "checkpoint", "captcha", "blocked", "forbidden",
    "security check", "cloudflare", "sucuri", "akamai", "imperva",
)


class Client:
    def __init__(
        self,
        base_url: str,
        timeout: float = REQUEST_TIMEOUT,
        delay: float = 0.05,
        proxy: str | None = None,
        user_agent: str = DEFAULT_UA,
        proxies: list[str] | None = None,
        random_ua: bool = False,
        jitter: float = 0.0,
        *,
        max_rps: float | None = None,
        burst: float | None = None,
        retries: int = 2,
        backoff_factor: float = 1.6,
        respect_retry_after: bool = True,
        retry_after_cap: float = 120.0,
        trip_after: int = 5,
        rotate_callback=None,
        extra_headers: dict | None = None,
        cookies: dict | None = None,
        bearer_token: str | None = None,
        basic_auth: tuple[str, str] | None = None,
        allowed_hosts: set[str] | None = None,
        allow_subdomains: bool = False,
        enforce_scope: bool = False,
        cancel_event=None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self.jitter = max(0.0, jitter)
        self.random_ua = random_ua
        self._lock = threading.Lock()
        self._soft404_bodies: list[bytes] = []
        self._rotate_callback = rotate_callback
        self._cancel_event = cancel_event

        pool = list(proxies or [])
        if proxy:
            pool.append(proxy)
        self._proxies = pool
        self._proxy_idx = 0
        self.proxy_used: str | None = None

        if max_rps is None:
            max_rps = (1.0 / delay) if delay and delay > 0 else 20.0
        self.governor = Governor(
            max_rps=max_rps,
            burst=burst,
            jitter=jitter,
            max_retries=retries,
            backoff_factor=backoff_factor,
            respect_retry_after=respect_retry_after,
            retry_after_cap=retry_after_cap,
        )
        self._trip_after = max(1, int(trip_after))
        self._consecutive_blocks = 0
        self.blocked = False
        self.block_reason = ""
        self.stats = {
            "requests": 0,
            "responses": 0,
            "blocks": 0,
            "retries": 0,
            "errors": 0,
            "bytes": 0,
            "rotations": 0,
        }

        parsed = urllib.parse.urlsplit(self.base_url)
        self._base_host = (parsed.hostname or "").lower()
        self._allowed_hosts = {h.lower() for h in (allowed_hosts or set())}
        self._allowed_hosts.add(self._base_host)
        self._allow_subdomains = bool(allow_subdomains)
        self._enforce_scope = bool(enforce_scope)
        self._root_domain = _registrable(self._base_host)

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Cache-Control": "no-cache",
            "Connection": "close",
        })
        if extra_headers:
            self.session.headers.update(extra_headers)
        if cookies:
            self.session.cookies.update(cookies)
        if bearer_token:
            self.session.headers["Authorization"] = f"Bearer {bearer_token}"
        if basic_auth:
            self.session.auth = basic_auth

    # ------------------------------------------------------------------
    def _next_proxy(self) -> str | None:
        if not self._proxies:
            return None
        with self._lock:
            proxy = self._proxies[self._proxy_idx % len(self._proxies)]
            self._proxy_idx += 1
            self.proxy_used = proxy
            return proxy

    @property
    def proxies(self) -> list[str]:
        return list(self._proxies)

    @property
    def max_rps(self) -> float:
        return self.governor.max_rps

    # ------------------------------------------------------------------
    def _in_scope(self, url: str) -> bool:
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        if not host:
            return False
        if host in self._allowed_hosts:
            return True
        if self._allow_subdomains and self._root_domain:
            return host == self._root_domain or host.endswith("." + self._root_domain)
        return False

    @staticmethod
    def _looks_blocked(resp: requests.Response) -> bool:
        if resp.status_code != 403:
            return False
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" not in ctype and "application/json" not in ctype:
            return False
        try:
            body = (resp.content or b"")[:4096].decode("utf-8", "ignore").lower()
        except Exception:
            return False
        return any(hint in body for hint in BLOCK_HINTS)

    def _rotate(self, reason: str) -> None:
        if not self._rotate_callback:
            return
        try:
            if self._rotate_callback(reason):
                with self._lock:
                    self.stats["rotations"] += 1
        except Exception:
            pass

    def _send(self, method: str, url: str, **kwargs) -> requests.Response | None:
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        kwargs.setdefault("verify", False)

        proxy = self._next_proxy()
        if proxy:
            kwargs.setdefault("proxies", {"http": proxy, "https": proxy})

        headers = dict(kwargs.get("headers") or {})
        if self.random_ua:
            headers.setdefault("User-Agent", random.choice(USER_AGENTS))
        if headers:
            kwargs["headers"] = headers

        try:
            return self.session.request(method, url, **kwargs)
        except requests.RequestException:
            return None

    def request(self, method: str, url: str, *, scope: bool = True, **kwargs) -> requests.Response | None:
        """
        Perform a request with governor pacing and block-aware retries.

        Set scope=False for infrastructure lookups (DoH, IP echo) that live
        outside the target host.
        """
        if scope and self._enforce_scope and not self._in_scope(url):
            return None
        if self.blocked and scope:
            return None
        if self._cancel_event is not None and self._cancel_event.is_set():
            return None

        attempt = 0
        while True:
            if self._cancel_event is not None and self._cancel_event.is_set():
                return None
            self.governor.acquire()
            with self._lock:
                self.stats["requests"] += 1

            resp = self._send(method, url, **kwargs)

            if resp is None:
                with self._lock:
                    self.stats["errors"] += 1
                if attempt < self.governor.max_retries:
                    attempt += 1
                    self.governor.note_retry()
                    time.sleep(min(2 ** (attempt - 1), 5))
                    continue
                return None

            with self._lock:
                self.stats["responses"] += 1
                self.stats["bytes"] += int(resp.headers.get("Content-Length") or 0)

            code = resp.status_code

            # A bot-check 403 is a persistent challenge, not a rate-limit
            # window. Retrying it just burns time and produces false findings
            # from the challenge page, so trip the breaker immediately.
            if code == 403 and self._looks_blocked(resp):
                with self._lock:
                    self.stats["blocks"] += 1
                    self.stats["tripped"] = 1
                self.blocked = True
                self.block_reason = "bot check"
                return None

            if code in (429, 503):
                ra = retry_after_seconds(resp.headers)
                reason = "rate limit" if code == 429 else "service unavailable"
                self.governor.penalise(code, ra, reason=reason)
                with self._lock:
                    self.stats["blocks"] += 1
                    self._consecutive_blocks += 1
                    tripped = self._consecutive_blocks >= self._trip_after
                    if tripped:
                        self.stats["tripped"] = 1
                if tripped:
                    self.blocked = True
                    self.block_reason = reason
                    return None
                if attempt < self.governor.max_retries:
                    attempt += 1
                    self.governor.note_retry()
                    with self._lock:
                        self.stats["retries"] += 1
                    self._rotate(reason)
                    # governor.acquire() waits out the Retry-After window.
                    continue
                return None

            with self._lock:
                self._consecutive_blocks = 0
            self.governor.reward(code)
            return resp

    def get(self, url: str | None = None, **kwargs) -> requests.Response | None:
        return self.request("GET", url or self.base_url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response | None:
        return self.request("POST", url, **kwargs)

    # ------------------------------------------------------------------
    def calibrate_soft404(self, samples: int = 3) -> None:
        """Collect bodies of random non-existent paths to identify soft 404s."""
        for i in range(samples):
            probe = f"{self.base_url}/scz-{int(time.time() * 1000)}-{i}"
            r = self.get(probe)
            if r is not None and r.status_code == 200:
                self._soft404_bodies.append(r.content[:4096])

    def looks_like_soft404(self, response: requests.Response) -> bool:
        if response.status_code == 404:
            return True
        if response.status_code != 200:
            return False
        body = response.content[:4096]
        for sample in self._soft404_bodies:
            if body == sample:
                return True
            if sample and abs(len(body) - len(sample)) < 5:
                return True
        return False

    def summary(self) -> dict:
        # Client counters are authoritative; the governor snapshot adds pacing
        # details without clobbering block counts.
        out = dict(self.governor.snapshot())
        out.update(self.stats)
        out["max_rps"] = self.governor.max_rps
        out["total_sleep_seconds"] = round(self.governor.total_sleep, 2)
        out["proxies"] = len(self._proxies)
        if not self._proxies:
            out["egress"] = "direct"
        elif any("127.0.0.1:9050" in p for p in self._proxies):
            out["egress"] = "tor"
        else:
            out["egress"] = f"proxy-pool ({len(self._proxies)})"
        out["blocked"] = self.blocked
        if self.blocked:
            out["block_reason"] = self.block_reason
        out["soft404_samples"] = len(self._soft404_bodies)
        return out


def join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def with_param(url: str, name: str, value: str) -> str:
    """Return url with name replaced/added and value set."""
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query = [(k, v) for (k, v) in query if k != name]
    query.append((name, value))
    new_query = urllib.parse.urlencode(query)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, "")
    )


def get_params(url: str) -> list[str]:
    parsed = urllib.parse.urlsplit(url)
    return [k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]


def _registrable(host: str) -> str:
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    known = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.nz", "co.za", "com.br", "com.cn", "com.mx", "co.jp", "co.in",
        "com.tr", "com.sg", "com.hk", "com.tw", "co.kr",
    }
    if ".".join(parts[-2:]) in known:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
