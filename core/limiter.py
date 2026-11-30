"""
SCANIX - adaptive request governor.

Keeps the scanner below the target's rate limits instead of fighting them:

  * token-bucket pacing (requests per second + burst)
  * jitter to break fixed timing patterns
  * automatic cool-down when the target answers 429 / 503 / bot-check 403
  * Retry-After support (capped)
  * exponential backoff for repeated blocks
  * counters exposed to the report

This is a politeness layer first and a retry layer second. Volume is capped on
purpose: staying under the threshold beats burning an IP against it.
"""
from __future__ import annotations

import random
import threading
import time

BLOCK_CODES = {403, 429, 503}
RETRY_CODES = {429, 502, 503, 504}


class Governor:
    def __init__(
        self,
        max_rps: float = 20.0,
        burst: float | None = None,
        jitter: float = 0.0,
        max_retries: int = 2,
        backoff_factor: float = 1.6,
        max_backoff: float = 60.0,
        respect_retry_after: bool = True,
        retry_after_cap: float = 120.0,
    ):
        # Hard ceiling keeps a shared build from becoming a flood tool even if
        # someone passes --max-rps 100000.
        self.max_rps = min(100.0, max(0.05, float(max_rps)))
        self.burst = max(1.0, float(burst)) if burst else max(1.0, self.max_rps * 2)
        self.jitter = max(0.0, float(jitter))
        self.max_retries = max(0, int(max_retries))
        self.backoff_factor = max(1.0, float(backoff_factor))
        self.max_backoff = max(1.0, float(max_backoff))
        self.respect_retry_after = bool(respect_retry_after)
        self.retry_after_cap = max(1.0, float(retry_after_cap))

        self._lock = threading.Lock()
        self._tokens = self.burst
        self._refill_at = time.monotonic()
        self._blocked_until = 0.0
        self._consecutive_blocks = 0

        self.requests = 0
        self.blocks = 0
        self.retries = 0
        self.total_sleep = 0.0
        self.last_status: int | None = None
        self.last_block_reason: str = ""

    # ------------------------------------------------------------------
    def acquire(self) -> None:
        """Block until the governor allows one more request."""
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._refill_at
                self._refill_at = now
                self._tokens = min(self.burst, self._tokens + elapsed * self.max_rps)
                block_wait = max(0.0, self._blocked_until - now)

            if block_wait > 0:
                self._sleep(block_wait)
                continue

            with self._lock:
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    self.requests += 1
                    break
                deficit = (1.0 - self._tokens) / self.max_rps

            self._sleep(deficit)

        if self.jitter:
            self._sleep(random.uniform(0.0, self.jitter))

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        time.sleep(seconds)
        with self._lock:
            self.total_sleep += seconds

    # ------------------------------------------------------------------
    def penalise(self, status: int, retry_after: float | None = None, reason: str = "") -> float:
        """Record a block and return the cool-down applied."""
        with self._lock:
            self.blocks += 1
            self._consecutive_blocks += 1
            self.last_block_reason = reason or f"HTTP {status}"

            if retry_after is not None and self.respect_retry_after:
                cool = min(retry_after, self.retry_after_cap)
            else:
                cool = min(
                    self.max_backoff,
                    self.backoff_factor ** self._consecutive_blocks,
                )
            until = time.monotonic() + cool
            if until > self._blocked_until:
                self._blocked_until = until
        return cool

    def reward(self, status: int | None = None) -> None:
        """A healthy response resets the consecutive-block counter."""
        with self._lock:
            self._consecutive_blocks = 0
            if status is not None:
                self.last_status = status

    def note_retry(self) -> None:
        with self._lock:
            self.retries += 1

    # ------------------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "max_rps": round(self.max_rps, 2),
                "requests": self.requests,
                "blocks": self.blocks,
                "retries": self.retries,
                "total_sleep_seconds": round(self.total_sleep, 2),
                "last_status": self.last_status,
                "last_block_reason": self.last_block_reason,
            }


def retry_after_seconds(headers) -> float | None:
    """Parse a Retry-After header into seconds (integer form only)."""
    try:
        raw = headers.get("Retry-After") or headers.get("retry-after")
    except Exception:
        return None
    if not raw:
        return None
    raw = str(raw).strip()
    if raw.isdigit():
        return float(raw)
    return None
