"""
Programmatic scan engine shared by the CLI and the desktop UI.

The Scanner owns no console output. It emits ScanEvent objects, so a UI can
render progress, a CLI can print lines, or a CI job can ignore them.
"""
from __future__ import annotations

import importlib
import os
import socket
import threading
import time
import traceback
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

from . import opsec
from .config import DEFAULT_UA, TOR_SOCKS
from .context import Context
from .http import Client
from .options import ScanOptions
from .registry import resolve_modules
from .report import Report
from .util import normalize_url


@dataclass
class ScanEvent:
    type: str
    module: str = ""
    message: str = ""
    index: int = 0
    total: int = 0
    count: int = 0
    elapsed: float = 0.0
    finding: dict | None = None
    data: dict = field(default_factory=dict)


class Scanner:
    def __init__(
        self,
        options: ScanOptions,
        on_event: Callable[[ScanEvent], None] | None = None,
        base_dir: str | None = None,
    ):
        self.options = options
        self.on_event = on_event
        self.base_dir = base_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.report: Report | None = None
        self.target_ips: list[str] = []
        self._cancel = threading.Event()
        self._pause = threading.Event()
        self._resume = threading.Event()
        self._resume.set()
        self._proxy_pool: list[str] = []

    # ------------------------------------------------------------------
    def cancel(self) -> None:
        self._cancel.set()
        # Release a paused worker so it can observe cancellation promptly.
        self._resume.set()

    def pause(self) -> None:
        """Request a hold at the next module boundary."""
        if not self._cancel.is_set():
            self._resume.clear()
            self._pause.set()

    def resume(self) -> None:
        self._pause.clear()
        self._resume.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    @property
    def paused(self) -> bool:
        return self._pause.is_set() and not self.cancelled

    def _pause_gate(self) -> None:
        """Block at a module boundary until resumed or cancelled."""
        if not self._pause.is_set():
            return
        if self.cancelled:
            self._pause.clear()
            return
        self._emit("paused")
        while not self.cancelled:
            if self._resume.wait(0.2):
                break
        self._pause.clear()
        if not self.cancelled:
            self._emit("resumed")

    def _emit(self, event_type: str, **kwargs) -> None:
        if not self.on_event:
            return
        try:
            self.on_event(ScanEvent(type=event_type, **kwargs))
        except Exception:
            # A UI callback must never kill the scan.
            pass

    # ------------------------------------------------------------------
    def resolve_target(self, url: str | None = None) -> list[str]:
        target = url or self.options.url
        parsed = urllib.parse.urlsplit(target)
        host = parsed.hostname
        if not host:
            return []
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return []
        return sorted({info[4][0] for info in infos})

    def prepare_egress(self) -> list[str]:
        """Resolve proxy/Tor configuration. Raises RuntimeError if Tor is required but unavailable."""
        proxies, proxy_error = self.options.proxy_pool()
        if proxy_error:
            self._emit("log", message=proxy_error)

        if not self.options.tor:
            return proxies

        if not opsec.pysocks_available():
            self._emit("log", message="PySocks missing - installing ...")
            if not opsec.install_pysocks():
                raise RuntimeError(
                    "Tor requested but PySocks is missing. Run: python -m pip install pysocks"
                )
        if not opsec.check_tor_port():
            binary = opsec.find_tor_binary(self.base_dir)
            if not binary:
                raise RuntimeError("Tor requested but no Tor binary found. " + opsec.tor_hint())
            self._emit("log", message=f"Starting Tor ({binary}) ...")
            if not opsec.start_tor(binary, self.base_dir):
                raise RuntimeError("Tor failed to start. Check tools/tor/tor.log")
            self._emit("log", message="Tor ready on 127.0.0.1:9050")
        if TOR_SOCKS not in proxies:
            proxies.append(TOR_SOCKS)
        return proxies

    # ------------------------------------------------------------------
    def run(self) -> Report:
        url = normalize_url(self.options.url)
        self.options.url = url
        started = time.time()
        report = Report(target=url, started=started, redact=self.options.redact)
        self.report = report

        self.target_ips = self.resolve_target(url)

        try:
            proxies = self.prepare_egress()
        except RuntimeError as exc:
            report.error(str(exc))
            report.meta = {"setup_error": str(exc), "target_ips": self.target_ips}
            self._emit("finished", message=str(exc), data={"setup_error": str(exc)})
            return report

        self._proxy_pool = proxies
        rps, jitter, retries = self.options.pacing()

        def rotate(reason: str) -> bool:
            if not self.options.rotate_on_block:
                return False
            if self.options.tor or any("9050" in p for p in proxies):
                ok = opsec.tor_newnym(self.base_dir)
                if ok:
                    time.sleep(1.0)
                return ok
            return len(proxies) > 1

        client = Client(
            base_url=url,
            timeout=self.options.timeout,
            delay=self.options.delay if self.options.delay is not None else 0.05,
            user_agent=self.options.user_agent or DEFAULT_UA,
            proxies=proxies,
            random_ua=self.options.random_ua,
            jitter=jitter,
            max_rps=rps,
            burst=self.options.burst,
            retries=retries,
            retry_after_cap=self.options.retry_after_cap,
            trip_after=self.options.trip_after,
            rotate_callback=rotate,
            extra_headers=self.options.request_headers(),
            cookies=self.options.cookies,
            bearer_token=self.options.bearer,
            basic_auth=self.options.basic,
            allow_subdomains=self.options.allow_subdomains,
            enforce_scope=True,
            cancel_event=self._cancel,
        )
        ctx = Context.build(url, client, self.options)
        ctx.opsec_active = bool(proxies)
        ctx.allow_direct = self.options.allow_direct

        selected, unknown = resolve_modules(
            requested=self.options.modules,
            quick=self.options.quick,
            include_external=self.options.external,
        )
        for name in unknown:
            report.error(f"unknown module skipped: {name}")
            self._emit("log", message=f"unknown module skipped: {name}")

        if not selected:
            report.error("no modules selected")
            report.meta = client.summary()
            self._emit("finished", message="no modules selected", data=report.to_dict())
            return report

        self._emit(
            "started",
            message=url,
            total=len(selected),
            data={
                "target_ips": self.target_ips,
                "proxy_count": len(proxies),
                "tor": bool(self.options.tor),
                "rps": rps,
                "jitter": jitter,
                "retries": retries,
                "modules": selected,
                "profile": self.options.profile,
            },
        )

        for index, name in enumerate(selected, 1):
            self._pause_gate()
            if self.cancelled:
                report.mark(name, "cancelled")
                report.error("scan cancelled by user")
                self._emit("cancelled", module=name, index=index, total=len(selected))
                break

            self._emit("module_start", module=name, index=index, total=len(selected))
            module_started = time.time()
            try:
                module = importlib.import_module(f"modules.{name}")
                findings = module.run(ctx) or []
                before = len(report.findings)
                report.extend(findings)
                report.mark(name, "ok")
                added = report.findings[before:]
                for finding in added:
                    self._emit(
                        "finding",
                        module=name,
                        finding=finding.to_dict(),
                        index=index,
                        total=len(selected),
                    )
                self._emit(
                    "module_done",
                    module=name,
                    count=len(added),
                    elapsed=time.time() - module_started,
                    index=index,
                    total=len(selected),
                )
            except ModuleNotFoundError as exc:
                report.mark(name, "missing")
                report.error(f"{name}: module not found ({exc})")
                self._emit("module_error", module=name, message="module not found",
                           index=index, total=len(selected))
            except Exception as exc:
                report.mark(name, "error")
                report.error(f"{name}: {type(exc).__name__}: {exc}")
                message = f"{type(exc).__name__}: {exc}"
                if self.options.verbose:
                    message = traceback.format_exc()
                self._emit("module_error", module=name, message=message,
                           elapsed=time.time() - module_started,
                           index=index, total=len(selected))

            if client.blocked:
                report.error(
                    "target returned a bot-check/rate-limit response; the scan stopped early. "
                    "Wait for the block to expire, use an owner allow-list/bypass token, "
                    "or rescan from an authorized egress."
                )
                self._emit("blocked", module=name, message=client.block_reason,
                           index=index, total=len(selected))
                break

            if self.cancelled:
                report.error("scan cancelled by user")
                self._emit("cancelled", module=name, index=index, total=len(selected))
                break

        report.meta = client.summary()
        report.meta["target_ips"] = self.target_ips
        report.meta["profile"] = self.options.profile
        report.meta["proxy_count"] = len(proxies)
        report.meta["tor"] = bool(self.options.tor)
        report.meta["checks_total"] = len(selected)
        report.meta["checks_completed"] = sum(
            1 for status in report.module_status.values()
            if status in ("ok", "error", "missing")
        )
        self._emit(
            "finished",
            elapsed=time.time() - started,
            total=len(selected),
            data=report.to_dict(),
        )
        return report


def quick_egress(proxies: list[str] | None = None) -> dict:
    """Convenience wrapper for UI 'check IP' buttons."""
    proxy = proxies[0] if proxies else None
    return opsec.egress_info(proxy)
