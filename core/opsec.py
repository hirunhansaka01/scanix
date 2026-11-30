"""
SCANIX - OPSEC helpers: egress checks, proxy/Tor validation, redaction.

The goal: the target sees a proxy, not you. And the reports you keep
never become a liability if they leave your machine.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request

import requests

from .config import (
    IP_CHECK_URL,
    REDACT_KEYS,
    TOR_BUNDLE_SHA256,
    TOR_BUNDLE_URL,
    TOR_CHECK_URL,
    TOR_SOCKS,
)

SENSITIVE_ASSIGN = re.compile(
    r"(?i)\b(" + "|".join(REDACT_KEYS) + r""")[\w\-]*\s*[:=]\s*["']?([^\s"'&,;]{3,})""",
)
HASH_PATTERN = re.compile(
    r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$apr1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}|"
    r"\$argon2[^\s\"']+|\b[a-f0-9]{40,64}\b"
)


def check_tor_port(host: str = "127.0.0.1", port: int = 9050, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def pysocks_available() -> bool:
    try:
        import socks  # noqa: F401
        return True
    except Exception:
        return False


def egress_info(proxy: str | None) -> dict:
    """Return {'ip': str|None, 'tor': bool|None, 'error': str|None} through the proxy."""
    proxies = {"http": proxy, "https": proxy} if proxy else None
    session = requests.Session()
    session.headers["User-Agent"] = "SCANIX/1.0"
    out = {"ip": None, "tor": None, "error": None}
    for attempt in range(3):
        try:
            r = session.get(IP_CHECK_URL, proxies=proxies, timeout=15,
                            headers={"Accept": "application/json"})
            if r.status_code == 200:
                try:
                    out["ip"] = json.loads(r.text).get("ip")
                except ValueError:
                    out["ip"] = r.text.strip()[:64]
                break
        except requests.RequestException as e:
            out["error"] = f"egress check failed: {type(e).__name__}"
        if attempt < 2:
            time.sleep(2)
    for attempt in range(2):
        try:
            t = session.get(TOR_CHECK_URL, proxies=proxies, timeout=15,
                            headers={"Accept": "application/json"})
            if t.status_code == 200:
                try:
                    out["tor"] = bool(json.loads(t.text).get("IsTor"))
                except ValueError:
                    out["tor"] = None
                break
        except requests.RequestException:
            pass
        if attempt < 1:
            time.sleep(2)
    return out


DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


def dns_query(client, name: str, rtype: str = "A") -> dict | None:
    """Query DNS over HTTPS so lookups do not leak past the proxy."""
    if client is not None:
        for url in DOH_ENDPOINTS:
            resp = client.request(
                "GET", url,
                params={"name": name, "type": rtype},
                headers={"Accept": "application/dns-json"},
                scope=False,
            )
            if resp is None or resp.status_code != 200:
                continue
            try:
                return resp.json()
            except ValueError:
                continue
    return None


def dns_records(client, name: str, rtype: str) -> list[str]:
    """Return the data strings for one DNS record type (DoH, no local leak)."""
    data = dns_query(client, name, rtype)
    if not data:
        return []
    out = []
    for answer in data.get("Answer") or []:
        value = answer.get("data")
        if value:
            out.append(str(value))
    return out


def dns_cnames(client, name: str) -> list[str]:
    data = dns_query(client, name, "CNAME")
    if not data:
        return []
    return [str(a["data"]).rstrip(".") for a in (data.get("Answer") or [])
            if a.get("type") == 5 and a.get("data")]


def dns_lookup(host: str, client=None, allow_local: bool = True) -> str | None:
    """Resolve a hostname through DoH when proxied, so DNS never leaks."""
    if client is not None:
        for url in DOH_ENDPOINTS:
            resp = client.request(
                "GET", url,
                params={"name": host, "type": "A"},
                headers={"Accept": "application/dns-json"},
                scope=False,
            )
            if resp is None or resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            for answer in data.get("Answer") or []:
                if answer.get("type") == 1 and answer.get("data"):
                    return str(answer["data"])
    if not allow_local:
        return None
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def mask_ip(ip: str | None) -> str:
    if not ip:
        return "unknown"
    if ":" in ip:  # IPv6
        parts = ip.split(":")
        return ":".join(parts[:2]) + ":****"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return ip[:4] + "****"


def redact(text: str) -> str:
    """Mask secrets, hashes and credentials inside a report string."""
    if not text:
        return text
    text = SENSITIVE_ASSIGN.sub(lambda m: f"{m.group(1)}=****redacted****", text)
    text = HASH_PATTERN.sub("****hash****", text)
    return text


def opsec_banner(proxy_used: str | None, info: dict) -> str:
    lines = []
    if proxy_used:
        kind = "TOR" if info.get("tor") else "PROXY"
        lines.append(f"  OPSEC  : egress via {kind} {proxy_used}")
        lines.append(f"  Egress : {mask_ip(info.get('ip'))}"
                     + ("  (Tor confirmed)" if info.get("tor") else ""))
    else:
        lines.append("  OPSEC  : direct connection - target sees your real IP")
        lines.append("  Tip    : use --tor or --proxy socks5h://host:port to mask egress")
    if info.get("error"):
        lines.append(f"  Note   : {info['error']}")
    return "\n".join(lines)


def tor_hint() -> str:
    return (
        "Tor is not available yet. One command fixes it:\n"
        "  python main.py --install-tor\n"
        "That downloads the official Tor expert bundle into tools/tor/ and "
        "--tor will start it automatically on 127.0.0.1:9050.\n"
        "Already have Tor? Start Tor Browser or the tor service, or pass "
        "--proxy socks5h://host:port."
    )


def install_pysocks() -> bool:
    """Install the SOCKS extra on demand. Returns True when importable."""
    if pysocks_available():
        return True
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet", "pysocks"],
            check=False, timeout=180,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:
        return False
    return pysocks_available()


def find_tor_binary(base_dir: str) -> str | None:
    """Locate a tor binary: bundled expert bundle first, then Tor Browser."""
    tools_dir = os.path.join(base_dir, "tools", "tor")
    if os.path.isdir(tools_dir):
        for root, _dirs, files in os.walk(tools_dir):
            for name in ("tor.exe", "tor"):
                if name in files:
                    candidate = os.path.join(root, name)
                    if os.name != "nt" or name.endswith(".exe"):
                        return candidate

    roots = [
        os.environ.get("PROGRAMFILES", r"C:\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
        os.environ.get("LOCALAPPDATA", ""),
    ]
    for root in roots:
        if not root:
            continue
        candidate = os.path.join(root, "Tor Browser", "Browser", "TorBrowser", "Tor", "tor.exe")
        if os.path.isfile(candidate):
            return candidate
    return shutil_which("tor")


def shutil_which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


def start_tor(binary: str, base_dir: str, wait: float = 90.0) -> bool:
    """Start tor with a private data dir, control port and bootstrap wait."""
    if check_tor_port():
        return True
    tool_dir = os.path.join(base_dir, "tools", "tor")
    data_dir = os.path.join(tool_dir, "data")
    log_path = os.path.join(tool_dir, "tor.log")
    os.makedirs(data_dir, exist_ok=True)

    cmd = [
        binary,
        "--SocksPort", "9050",
        "--ControlPort", "9051",
        "--CookieAuthentication", "1",
        "--DataDirectory", data_dir,
        "--Log", f"notice file {log_path}",
    ]
    kwargs: dict = {"cwd": os.path.dirname(binary),
                    "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError:
        return False

    deadline = time.time() + wait
    while time.time() < deadline:
        if proc.poll() is not None and not check_tor_port():
            return False
        if check_tor_port() and _log_says_ready(log_path):
            return True
        time.sleep(1)
    return check_tor_port()


def tor_newnym(base_dir: str, host: str = "127.0.0.1", port: int = 9051,
               timeout: float = 5.0) -> bool:
    """
    Ask a local Tor control port for a fresh circuit (NEWNYM).

    Requires ControlPort 9051 and cookie authentication, which start_tor()
    configures. Returns False quietly when Tor is not managed by SCANIX.
    """
    data_dir = os.path.join(base_dir, "tools", "tor", "data")
    cookie_path = os.path.join(data_dir, "control_auth_cookie")
    cookie_hex = None
    try:
        with open(cookie_path, "rb") as fh:
            cookie_hex = fh.read().hex()
    except OSError:
        cookie_hex = None

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if cookie_hex:
                sock.sendall(f"AUTHENTICATE {cookie_hex}\r\n".encode())
            else:
                sock.sendall(b"AUTHENTICATE\r\n")
            reply = _recv_line(sock)
            if not reply.startswith("250"):
                return False
            sock.sendall(b"SIGNAL NEWNYM\r\n")
            reply = _recv_line(sock)
            return reply.startswith("250")
    except OSError:
        return False


def _recv_line(sock) -> str:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < 4096:
        chunk = sock.recv(1)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "ignore").strip()


def _log_says_ready(log_path: str) -> bool:
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 30000))
            return "Bootstrapped 100%" in fh.read()
    except OSError:
        return False


def install_tor(base_dir: str, progress=print) -> bool:
    """Download and extract the official Tor expert bundle. Windows x64."""
    if os.name != "nt":
        progress("  Automatic Tor install is wired for Windows. Install tor via "
                 "your package manager and run it on port 9050.")
        return False
    tool_dir = os.path.join(base_dir, "tools", "tor")
    os.makedirs(tool_dir, exist_ok=True)
    archive = os.path.join(tool_dir, "tor-expert.tar.gz")

    progress(f"  Source : {TOR_BUNDLE_URL}")
    try:
        expected = _remote_size(TOR_BUNDLE_URL)
    except Exception:
        expected = 0
    if expected:
        progress(f"  Size   : {expected / 1048576:.1f} MB")

    if not _download_with_resume(TOR_BUNDLE_URL, archive, expected, progress):
        progress("  [!] Download did not complete. Re-run --install-tor to resume.")
        return False
    if expected and os.path.getsize(archive) < expected:
        progress("  [!] Archive is incomplete. Re-run --install-tor to resume.")
        return False

    progress("  Verifying checksum ...")
    if _sha256(archive) != TOR_BUNDLE_SHA256:
        progress("  [!] Checksum mismatch - archive deleted. Re-run --install-tor.")
        try:
            os.remove(archive)
        except OSError:
            pass
        return False

    progress("  Extracting ...")
    try:
        with tarfile.open(archive, "r:gz") as tar:
            try:
                tar.extractall(tool_dir, filter="data")
            except TypeError:
                tar.extractall(tool_dir)
    except (tarfile.TarError, OSError) as e:
        progress(f"  [!] Extraction failed: {type(e).__name__}")
        return False

    binary = find_tor_binary(base_dir)
    if not binary:
        progress("  [!] Tor binary missing after extraction.")
        return False
    progress(f"  Tor    : {binary}")
    progress("  Ready  : run your scan with --tor and it starts automatically.")
    return True


def _remote_size(url: str) -> int:
    req = urllib.request.Request(url, method="HEAD",
                                 headers={"User-Agent": "SCANIX/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return int(resp.headers.get("Content-Length") or 0)


def _sha256(path: str) -> str:
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_with_resume(url: str, target: str, expected: int, progress) -> bool:
    attempts = 0
    while attempts < 60:
        attempts += 1
        pos = os.path.getsize(target) if os.path.isfile(target) else 0
        if expected and pos >= expected:
            return True
        headers = {"User-Agent": "SCANIX/1.0"}
        if pos:
            headers["Range"] = f"bytes={pos}-"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=120) as resp:
                mode = "ab" if pos and resp.status == 206 else "wb"
                with open(target, mode) as fh:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        fh.write(chunk)
        except Exception:
            if expected and os.path.isfile(target) and os.path.getsize(target) >= expected:
                return True
            time.sleep(2)
            continue
        size = os.path.getsize(target) if os.path.isfile(target) else 0
        progress(f"  ...    {size / 1048576:.1f} MB"
                 + (f" / {expected / 1048576:.1f} MB" if expected else ""))
        if not expected:
            return True
    return expected > 0 and os.path.getsize(target) >= expected
