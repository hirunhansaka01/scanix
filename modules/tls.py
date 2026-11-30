"""TLS/SSL certificate and protocol inspection (stdlib only)."""
from __future__ import annotations

import base64
import socket
import ssl
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone

from core.context import Context
from core.report import Finding

NAME = "tls"
DESCRIPTION = "Certificate validity, expiry, SANs and protocol versions"


def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.scheme != "https":
        findings.append(Finding(
            NAME, "TLS not in use", "HIGH",
            "The audited endpoint does not use HTTPS; traffic is plaintext.",
            url=ctx.base,
            remediation="Deploy TLS with a valid certificate and redirect all HTTP traffic.",
        ))
        return findings

    host, port = ctx.host, ctx.port
    proxy = ctx.client.proxies[0] if ctx.client.proxies else None
    try:
        raw_cert, proto, cipher = _handshake(host, port, proxy)
    except ssl.SSLError as e:
        findings.append(Finding(NAME, "TLS handshake failed", "HIGH",
                                f"Could not negotiate TLS: {e}", url=ctx.base,
                                remediation="Fix the TLS configuration and certificate chain."))
        return findings
    except (socket.error, OSError) as e:
        findings.append(Finding(NAME, "TLS connection failed", "INFO",
                                f"Could not connect: {e}", url=ctx.base))
        return findings

    findings.append(Finding(NAME, "TLS negotiated", "INFO",
                            f"Protocol {proto}; cipher {cipher[0] if cipher else 'unknown'}.",
                            url=ctx.base))

    info = _decode_cert(raw_cert)
    if info:
        not_after = info.get("notAfter", "")
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (expiry - datetime.now(timezone.utc)).days
                if days < 0:
                    findings.append(Finding(NAME, "TLS certificate expired", "CRITICAL",
                                            f"Certificate expired {abs(days)} days ago.",
                                            evidence=not_after, url=ctx.base,
                                            remediation="Renew the certificate immediately."))
                elif days < 14:
                    findings.append(Finding(NAME, "TLS certificate expiring soon", "HIGH",
                                            f"Expires in {days} day(s).", evidence=not_after,
                                            url=ctx.base, remediation="Renew and automate renewal."))
                elif days < 30:
                    findings.append(Finding(NAME, "TLS certificate expiring within 30 days", "MEDIUM",
                                            f"Expires in {days} day(s).", evidence=not_after,
                                            url=ctx.base, remediation="Renew and automate renewal."))
                else:
                    findings.append(Finding(NAME, "TLS certificate valid", "INFO",
                                            f"Expires in {days} day(s).", evidence=not_after, url=ctx.base))
            except ValueError:
                pass

        subject = _flatten(info.get("subject", []))
        issuer = _flatten(info.get("issuer", []))
        if subject:
            findings.append(Finding(NAME, "Certificate subject", "INFO", subject, url=ctx.base))
        if issuer:
            findings.append(Finding(NAME, "Certificate issuer", "INFO", issuer, url=ctx.base))
            low = issuer.lower()
            if "let's encrypt" not in low and "digicert" not in low and "google trust" not in low \
                    and "amazon" not in low and "sectigo" not in low and "globalsign" not in low:
                findings.append(Finding(NAME, "Certificate from uncommon issuer", "INFO",
                                        "Verify the issuing CA is trusted by your clients.",
                                        evidence=issuer, url=ctx.base))

        sans = [v for k, v in info.get("subjectAltName", []) if k == "DNS"]
        if sans:
            wildcard = [s for s in sans if s.startswith("*.")]
            if wildcard:
                findings.append(Finding(NAME, "Wildcard certificate in use", "INFO",
                                        "Wildcard certs expand the blast radius if the key leaks.",
                                        evidence=", ".join(wildcard[:6]), url=ctx.base,
                                        remediation="Prefer per-host certificates where practical."))
            if len(sans) > 25:
                findings.append(Finding(NAME, "Certificate covers many names", "INFO",
                                        f"{len(sans)} SAN entries.", url=ctx.base))

    # Legacy protocol probes
    for version, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        if _supports(host, port, version, proxy):
            findings.append(Finding(NAME, f"Deprecated protocol supported: {label}", "MEDIUM",
                                    "Legacy TLS versions are vulnerable to known downgrade and padding attacks.",
                                    url=ctx.base,
                                    remediation=f"Disable {label} in the server TLS configuration."))

    return findings


def _open_socket(host: str, port: int, proxy: str | None, timeout: float):
    """Open a TCP tunnel to host:port, through SOCKS or HTTP CONNECT if set."""
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)

    parsed = urllib.parse.urlsplit(proxy)
    scheme = (parsed.scheme or "").lower()

    if scheme.startswith("socks"):
        import socks as pysocks
        kind = pysocks.SOCKS4 if scheme.startswith("socks4") else pysocks.SOCKS5
        sock = pysocks.socksocket()
        sock.set_proxy(
            kind,
            parsed.hostname or "127.0.0.1",
            parsed.port or 1080,
            rdns=True,
            username=urllib.parse.unquote(parsed.username) if parsed.username else None,
            password=urllib.parse.unquote(parsed.password) if parsed.password else None,
        )
        sock.settimeout(timeout)
        sock.connect((host, port))
        return sock

    # Plain HTTP proxy: CONNECT tunnel.
    conn = socket.create_connection((parsed.hostname or "127.0.0.1",
                                     parsed.port or 8080), timeout=timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if parsed.username:
        cred = f"{urllib.parse.unquote(parsed.username)}:" \
               f"{urllib.parse.unquote(parsed.password or '')}"
        token = base64.b64encode(cred.encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk or len(buf) > 65536:
            break
        buf += chunk
    if b" 200 " not in buf.split(b"\r\n", 1)[0]:
        conn.close()
        raise OSError("proxy refused CONNECT")
    return conn


def _handshake(host: str, port: int, proxy: str | None = None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = _open_socket(host, port, proxy, 10)
    ssock = ctx.wrap_socket(raw, server_hostname=host)
    try:
        return ssock.getpeercert(binary_form=True), ssock.version(), ssock.cipher()
    finally:
        ssock.close()


def _supports(host: str, port: int, version, proxy: str | None = None) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        except ssl.SSLError:
            pass
        raw = _open_socket(host, port, proxy, 6)
        ssock = ctx.wrap_socket(raw, server_hostname=host)
        try:
            return True
        finally:
            ssock.close()
    except Exception:
        return False


def _decode_cert(der: bytes) -> dict | None:
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        try:
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            try:
                import os
                os.unlink(path)
            except OSError:
                pass
    except Exception:
        return None


def _flatten(pairs) -> str:
    out = []
    for rdn in pairs or []:
        for k, v in rdn:
            out.append(f"{k}={v}")
    return ", ".join(out)
