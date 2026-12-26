"""TLS certificate and transport checks for the target origin only.

Performs one verified TLS handshake against the target host/port (through
HTTPS_PROXY when configured, like the HTTP client). No other host is probed,
and an HTTP target is reported as cleartext instead of probing port 443,
which would leave the scan scope.
"""
import base64
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse, urlsplit

from pyvulnscan.models import Finding

_CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"
_OLD_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3"}


def _issuer_name(cert: dict) -> str:
    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            if key in {"commonName", "organizationName"}:
                return str(value)
    return "(unknown issuer)"


def evaluate_certificate(cert: dict, url: str, *, protocol: str | None = None,
                         now: datetime | None = None):
    """Pure judgement over a getpeercert() dict; returns problem findings only."""
    now = now or datetime.now(timezone.utc)
    issuer = _issuer_name(cert)
    findings = []
    raw = cert.get("notAfter", "")
    try:
        not_after = datetime.strptime(raw, _CERT_DATE_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        findings.append(Finding(
            "TLS certificate expiry unknown", "Low", url,
            f"Could not parse certificate expiry {raw!r} (issuer {issuer}).",
            "인증서 정보를 수동으로 확인하십시오. (CWE-298)"))
    else:
        days_left = (not_after - now).days
        evidence = f"Issuer {issuer}, expires {not_after.date().isoformat()} ({days_left} days left)."
        if days_left < 0:
            findings.append(Finding(
                "TLS certificate expired", "High", url, evidence + " Already expired.",
                "인증서를 즉시 갱신하고 자동 갱신(예: ACME)을 설정하십시오. (CWE-298)"))
        elif days_left <= 14:
            findings.append(Finding(
                "TLS certificate expiring soon", "High", url, evidence,
                "인증서를 지금 갱신하고 자동 갱신 여부를 확인하십시오. (CWE-298)"))
        elif days_left <= 30:
            findings.append(Finding(
                "TLS certificate expiring soon", "Medium", url, evidence,
                "30일 이내 만료 예정입니다. 갱신 일정을 확인하십시오. (CWE-298)"))
    if protocol in _OLD_PROTOCOLS:
        findings.append(Finding(
            "Outdated TLS protocol", "Medium", url,
            f"Negotiated protocol is {protocol}.",
            "TLS 1.2 이상만 허용하도록 서버 설정을 변경하십시오. (CWE-327)"))
    return findings


def _proxy_for(host: str):
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().lstrip(".")
        if entry and (host.lower() == entry or host.lower().endswith("." + entry)):
            return None
    return os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")


def _connect(host: str, port: int, timeout: float) -> socket.socket:
    proxy = _proxy_for(host)
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)
    parsed = urlparse(proxy)
    if not parsed.hostname:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.create_connection((parsed.hostname, parsed.port or 3128), timeout=timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if parsed.username:
        token = base64.b64encode(f"{parsed.username}:{parsed.password or ''}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    response = b""
    while b"\r\n\r\n" not in response and len(response) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    status_line = response.split(b"\r\n", 1)[0].decode(errors="replace")
    if " 200 " not in f" {status_line} ":
        sock.close()
        raise OSError(f"proxy CONNECT failed: {status_line}")
    return sock


def scan(target: str, *, timeout: float = 5.0):
    parts = urlsplit(target)
    if parts.scheme != "https":
        return [Finding(
            "Cleartext HTTP target", "Medium", target,
            "Target URL uses plain HTTP; traffic is not encrypted in transit.",
            "HTTPS를 제공하고 HTTP 요청을 HTTPS로 리다이렉트한 뒤 HSTS를 설정하십시오. (CWE-319)")]
    host = parts.hostname
    port = parts.port or 443
    context = ssl.create_default_context()
    try:
        with _connect(host, port, timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol = tls_sock.version()
    except ssl.SSLCertVerificationError as err:
        return [Finding(
            "TLS certificate verification failed", "High", target,
            f"Certificate verification failed: {err.verify_message or err}",
            "신뢰할 수 있는 CA의 유효한 인증서를 설치하고 체인을 확인하십시오. (CWE-295)")]
    except (OSError, ssl.SSLError) as err:
        return [Finding(
            "TLS connection failed", "Low", target,
            f"TLS handshake with {host}:{port} failed: {err}",
            "HTTPS 서비스가 정상 동작하는지 확인하십시오.")]
    return evaluate_certificate(cert, target, protocol=protocol)
