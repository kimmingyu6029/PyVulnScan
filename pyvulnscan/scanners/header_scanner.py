import re
from urllib.parse import urlsplit

from pyvulnscan.models import Finding


def scan(response):
    headers = response.headers
    findings = []

    def emit(name, severity, evidence, remedy):
        findings.append(Finding(name, severity, response.url, evidence, remedy))

    if not headers.get("Content-Security-Policy", "").strip():
        emit("Missing Content-Security-Policy", "Medium", "Content-Security-Policy is absent or empty.",
             "허용할 스크립트 출처를 정의한 Content-Security-Policy를 설정하십시오.")
    if urlsplit(response.url).scheme == "https" and not headers.get("Strict-Transport-Security", "").strip():
        emit("Missing Strict-Transport-Security", "Medium", "HSTS is absent on HTTPS.",
             "HTTPS 서비스에 적절한 max-age를 가진 HSTS를 설정하십시오.")
    csp = headers.get("Content-Security-Policy", "")
    frame_directives = [d.strip().split() for d in csp.split(";") if d.strip()]
    has_frame_policy = any(d[0].lower() == "frame-ancestors" and len(d) > 1 for d in frame_directives)
    if headers.get("X-Frame-Options", "").upper().strip() not in ("DENY", "SAMEORIGIN") and not has_frame_policy:
        emit("Missing frame protection", "Low", "No DENY/SAMEORIGIN X-Frame-Options or CSP frame-ancestors directive.",
             "X-Frame-Options: DENY/SAMEORIGIN 또는 CSP frame-ancestors를 설정하십시오.")
    if headers.get("X-Content-Type-Options", "").lower().strip() != "nosniff":
        emit("Missing X-Content-Type-Options", "Low", "X-Content-Type-Options: nosniff is absent.",
             "X-Content-Type-Options: nosniff를 설정하십시오.")
    for name in ("Server", "X-Powered-By"):
        value = headers.get(name, "")
        if re.search(r"\b\d+\.\d+(?:\.\d+)?\b", value):
            emit("Server version disclosure", "Info", f"{name}: {value}",
                 "불필요한 서버 및 프레임워크 버전 배너를 제거하십시오.")
    return findings
