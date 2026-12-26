"""security.txt / robots.txt exposure checks on the target origin.

Both files are fetched through the scoped Requester, so request budget,
delay, body-size and same-origin limits apply exactly as for other scans.
"""
from urllib.parse import urlsplit, urlunsplit

from pyvulnscan.models import Finding

_SENSITIVE_HINTS = ("admin", "login", "backup", ".env", "config", "private", "wp-admin")


def evaluate_security_txt(status: int, body: str, url: str):
    if status == 200 and "contact:" in body.lower():
        return []
    if status == 200:
        return [Finding(
            "security.txt missing Contact", "Low", url,
            "/.well-known/security.txt exists but has no Contact field.",
            "RFC 9116 형식에 맞춰 Contact와 Expires 필드를 포함하십시오.")]
    return [Finding(
        "No security.txt", "Info", url,
        f"/.well-known/security.txt not found (HTTP {status}).",
        "취약점 신고 창구로 RFC 9116 security.txt 게시를 검토하십시오.")]


def evaluate_robots_txt(status: int, body: str, url: str):
    if status != 200:
        return []
    flagged = []
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("disallow:"):
            path = stripped.split(":", 1)[1].strip().lower()
            if any(hint in path for hint in _SENSITIVE_HINTS):
                flagged.append(stripped)
    if not flagged:
        return []
    return [Finding(
        "robots.txt lists sensitive paths", "Low", url,
        "Sensitive-looking paths are listed in robots.txt: " + "; ".join(flagged[:5]),
        "robots.txt는 접근 통제가 아닙니다. 해당 경로 자체의 인증/인가를 확인하고 "
        "불필요한 경로 나열은 줄이십시오. (CWE-200)")]


def scan(client):
    parts = urlsplit(client.target)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    findings = []
    for path, evaluator in (("/.well-known/security.txt", evaluate_security_txt),
                            ("/robots.txt", evaluate_robots_txt)):
        response = client.request("GET", origin + path)
        findings.extend(evaluator(response.status_code, response.text, origin + path))
    return findings
