"""Cookie security-flag checks (Secure / HttpOnly / SameSite).

Adapted from the non-intrusive configuration checks: only the initial
response's Set-Cookie headers are inspected, no extra requests are sent.
"""
from urllib.parse import urlsplit

from pyvulnscan.models import Finding

REMEDIATION = ("세션/인증 쿠키에는 Secure; HttpOnly; SameSite=Lax(또는 Strict)를 "
               "기본으로 설정하십시오. (CWE-614, CWE-1004, CWE-1275)")


def parse_set_cookie(raw: str):
    """Split one Set-Cookie header into (name, {attribute: value-or-None})."""
    parts = [part.strip() for part in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and parts[0] else "(unnamed)"
    attrs = {}
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        else:
            attrs[part.lower()] = None
    return name, attrs


def _raw_set_cookies(response):
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and hasattr(headers, "getlist"):
        values = headers.getlist("Set-Cookie")
        if values:
            return values
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def evaluate_cookies(raw_cookies, url: str):
    """Pure judgement over raw Set-Cookie values; returns problem findings only."""
    is_https = urlsplit(url).scheme == "https"
    findings = []
    for raw in raw_cookies:
        name, attrs = parse_set_cookie(raw)
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        samesite = attrs.get("samesite")
        if samesite is None:
            missing.append("SameSite")
        elif samesite.lower() == "none" and "secure" not in attrs:
            missing.append("Secure (required with SameSite=None)")
        if not missing:
            continue
        secure_missing = any(item.startswith("Secure") for item in missing)
        severity = "Medium" if (is_https and secure_missing) else "Low"
        findings.append(Finding(
            "Cookie missing security flags", severity, url,
            f"Cookie '{name}' is missing: {', '.join(missing)}.", REMEDIATION,
            parameter=name))
    return findings


def scan(response):
    return evaluate_cookies(_raw_set_cookies(response), response.url)
