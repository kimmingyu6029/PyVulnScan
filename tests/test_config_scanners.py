"""Tests for the merged TLS / cookie / exposure configuration checks."""
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import requests

from pyvulnscan.models import Finding, ScanReport
from pyvulnscan.runner import run_scan
from pyvulnscan.scanners.cookie_scanner import evaluate_cookies, parse_set_cookie
from pyvulnscan.scanners.exposure_scanner import evaluate_robots_txt, evaluate_security_txt
from pyvulnscan.scanners.tls_scanner import evaluate_certificate, scan as scan_tls


def test_parse_set_cookie():
    name, attrs = parse_set_cookie("session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert name == "session"
    assert attrs["secure"] is None and attrs["httponly"] is None
    assert attrs["samesite"] == "Lax"


def test_cookie_flags():
    good = ["session=abc; Secure; HttpOnly; SameSite=Lax"]
    assert evaluate_cookies(good, "https://localhost/") == []
    bad = evaluate_cookies(["session=abc; Path=/"], "https://localhost/")
    assert len(bad) == 1 and bad[0].severity == "Medium"
    assert "Secure" in bad[0].evidence and "HttpOnly" in bad[0].evidence
    # SameSite=None without Secure is flagged even when other flags exist.
    none_case = evaluate_cookies(["id=1; HttpOnly; SameSite=None"], "https://localhost/")
    assert len(none_case) == 1 and "SameSite=None" in none_case[0].evidence


def _cert(days_left):
    expiry = datetime.now(timezone.utc) + timedelta(days=days_left)
    return {"issuer": ((("commonName", "Test CA"),),),
            "notAfter": expiry.strftime("%b %d %H:%M:%S %Y GMT")}


def test_tls_certificate_expiry_bands():
    url = "https://localhost/"
    assert evaluate_certificate(_cert(90), url) == []
    assert evaluate_certificate(_cert(20), url)[0].severity == "Medium"
    assert evaluate_certificate(_cert(7), url)[0].severity == "High"
    expired = evaluate_certificate(_cert(-1), url)
    assert expired[0].type == "TLS certificate expired" and expired[0].severity == "High"


def test_tls_old_protocol_and_cleartext():
    findings = evaluate_certificate(_cert(90), "https://localhost/", protocol="TLSv1.1")
    assert [f.type for f in findings] == ["Outdated TLS protocol"]
    cleartext = scan_tls("http://localhost:8080/")
    assert cleartext[0].type == "Cleartext HTTP target" and cleartext[0].severity == "Medium"


def test_exposure_evaluators():
    url = "https://localhost/.well-known/security.txt"
    assert evaluate_security_txt(200, "Contact: mailto:sec@example.com", url) == []
    assert evaluate_security_txt(200, "Policy: x", url)[0].severity == "Low"
    assert evaluate_security_txt(404, "", url)[0].severity == "Info"
    robots = "User-agent: *\nDisallow: /admin/\nDisallow: /search\n"
    flagged = evaluate_robots_txt(200, robots, "https://localhost/robots.txt")
    assert len(flagged) == 1 and "/admin/" in flagged[0].evidence
    assert evaluate_robots_txt(404, "", "https://localhost/robots.txt") == []
    assert evaluate_robots_txt(200, "Disallow: /search\n", "https://localhost/robots.txt") == []


def test_score_deductions():
    report = ScanReport("https://localhost/", ["tls"])
    assert report.score == 100
    report.findings.append(Finding("A", "High", report.target, "e", "r"))
    report.findings.append(Finding("B", "Low", report.target, "e", "r"))
    report.findings.append(Finding("C", "Info", report.target, "e", "r"))
    assert report.score == 81
    assert report.to_dict()["score"] == 81


def test_runner_config_scans_against_lab(lab):
    # Lab is plain HTTP without security.txt/robots.txt: tls reports cleartext,
    # exposure reports the missing security.txt, cookies find nothing to flag.
    report = run_scan(lab + "/safe?q=hello", ["tls", "cookies", "exposure"], delay=0)
    types = {f.type for f in report.findings}
    assert "Cleartext HTTP target" in types
    assert "No security.txt" in types
    assert report.status == "complete"
    assert report.requests_sent == 3  # initial page + security.txt + robots.txt
