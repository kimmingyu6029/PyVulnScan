import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from pyvulnscan.cli import main
from pyvulnscan.core.crawler import discover
from pyvulnscan.core.requester import Requester, ScanError, normalize_url
from pyvulnscan.models import Finding, ScanReport
from pyvulnscan.reporter.output import write_html, write_json
from pyvulnscan.runner import run_scan
from pyvulnscan.scanners.header_scanner import scan as scan_headers
from pyvulnscan.scanners.sqli_scanner import signatures


def response(url, body="", headers=None):
    result = requests.Response()
    result.url, result.status_code = url, 200
    result._content = body.encode()
    result.encoding = "utf-8"
    result.headers.update(headers or {"Content-Type": "text/html"})
    return result


def test_vulnerable_get_and_post(lab):
    report = run_scan(lab + "/vulnerable?q=hello&id=1", ["headers", "xss", "sqli"],
                      delay=0, include_post=True)
    assert report.status == "complete"
    xss = [f for f in report.findings if f.type == "Potential Reflected XSS"]
    sql = [f for f in report.findings if f.type == "Potential Error-based SQL Injection"]
    assert {f.method for f in xss} == {"GET", "POST"}
    assert {f.method for f in sql} == {"GET", "POST"}
    assert all(f.parameter == "q" and "PVS_XSS_" in f.payload for f in xss)
    assert all(f.parameter == "id" and "SQLite" in f.evidence for f in sql)
    assert all("unrecognized token" in f.evidence for f in sql)
    assert report.injection_points == 4


def test_safe_control_has_no_findings(lab):
    report = run_scan(lab + "/safe?q=hello&id=1", ["headers", "xss", "sqli"], delay=0, include_post=True)
    assert report.status == "complete"
    assert report.findings == []
    assert report.requests_sent > 1


def test_same_issue_from_query_and_form_is_deduplicated(lab):
    # Query id=2 and form id=1 are distinct probes of the same parameter and context.
    report = run_scan(lab + "/vulnerable?q=hello&id=2", ["sqli"], delay=0)
    assert report.status == "complete"
    assert len(report.findings) == 1
    assert report.findings[0].parameter == "id"


def test_existing_database_error_is_not_new_sqli(lab):
    report = run_scan(lab + "/baseline-error?id=1", ["sqli"], delay=0)
    assert report.status == "complete"
    assert report.findings == []


def test_post_requires_explicit_option(lab):
    report = run_scan(lab + "/vulnerable?q=hello&id=1", ["xss"], delay=0)
    assert all(f.method == "GET" for f in report.findings)
    assert any("POST forms skipped" in w for w in report.warnings)


def test_budget_returns_partial_report(lab):
    report = run_scan(lab + "/vulnerable?q=hello&id=1", ["xss", "sqli"], delay=0, max_requests=2)
    assert report.requests_sent == 2
    assert report.status == "partial"
    assert any("budget exhausted" in w for w in report.warnings)


def test_foreign_redirect_never_sends_second_request(lab):
    report = run_scan(lab + "/redirect", ["headers"], delay=0)
    assert report.status == "failed"
    assert report.requests_sent == 1
    assert "out-of-scope redirect" in report.warnings[0]


def test_same_origin_redirect(lab):
    report = run_scan(lab + "/internal-redirect", ["headers"], delay=0)
    assert report.status == "complete"
    assert report.requests_sent == 2
    assert not report.findings


def test_timeout(lab):
    report = run_scan(lab + "/slow", ["headers"], delay=0, timeout=0.03)
    assert report.status == "failed"
    assert any("HTTP request failed" in w for w in report.warnings)


def test_body_size_limit(lab):
    report = run_scan(lab + "/large", ["headers"], delay=0, max_body_bytes=100)
    assert report.status == "failed"
    assert "exceeds 100 bytes" in report.warnings[0]


def test_point_limit(lab):
    report = run_scan(lab + "/safe?q=a&id=1", ["xss"], delay=0, max_points=1)
    assert report.injection_points == 1
    assert report.status == "partial"


def test_forms_preserve_fields_duplicates_and_scope():
    client = Requester("http://localhost/")
    page = response("http://localhost/?q=one&q=two", '''
    <form action="/find?discard=1"><input name="q" value="a"><input name="q" value="b">
    <input type="hidden" name="token" value="keep"><textarea name="memo">hello</textarea>
    <select name="kind"><option value="x">X</option><option selected value="y">Y</option></select>
    <input type="password" name="password"><input disabled name="disabled">
    <input type="checkbox" name="no"><input checked type="checkbox" name="yes">
    <fieldset disabled><input name="inherited-disabled"></fieldset></form>
    <form action="http://outside.invalid/steal"><input name="q"></form>''')
    points, warnings = discover(page, client)
    assert [p.index for p in points[:2]] == [0, 1]
    forms = [p for p in points if p.source == "form"]
    assert len(forms) == 5
    assert forms[0].fields == [("q", "a"), ("q", "b"), ("token", "keep"), ("memo", "hello"), ("kind", "y"), ("yes", "on")]
    assert forms[0].url == "http://localhost/find"
    assert len(warnings) == 1 and "out-of-scope" in warnings[0]
    sender = Mock()
    forms[1].send(sender, "PAYLOAD")
    assert sender.request.call_args.kwargs["params"][0:2] == [("q", "a"), ("q", "PAYLOAD")]
    client.close()


def test_external_base_blocks_relative_forms():
    client = Requester("http://localhost/")
    points, warnings = discover(response(client.target, '<base href="https://elsewhere.invalid/"><form action="/x"><input name="q"></form>'), client)
    assert not points and warnings
    client.close()


def test_named_submit_is_preserved_but_never_injected():
    client = Requester("http://localhost/")
    page = response(client.target, '<form><input name="id" value="1"><input type="submit" name="Submit" value="Submit"><button name="Delete" value="yes">Delete</button></form>')
    points, _ = discover(page, client)
    assert len(points) == 1 and points[0].parameter == "id"
    assert points[0].fields == [("id", "1"), ("Submit", "Submit")]
    client.close()


def test_non_html_reflection_not_xss():
    from pyvulnscan.core.crawler import InjectionPoint
    from pyvulnscan.scanners.xss_scanner import scan
    point = InjectionPoint("http://localhost/", "GET", [("q", "a")], 0, "query")
    client = Mock()
    client.request.side_effect = lambda method, url, **kw: response(url, kw["params"][0][1], {"Content-Type": "application/json"})
    assert scan(point, client) == []


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://", "http://user:pass@host/", "http://host:99999", "http://host:0"])
def test_invalid_urls(url):
    with pytest.raises(ScanError):
        normalize_url(url)


def test_normalization():
    assert normalize_url("HTTP://Example.COM:80?q=x#fragment") == "http://example.com/?q=x"
    assert normalize_url("http://[::1]:8000/") == "http://[::1]:8000/"


def test_hsts_and_frame_policy():
    headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff"}
    assert [f.type for f in scan_headers(response("https://localhost/", headers=headers))] == ["Missing Strict-Transport-Security"]
    assert not scan_headers(response("http://localhost/", headers=headers))


def test_invalid_header_values_and_generic_banner():
    page = response("http://localhost/", headers={"Content-Security-Policy": " ", "X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "no", "Server": "nginx"})
    findings = scan_headers(page)
    assert len(findings) == 3
    assert not any(f.severity == "Info" for f in findings)


@pytest.mark.parametrize("sample,dbms", [
    ("You have an error in your SQL syntax", "MySQL"),
    ('syntax error at or near "x"', "PostgreSQL"),
    ("Unclosed quotation mark after the character string", "MSSQL"),
    ("ORA-01756", "Oracle"),
    ("sqlite3.OperationalError: unrecognized token", "SQLite"),
])
def test_dbms_signatures(sample, dbms):
    assert dbms in signatures(sample)


def test_reports_escape_payload_and_json_round_trip(tmp_path):
    payload = '<script>alert("x")</script>'
    report = ScanReport("http://localhost/?q=" + payload, ["xss"])
    report.findings.append(Finding("Potential Reflected XSS", "Medium", report.target, payload, "escape"))
    write_json(report, tmp_path / "report.json")
    write_html(report, tmp_path / "report.html")
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["summary"]["Medium"] == 1
    document = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert payload not in document and "&lt;script&gt;" in document
    assert "default-src 'none'" in document


@pytest.mark.parametrize("options", [
    ["--delay", "-1"], ["--delay", "nan"], ["--timeout", "inf"], ["--max-requests", "0"],
    ["--header", "Host: outside.invalid"], ["--header", "bad"], ["--header", "X: a\r\nOther: b"],
])
def test_cli_rejects_invalid_options(options):
    with pytest.raises(SystemExit) as exc:
        main(["-u", "http://localhost/"] + options)
    assert exc.value.code == 2


def test_cli_end_to_end_and_exit_statuses(lab, tmp_path):
    output = tmp_path / "scan.json"
    assert main(["-u", lab + "/vulnerable?q=hello&id=1", "--scan", "sqli", "--delay", "0", "--fail-on", "High", "-o", str(output)]) == 3
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "complete"
    assert main(["-u", lab + "/redirect", "--scan", "headers", "-o", str(output)]) == 1
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "failed"


def test_module_entrypoint():
    process = subprocess.run([sys.executable, "-m", "pyvulnscan", "--help"], capture_output=True, text=True)
    assert process.returncode == 0 and "--include-post" in process.stdout
