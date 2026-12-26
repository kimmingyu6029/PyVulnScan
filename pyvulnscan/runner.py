from urllib.parse import parse_qsl, urlsplit

from pyvulnscan.core.crawler import discover
from pyvulnscan.core.requester import Requester, RequestLimit, ScanError
from pyvulnscan.models import ScanReport
from pyvulnscan.scanners import (cookie_scanner, exposure_scanner, header_scanner,
                                   sqli_scanner, tls_scanner, xss_scanner)


def run_scan(target, scans, *, include_post=False, max_points=30, **client_options):
    client = Requester(target, **client_options)
    report = ScanReport(client.target, list(scans))
    seen_findings = set()

    def add_findings(findings):
        for finding in findings:
            parts = urlsplit(finding.url)
            query = parse_qsl(parts.query, keep_blank_values=True)
            if finding.method == "GET" and finding.parameter_index is not None:
                index = finding.parameter_index
                if index < len(query) and query[index][0] == finding.parameter:
                    query[index] = (finding.parameter, "<injected-value>")
            key = (finding.type, finding.method, parts.scheme, parts.netloc, parts.path,
                   tuple(query), finding.parameter, finding.parameter_index)
            if key not in seen_findings:
                seen_findings.add(key)
                report.findings.append(finding)
    try:
        response = client.request("GET", client.target)
        if response.status_code >= 400:
            report.warn(f"Initial page returned HTTP {response.status_code}; coverage may be reduced.")
            report.status = "partial"
        if "headers" in scans:
            report.findings.extend(header_scanner.scan(response))
        if "cookies" in scans:
            report.findings.extend(cookie_scanner.scan(response))
        if "tls" in scans:
            report.findings.extend(tls_scanner.scan(client.target, timeout=client.timeout))
        if "exposure" in scans:
            try:
                report.findings.extend(exposure_scanner.scan(client))
            except RequestLimit:
                raise
            except ScanError as exc:
                report.status = "partial"
                report.warn(f"exposure: {exc}")
        if any(name in scans for name in ("xss", "sqli")):
            points, warnings = discover(response, client, include_post=include_post, max_points=max_points)
            report.injection_points = len(points)
            for warning in warnings:
                report.warn(warning)
                if "truncated" in warning:
                    report.status = "partial"
            if not points:
                report.warn("No eligible query parameters or form fields found.")
            for point in points:
                for name, scanner in (("xss", xss_scanner), ("sqli", sqli_scanner)):
                    if name not in scans:
                        continue
                    try:
                        add_findings(scanner.scan(point, client))
                    except RequestLimit:
                        raise
                    except ScanError as exc:
                        report.status = "partial"
                        report.warn(f"{name} {point.method} {point.parameter}[{point.index}]: {exc}")
    except RequestLimit as exc:
        report.status = "partial"
        report.warn(str(exc))
    except (ScanError, ValueError) as exc:
        report.status = "failed"
        report.warn(str(exc))
    finally:
        report.requests_sent = client.requests_sent
        client.close()
    return report

