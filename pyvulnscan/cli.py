import argparse
import math
import re
import sys

from pyvulnscan.core.requester import ScanError, normalize_url
from pyvulnscan.reporter.output import print_report, write_html, write_json
from pyvulnscan.runner import run_scan


def positive_float(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def delay_value(value):
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must be a finite non-negative number")
    return number


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="PyVulnScan - authorized single-page HTTP security checks")
    parser.add_argument("-u", "--url", required=True, help="HTTP(S) target you are authorized to test")
    parser.add_argument("--scan", nargs="+", choices=["all", "headers", "tls", "cookies", "exposure", "xss", "sqli"], default=["all"])
    parser.add_argument("-o", "--output", default="report.json", help="JSON report path (default: report.json)")
    parser.add_argument("--html", help="optional escaped HTML report path")
    parser.add_argument("--console-html", help="save the actual Rich console transcript as HTML")
    parser.add_argument("--delay", type=delay_value, default=0.2, help="minimum interval between requests (seconds)")
    parser.add_argument("--timeout", type=positive_float, default=5.0)
    parser.add_argument("--max-requests", type=positive_int, default=200)
    parser.add_argument("--max-points", type=positive_int, default=30)
    parser.add_argument("--max-body-bytes", type=positive_int, default=2_000_000)
    parser.add_argument("--include-post", action="store_true", help="also submit discovered POST forms (may change server state)")
    parser.add_argument("--header", action="append", default=[], metavar="NAME: VALUE", help="repeatable custom header, including Cookie/Authorization")
    parser.add_argument("--fail-on", choices=["High", "Medium", "Low", "Info"], help="exit 3 if any finding meets this severity or higher")
    args = parser.parse_args(argv)
    try:
        target = normalize_url(args.url)
    except ScanError as exc:
        parser.error(str(exc))
    headers = {}
    for item in args.header:
        name, sep, value = item.partition(":")
        name, value = name.strip(), value.strip()
        if (not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or any(c in item for c in ("\r", "\n"))):
            parser.error("--header must be NAME: VALUE without line breaks")
        if name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
            parser.error(f"--header cannot override {name}")
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            parser.error("--header values must be Latin-1 encodable")
        headers[name] = value
    scans = ["headers", "tls", "cookies", "exposure", "xss", "sqli"] if "all" in args.scan else list(dict.fromkeys(args.scan))
    try:
        report = run_scan(target, scans, include_post=args.include_post, max_points=args.max_points,
                          delay=args.delay, timeout=args.timeout, max_requests=args.max_requests,
                          max_body_bytes=args.max_body_bytes, headers=headers)
        write_json(report, args.output)
        if args.html:
            write_html(report, args.html)
        print_report(report, console_html=args.console_html)
    except OSError as exc:
        print(f"Cannot write report: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Scan interrupted.", file=sys.stderr)
        return 130
    if report.status != "complete":
        return 1
    levels = ["High", "Medium", "Low", "Info"]
    if args.fail_on and any(levels.index(f.severity) <= levels.index(args.fail_on) for f in report.findings):
        return 3
    return 0
