"""Reproduce local scans, test transcript, and source pages for browser capture."""
import html
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from datetime import datetime, timezone

# Support `python tools/build_evidence.py` directly from the repository root.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo.server import running_lab


def source_page(title, subtitle, text, destination, *, code=False):
    if code:
        from pygments import highlight
        from pygments.formatters import HtmlFormatter
        from pygments.lexers import PythonLexer
        formatter = HtmlFormatter(linenos="inline", style="friendly", cssclass="source")
        content = highlight(text, PythonLexer(), formatter)
        css = formatter.get_style_defs(".source")
    else:
        content = f"<pre>{html.escape(text)}</pre>"
        css = ""
    destination.write_text('''<!doctype html><html lang="ko"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>''' + html.escape(title) + '''</title><style>
    *{box-sizing:border-box}body{margin:0;background:#eaf0f5;color:#12283c;font:16px/1.6 'Segoe UI','Malgun Gothic',sans-serif}
    main{margin:32px auto;max-width:1420px;background:white;padding:32px 40px;border-top:6px solid #16756c}
    .tag{letter-spacing:2px;color:#16756c;font-size:12px;font-weight:700}h1{font-size:32px;margin:8px 0}p{color:#526278;margin:0 0 24px}
    pre{font:15px/1.65 Consolas,'Malgun Gothic',monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:0}
    .source pre{white-space:pre-wrap;font-size:15px;line-height:1.7}.source{overflow:auto}.linenos{padding-right:20px;color:#7a8793}
    ''' + css + '''</style><main><div class="tag">PYVULNSCAN / PROJECT EVIDENCE</div><h1>''' + html.escape(title) + '</h1><p>' + html.escape(subtitle) + '</p>' + content + '</main></html>', encoding="utf-8")


def main():
    reports = ROOT / "reports"
    pages = ROOT / "output" / "playwright"
    reports.mkdir(exist_ok=True)
    pages.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    test = subprocess.run([sys.executable, "-m", "pytest", "-q", "--junitxml=reports/tests.xml"],
                          cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
    test_text = "$ python -m pytest -q --junitxml=reports/tests.xml\n\n" + test.stdout + test.stderr
    (reports / "tests.txt").write_text(test_text, encoding="utf-8")
    if test.returncode:
        print(test_text)
        raise SystemExit(test.returncode)
    results = {}
    with running_lab() as base:
        for route in ("vulnerable", "safe"):
            command = [sys.executable, "main.py", "-u", base + f"/{route}?q=hello&id=1",
                       "--scan", "all", "--include-post", "--delay", "0.01", "-o", str(reports / f"{route}.json"),
                       "--html", str(reports / f"{route}.html"), "--console-html", str(pages / f"{route}-console.html")]
            process = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
            (reports / f"{route}-console.txt").write_text(process.stdout + process.stderr, encoding="utf-8")
            if process.returncode:
                print(process.stdout + process.stderr)
                raise SystemExit(process.returncode)
            results[route] = json.loads((reports / f"{route}.json").read_text(encoding="utf-8"))
    # The loopback lab is plain HTTP without security.txt, so the config
    # scanners report those two; header/XSS/SQLi checks must stay clean.
    assert {f["type"] for f in results["safe"]["findings"]} == {
        "Cleartext HTTP target", "No security.txt"}
    assert {f["type"] for f in results["vulnerable"]["findings"]} >= {
        "Potential Reflected XSS", "Potential Error-based SQL Injection"}
    for filename, title, subtitle in (
        ("core/crawler.py", "폼과 URL 파라미터 수집", "실제 소스 · 중복 파라미터 보존 / GET·POST 폼 / 동일 출처 제한"),
        ("scanners/xss_scanner.py", "반사형 XSS 후보 탐지", "실제 소스 · 고유 마커 / HTML 응답 / 페이로드 원문 반사 확인"),
        ("scanners/sqli_scanner.py", "에러 기반 SQL Injection 후보 탐지", "실제 소스 · 5개 DBMS 시그니처 / 기준 응답 비교 / 신규 오류만 보고"),
        ("core/requester.py", "HTTP 세션과 요청 제어", "실제 소스 · 요청 예산 / 지연 / 타임아웃 / 리다이렉트 출처 검사"),
    ):
        source_page(title, subtitle, (ROOT / "pyvulnscan" / filename).read_text(encoding="utf-8"),
                    pages / (Path(filename).stem + "-source.html"), code=True)
    source_page("자동 검증 결과", "실제 pytest 실행 출력 · 모의 응답 단위 테스트 및 로컬 HTTP 통합 테스트", test_text, pages / "tests.html")
    source_page("구조화된 JSON 리포트", "실제 취약 로컬 페이지 GET·POST 스캔 결과", json.dumps(results["vulnerable"], ensure_ascii=False, indent=2), pages / "json.html")
    architecture = '''CLI (main.py / pyvulnscan.cli)
  - argparse: URL, scan selection, delay, timeout, request budget
  - optional POST submission, custom session headers, CI exit codes
                         |
                         v
Scan orchestrator (runner.py)
                         |
                         v
Requester (core/requester.py)
  requests.Session -> same-origin redirect checks -> bounded HTTP response
                         |
            +------------+-------------+-------------+
            |                          |             |
            v                          v             v
   Header scanner               Crawler / parser   Config scanners
   CSP / HSTS                   URL query +        TLS certificate /
   Frame protection             HTML form fields   legacy protocol
   MIME sniffing                GET / optional     Cookie flags
   Version banners              POST               (Secure/HttpOnly/
                                Duplicate params   SameSite)
                                preserved          security.txt /
                                     |             robots.txt exposure
                            +--------+---------+
                            |                  |
                            v                  v
                       XSS scanner        SQLi scanner
                       Unique marker      Baseline response
                       Raw reflection     New DB error signature
                            |                  |
            +---------------+------------------+---------------+
            |
            v
Report (models.py / reporter/output.py)
  Rich terminal summary + JSON + escaped, script-free HTML
  Findings / remediation / evidence / coverage status / limitations
  Heuristic 0-100 score (High -15 / Medium -8 / Low -4)

Validation: loopback-only SQLite + HTML fixtures, pytest integration tests
'''
    source_page("시스템 아키텍처", "구현된 모듈과 데이터 흐름 · Python 3.11+ / requests / BeautifulSoup4 / rich", architecture, pages / "architecture.html")
    manifest = {"generated_at_utc": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
                "platform": platform.platform(), "test_exit_code": test.returncode,
                "validation_scope": "Loopback-only sqlite3 + HTML fixtures; no external targets scanned",
                "results": {key: {k: value[k] for k in ("target", "status", "requests_sent", "injection_points", "summary")}
                            for key, value in results.items()}}
    (reports / "validation.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
