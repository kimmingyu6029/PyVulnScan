import html
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text


def write_json(report, path):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def print_report(report, *, console_html=None):
    console = Console(record=bool(console_html), width=110)
    console.print(Text("PyVulnScan 1.0 | Authorized web security checks", style="bold cyan"))
    console.print(Text(f"Target: {report.target}"))
    console.print(Text(f"Status: {report.status} | Requests: {report.requests_sent} | Injection points: {report.injection_points}"))
    counts = report.to_dict()["summary"]
    console.print(Text(" | ".join(f"{name}: {count}" for name, count in counts.items()) + f" | Score: {report.score}/100"))
    table = Table(title="Findings (heuristic checks)", show_lines=True)
    for label in ("Severity", "Finding", "Method / Parameter", "Evidence"):
        table.add_column(label, overflow="fold")
    colors = {"High": "red", "Medium": "yellow", "Low": "cyan", "Info": "blue"}
    for f in report.findings:
        table.add_row(Text(f.severity, style=colors[f.severity]), Text(f.type),
                      Text(f"{f.method} / {f.parameter or '-'}"), Text(f.evidence[:180]))
    console.print(table)
    for warning in report.warnings:
        console.print(Text(f"Warning: {warning}", style="yellow"))
    console.print(Text("XSS: raw reflection only. SQLi: new DB error only. Manual confirmation required.", style="dim"))
    if console_html:
        path = Path(console_html)
        path.parent.mkdir(parents=True, exist_ok=True)
        console.save_html(str(path), clear=False)


def write_html(report, path):
    def esc(value):
        return html.escape(str(value if value is not None else "—"), quote=True)

    data = report.to_dict()
    cards = "".join(f'<div class="card"><small>{level}</small><strong>{count}</strong></div>'
                    for level, count in data["summary"].items())
    rows = "".join(f'''<tr><td><span class="severity {f.severity}">{esc(f.severity)}</span></td>
        <td><b>{esc(f.type)}</b><p>{esc(f.method)} · {esc(f.parameter)} · index {esc(f.parameter_index)}</p>
        <small>{esc(f.url)}</small></td><td><code>{esc(f.evidence)}</code><p>{esc(f.remediation)}</p>
        <small>Confidence: {esc(f.confidence)}</small></td></tr>''' for f in report.findings)
    warnings = "".join(f"<li>{esc(w)}</li>" for w in report.warnings)
    limits = "".join(f"<li>{esc(w)}</li>" for w in data["limitations"])
    document = '''<!doctype html><html lang="ko"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <title>PyVulnScan · Scan report</title><style>
    *{box-sizing:border-box}body{font:15px/1.6 'Segoe UI','Malgun Gothic',sans-serif;background:#f2f5f9;color:#142238;margin:0}
    main{max-width:1280px;margin:auto;padding:48px 36px}header{border-top:5px solid #16756c;padding:26px 0}
    .eyebrow{color:#16756c;font-size:12px;letter-spacing:2px;font-weight:700}h1{font-size:40px;margin:8px 0}
    h2{font-size:20px}p{margin:6px 0}small{color:#526278}code,small{overflow-wrap:anywhere}
    .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin:26px 0}
    .card{background:white;border:1px solid #dae1e9;padding:18px 22px;border-radius:8px}.card strong{display:block;font-size:36px}
    table{width:100%;border-collapse:collapse;background:white}th{text-align:left;background:#172b42;color:white}
    td,th{padding:18px;vertical-align:top;border-bottom:1px solid #dde4ec}td:first-child{width:100px}td:nth-child(2){width:39%}
    code{font:13px/1.6 Consolas,monospace;color:#993447;white-space:pre-wrap}.severity{font-size:12px;font-weight:bold;padding:4px 8px;border-radius:4px;background:#eaf0f5}
    .High{color:#a12637;background:#ffe8eb}.Medium{color:#8a5700;background:#fff1cf}.Low{color:#096e77}.Info{color:#34539b}
    .note{padding:20px 24px;background:#e6eef5;margin-top:24px;border-left:4px solid #52728e}li{margin:6px 0}
    @media(max-width:700px){main{padding:20px 12px}.cards{grid-template-columns:repeat(2,1fr)}td,th{padding:8px}h1{font-size:30px}}
    </style><main><header><div class="eyebrow">PYTHON · WEB SECURITY · LOCAL VALIDATION</div>
    <h1>PyVulnScan / Scan report</h1><p>''' + esc(report.target) + '''</p><small>UTC ''' + esc(report.scan_timestamp) + '''</small>
    <p>Status: <b>''' + esc(report.status) + '''</b> · Requests: ''' + str(report.requests_sent) + ''' · Injection points: ''' + str(report.injection_points) + ''' · Score: ''' + str(report.score) + '''/100</p>
    </header><div class="cards">''' + cards + '''</div><h2>탐지 결과 / Findings</h2>
    <table><thead><tr><th>Severity</th><th>Check / Target</th><th>Evidence / Remediation</th></tr></thead><tbody>''' + (rows or '<tr><td colspan="3">No findings detected by the selected checks.</td></tr>') + '''</tbody></table>
    <div class="note"><b>범위 및 해석</b><ul>''' + limits + '''</ul></div>''' + (
        '<div class="note"><b>Coverage warnings</b><ul>' + warnings + '</ul></div>' if warnings else '') + '</main></html>'
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
