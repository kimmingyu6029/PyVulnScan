import re
from pathlib import Path

from bs4 import BeautifulSoup

from pyvulnscan.models import Finding


SIGNATURES = {
    "MySQL": r"You have an error in your SQL syntax|Warning[^\n]{0,80}\bmysqli?[_ (]|MySqlException",
    "PostgreSQL": r"PostgreSQL[^\n]{0,80}ERROR|pg_query\(\)[^\n]{0,80}(?:failed|error)|unterminated quoted string at or near|syntax error at or near",
    "MSSQL": r"Unclosed quotation mark after the character string|Microsoft (?:OLE DB Provider for SQL Server|SQL Native Client)|SqlException[^\n]{0,80}",
    "Oracle": r"\bORA-\d{5}\b",
    "SQLite": r"SQLite(?:3)?(?:(?:\.OperationalError|Exception)|[^\n]{0,60}(?:error|syntax))|sqlite3\.OperationalError|unrecognized token:",
}


def signatures(text):
    # Keep the surrounding DB error, not just a short signature such as "SQLite error".
    return {name: BeautifulSoup(text[match.start():match.end() + 160], "html.parser").get_text(" ", strip=True)
            for name, pattern in SIGNATURES.items()
            if (match := re.search(pattern, text, re.IGNORECASE))}


def scan(point, client):
    baseline = point.send(client)
    known = signatures(baseline.text)
    suffixes = (Path(__file__).parent.parent / "payloads" / "sqli_payloads.txt").read_text(encoding="utf-8").splitlines()
    for suffix in filter(None, suffixes):
        payload = point.fields[point.index][1] + suffix
        response = point.send(client, payload)
        new = {name: evidence for name, evidence in signatures(response.text).items() if name not in known}
        if new:
            dbms, evidence = next(iter(new.items()))
            return [Finding("Potential Error-based SQL Injection", "High", response.url,
                            f"{dbms}: {evidence[:300]}",
                            "Prepared Statement(Parameterized Query)를 적용하고 DB 오류를 외부에 노출하지 마십시오.",
                            point.method, point.parameter, point.index, payload, "new-error-signature")]
    return []
