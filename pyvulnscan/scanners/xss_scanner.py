from pathlib import Path
from uuid import uuid4

from pyvulnscan.core.crawler import is_html
from pyvulnscan.models import Finding


def scan(point, client):
    templates = (Path(__file__).parent.parent / "payloads" / "xss_payloads.txt").read_text(encoding="utf-8").splitlines()
    for template in filter(None, templates):
        payload = template.format(marker=uuid4().hex[:16])
        response = point.send(client, payload)
        if is_html(response) and payload in response.text:
            # Exact reflection is a useful lead, but not proof of JavaScript execution.
            return [Finding("Potential Reflected XSS", "Medium", response.url,
                            payload, "출력 컨텍스트에 맞는 HTML/속성/JavaScript 인코딩을 적용하십시오.",
                            point.method, point.parameter, point.index, payload, "unescaped-reflection")]
    return []
