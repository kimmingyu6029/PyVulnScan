from dataclasses import dataclass
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup


@dataclass
class InjectionPoint:
    url: str
    method: str
    fields: list[tuple[str, str]]
    index: int
    source: str

    @property
    def parameter(self) -> str:
        return self.fields[self.index][0]

    def send(self, client, payload: str | None = None):
        fields = list(self.fields)
        if payload is not None:
            fields[self.index] = (self.parameter, payload)
        return client.request(self.method, self.url,
                              **{"params" if self.method == "GET" else "data": fields})


def is_html(response) -> bool:
    mime = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    return mime in ("text/html", "application/xhtml+xml")


def discover(response, client, *, include_post=False, max_points=30):
    points, warnings = [], []
    seen = set()

    def add(url, method, fields, indices, source):
        for index in indices:
            key = (url, method, tuple(fields), index)
            if key not in seen:
                seen.add(key)
                points.append(InjectionPoint(url, method, fields, index, source))

    parts = urlsplit(response.url)
    fields = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=1000)
    add(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), "GET", fields,
        range(len(fields)), "query")
    if is_html(response):
        soup = BeautifulSoup(response.text, "html.parser")
        base = response.url
        if soup.find("base", href=True):
            base = urljoin(base, soup.find("base", href=True)["href"])
        for form in soup.find_all("form"):
            action = urljoin(base, form.get("action") or response.url)
            if not client.in_scope(action):
                warnings.append(f"Skipped out-of-scope form: {action}")
                continue
            method = str(form.get("method", "get")).upper()
            if method == "POST" and not include_post:
                warnings.append("POST forms skipped; enable --include-post for authorized form submission.")
                continue
            if method not in ("GET", "POST"):
                warnings.append(f"Skipped unsupported form method: {method}")
                continue
            if method == "POST" and form.get("enctype", "application/x-www-form-urlencoded").lower() != "application/x-www-form-urlencoded":
                warnings.append("Skipped non-urlencoded POST form.")
                continue
            fields, indices = [], []
            submit_added = False
            for control in form.find_all(["input", "textarea", "select", "button"]):
                if not control.get("name") or control.has_attr("disabled"):
                    continue
                if any(parent.name == "fieldset" and parent.has_attr("disabled") for parent in control.parents):
                    continue
                kind = str(control.get("type", "submit" if control.name == "button" else "text")).lower()
                if kind == "submit":
                    # Simulate clicking the first named submit control. Some handlers require it.
                    if not submit_added:
                        fields.append((str(control["name"]), str(control.get("value", ""))))
                        submit_added = True
                    continue
                if kind in ("button", "reset", "image", "file", "password"):
                    continue
                if kind in ("checkbox", "radio") and not control.has_attr("checked"):
                    continue
                if control.name == "textarea":
                    values = [control.get_text()]
                elif control.name == "select":
                    options = [o for o in control.find_all("option") if not o.has_attr("disabled")]
                    selected = [o for o in options if o.has_attr("selected")]
                    if not selected and not control.has_attr("multiple"):
                        selected = options[:1]
                    if not control.has_attr("multiple"):
                        selected = selected[:1]
                    values = [str(o.get("value", o.get_text())) for o in selected]
                else:
                    values = [str(control.get("value", "on" if kind in ("checkbox", "radio") else ""))]
                for value in values:
                    if kind != "hidden":
                        indices.append(len(fields))
                    fields.append((str(control["name"]), value))
            p = urlsplit(action)
            action = urlunsplit((p.scheme, p.netloc, p.path, "" if method == "GET" else p.query, ""))
            add(action, method, fields, indices, "form")
    if len(points) > max_points:
        warnings.append(f"Injection points truncated from {len(points)} to {max_points}.")
    return points[:max_points], list(dict.fromkeys(warnings))
