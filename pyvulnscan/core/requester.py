"""A single-origin HTTP client with bounded traffic and response size."""
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests


class ScanError(Exception):
    pass


class RequestLimit(ScanError):
    pass


def normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("HTTP(S) URL with a host is required")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URL credentials are not supported; use --header")
        host = parts.hostname.encode("idna").decode("ascii").lower()
        if ":" in host:
            host = f"[{host}]"
        port = parts.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        netloc = host
        if port and port != {"http": 80, "https": 443}[parts.scheme.lower()]:
            netloc += f":{port}"
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    except (ValueError, UnicodeError) as exc:
        raise ScanError(f"Invalid target URL: {exc}") from exc


def origin(url: str) -> tuple:
    p = urlsplit(normalize_url(url))
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


class Requester:
    def __init__(self, target: str, *, delay: float = 0.2, timeout: float = 5,
                 max_requests: int = 200, max_body_bytes: int = 2_000_000,
                 headers: dict | None = None):
        self.target = normalize_url(target)
        self.scope = origin(self.target)
        self.delay, self.timeout = delay, timeout
        self.max_requests, self.max_body_bytes = max_requests, max_body_bytes
        self.requests_sent = 0
        self._last_request: float | None = None
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "PyVulnScan/1.0 (authorized security checks)"})
        self.session.headers.update(headers or {})

    def in_scope(self, url: str) -> bool:
        try:
            return origin(url) == self.scope
        except ScanError:
            return False

    def close(self) -> None:
        self.session.close()

    def request(self, method: str, url: str, *, params=None, data=None) -> requests.Response:
        url = normalize_url(url)
        method = method.upper()
        if method not in ("GET", "POST"):
            raise ScanError("Only GET and POST are supported")
        for hop in range(6):
            if not self.in_scope(url):
                raise ScanError(f"Blocked out-of-scope request: {url}")
            if self.requests_sent >= self.max_requests:
                raise RequestLimit(f"Request budget exhausted ({self.max_requests})")
            if self._last_request is not None:
                time.sleep(max(0, self.delay - (time.monotonic() - self._last_request)))
            self.requests_sent += 1
            self._last_request = time.monotonic()
            try:
                with self.session.request(method, url, params=params, data=data,
                                          timeout=self.timeout, allow_redirects=False,
                                          stream=True) as response:
                    chunks, size = [], 0
                    deadline = time.monotonic() + self.timeout
                    for chunk in response.iter_content(65536):
                        size += len(chunk)
                        if size > self.max_body_bytes:
                            raise ScanError(f"Response exceeds {self.max_body_bytes} bytes: {response.url}")
                        if time.monotonic() > deadline:
                            raise ScanError(f"Response read deadline exceeded: {response.url}")
                        chunks.append(chunk)
                    response._content = b"".join(chunks)
                    response._content_consumed = True
            except requests.RequestException as exc:
                raise ScanError(f"HTTP request failed ({type(exc).__name__}): {url}") from exc
            if response.status_code not in (301, 302, 303, 307, 308) or "Location" not in response.headers:
                return response
            if hop == 5:
                raise ScanError("Too many redirects (maximum 5)")
            destination = normalize_url(urljoin(response.url, response.headers["Location"]))
            if not self.in_scope(destination):
                raise ScanError(f"Blocked out-of-scope redirect: {destination}")
            if response.status_code == 303 or (response.status_code in (301, 302) and method == "POST"):
                method, data = "GET", None
            url, params = destination, None
        raise ScanError("Redirect handling failed")
