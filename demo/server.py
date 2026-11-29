"""Intentionally vulnerable, loopback-only lab. Never deploy this server."""
import argparse
import html
import sqlite3
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit


class LabHandler(BaseHTTPRequestHandler):
    server_version = "PyVulnScan-Lab/1.0"
    sys_version = ""

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        parts = urlsplit(self.path)
        fields = parse_qs(parts.query, keep_blank_values=True)
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", "0"))
            if length > 65536:
                self.send_error(413)
                return
            fields.update(parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True))
        if parts.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/outside")
            self.end_headers()
            return
        if parts.path == "/internal-redirect":
            self.send_response(302)
            self.send_header("Location", "/safe?q=hello&id=1")
            self.end_headers()
            return
        if parts.path == "/slow":
            import time
            time.sleep(0.2)
        if parts.path == "/slow":
            body = "slow response"
        elif parts.path == "/baseline-error":
            body = "<p>SQLite error: syntax error</p>"
        elif parts.path == "/large":
            body = "x" * 10000
        elif parts.path in ("/vulnerable", "/safe"):
            safe = parts.path == "/safe"
            q = fields.get("q", ["hello"])[0]
            item_id = fields.get("id", ["1"])[0]
            with sqlite3.connect(":memory:") as db:
                db.execute("CREATE TABLE items (id INTEGER, title TEXT)")
                db.execute("INSERT INTO items VALUES (1, 'Practice item')")
                try:
                    if safe:
                        rows = db.execute("SELECT title FROM items WHERE id = ?", (item_id,)).fetchall()
                    else:
                        rows = db.execute("SELECT title FROM items WHERE id = " + item_id).fetchall()
                    result = html.escape(str(rows))
                except sqlite3.Error as exc:
                    result = "Invalid input" if safe else f"SQLite error: {html.escape(str(exc))}"
            reflection = html.escape(q, quote=True) if safe else q
            body = f'''<!doctype html><meta charset="utf-8"><title>PyVulnScan Local Lab</title>
                <h1>{'Safe' if safe else 'Vulnerable'} local fixture</h1>
                <p>Query: {reflection}</p><p>Database: {result}</p>
                <form action="{parts.path}" method="GET"><input name="q" value="hello"><input name="id" value="1"></form>
                <form action="{parts.path}" method="POST"><textarea name="q">hello</textarea><input name="id" value="1"></form>'''
        else:
            self.send_error(404)
            return
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        if parts.path == "/safe":
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            # Remove the intentionally versioned lab banner on the safe route.
            self._headers_buffer = [h for h in self._headers_buffer if not h.lower().startswith(b"server:")]
        self.end_headers()
        try:
            self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass


@contextmanager
def running_lab(port=0):
    server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with running_lab(args.port) as base:
        print(f"Loopback lab: {base}/vulnerable?q=hello&id=1", flush=True)
        print(f"Safe control: {base}/safe?q=hello&id=1", flush=True)
        try:
            from threading import Event
            Event().wait()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
