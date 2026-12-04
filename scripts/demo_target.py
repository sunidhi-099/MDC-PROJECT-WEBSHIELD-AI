"""Local demo targets for evaluation without Docker (bound strictly to 127.0.0.1).

Runs one or all three controlled test targets so you can compare different scan
results and generate distinct PDF/JSON reports:
  - 8000 (vulnerable): SQLi, reflected XSS, exposed .env, directory listing, weak cookie/headers
  - 8001 (hardened):   CSP/XFO/nosniff/Referrer/Permissions headers, HttpOnly+SameSite cookie, safe escaping
  - 8002 (misconfig):  No parameters (agent skips SQLi/XSS), exposed .git/HEAD, phpinfo, directory listing

Usage:
    python scripts/demo_target.py --all
    python scripts/demo_target.py --site vulnerable --port 8000
"""
import argparse
import os
import sys
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.fakesite import vulnerable_routes  # noqa: E402


def hardened_routes():
    sec_headers = {
        "Content-Type": "text/html",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }

    def home(req, q):
        body = (
            "<html><head><title>Secure Bank Portal</title></head><body>"
            "<h1>Welcome to the Hardened Portal</h1>"
            '<a href="/item?id=1">Account Overview</a> <a href="/search?q=help">Help Search</a>'
            '<form action="/search" method="get"><input name="q"></form>'
            "</body></html>"
        )
        return 200, body, sec_headers, ["sid=hardened; Path=/; HttpOnly; SameSite=Strict"]

    def item(req, q):
        raw = q.get("id", "1")
        safe_val = escape(raw) if raw.isdigit() else "invalid-id"
        return 200, f"<html><body><p>Account record #{safe_val}</p><a href='/'>home</a></body></html>", sec_headers

    def search(req, q):
        return 200, f"<html><body><p>Search results for {escape(q.get('q', ''))}</p></body></html>", sec_headers

    return {"/": home, "/item": item, "/search": search}


def misconfig_routes():
    weak_headers = {
        "Content-Type": "text/html",
        "Content-Security-Policy": "default-src * 'unsafe-inline'",
        "X-Powered-By": "PHP/8.1.2",
    }

    def home(req, q):
        body = (
            "<html><head><title>Legacy Corporate Static Site</title></head><body>"
            "<h1>Company Announcements</h1>"
            '<a href="/news.html">News</a> <a href="/uploads/report.txt">Public File</a>'
            "</body></html>"
        )
        return 200, body, weak_headers

    return {
        "/": home,
        "/news.html": lambda r, q: (200, "<html><body><p>Quarterly update published.</p></body></html>", weak_headers),
        "/uploads/": lambda r, q: (200, "<html><head><title>Index of /uploads</title></head><body><a href='report.txt'>report.txt</a></body></html>", weak_headers),
        "/uploads/report.txt": lambda r, q: (200, "Q4 summary", {"Content-Type": "text/plain"}),
        "/.git/HEAD": lambda r, q: (200, "ref: refs/heads/main\n", {"Content-Type": "text/plain"}),
        "/phpinfo.php": lambda r, q: (200, "<html><body><h1>PHP Version 8.1.2</h1><p>phpinfo()</p></body></html>", weak_headers),
    }


SITES = {
    "vulnerable": (8000, vulnerable_routes),
    "hardened": (8001, hardened_routes),
    "misconfig": (8002, misconfig_routes),
}


def make_handler(routes, verify_token=None):
    class DemoHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            parts = urlsplit(self.path)
            if verify_token and parts.path == "/.well-known/webshield-verification.txt":
                self._write(200, verify_token, {"Content-Type": "text/plain"}, ())
                return
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            handler = routes.get(parts.path)
            if handler is None:
                self._write(404, "<html><body>Not found</body></html>", {"Content-Type": "text/html"}, ())
                return
            res = handler(None, q)
            if isinstance(res, tuple):
                status, body, headers, cookies = (list(res) + [None, ()])[:4]
                self._write(status, body, headers or {"Content-Type": "text/html"}, cookies or ())
            else:
                self._write(200, res, {"Content-Type": "text/html"}, ())

        def _write(self, status, body, headers, cookies):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            for c in cookies:
                self.send_header("Set-Cookie", c)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            print(f"[demo-target:{self.server.server_port}] {self.address_string()} - {fmt % args}")

    return DemoHandler


def main():
    p = argparse.ArgumentParser(description="Run local demo target(s) on 127.0.0.1")
    p.add_argument("--site", choices=list(SITES), default="vulnerable")
    p.add_argument("--port", type=int, default=int(os.environ.get("DEMO_PORT", "0")))
    p.add_argument("--token", default=os.environ.get("WEBSHIELD_VERIFY_TOKEN"))
    p.add_argument("--all", action="store_true", help="Run all 3 demo sites on ports 8000, 8001, 8002")
    args = p.parse_args()

    if args.all:
        servers = []
        for name, (port, builder) in SITES.items():
            srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(builder(), args.token))
            servers.append((name, port, srv))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            print(f"Demo target '{name}' running at http://127.0.0.1:{port}/")
        print("All 3 demo targets running (Ctrl+C to stop)")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            for _, _, srv in servers:
                srv.shutdown()
    else:
        default_port, builder = SITES[args.site]
        port = args.port or default_port
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(builder(), args.token))
        print(f"Demo target '{args.site}' running at http://127.0.0.1:{port}/ (Ctrl+C to stop)")
        server.serve_forever()


if __name__ == "__main__":
    main()
