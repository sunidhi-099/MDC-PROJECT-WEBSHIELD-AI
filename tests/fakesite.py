"""In-memory fake website used by tests (no real network, no real targets).

FakeAdapter plugs into requests.Session.mount(), so SafeHTTPClient runs its
real code path (scope, redirects, limits) against canned, deliberately
vulnerable pages. This is a controlled test target, NOT scan output.
"""
import io
from urllib.parse import parse_qs, urlsplit

import requests
from requests.adapters import BaseAdapter
from requests.structures import CaseInsensitiveDict
from urllib3.response import HTTPHeaderDict, HTTPResponse

PUBLIC_RESOLVER = lambda host: ["93.184.216.34"]  # noqa: E731  fake public IP


def make_response(url, status=200, body="", headers=None, cookies=()):
    hd = HTTPHeaderDict()
    for k, v in (headers or {"Content-Type": "text/html"}).items():
        hd.add(k, v)
    for c in cookies:
        hd.add("Set-Cookie", c)
    raw = HTTPResponse(body=io.BytesIO(body.encode()), headers=hd, status=status, preload_content=False)
    r = requests.Response()
    r.status_code, r.url, r.raw = status, url, raw
    r.headers = CaseInsensitiveDict(hd.items())
    r.encoding = "utf-8"
    return r


class FakeAdapter(BaseAdapter):
    def __init__(self, routes):
        super().__init__()
        self.routes = routes
        self.calls = []

    def send(self, request, **kw):
        self.calls.append(request.url)
        parts = urlsplit(request.url)
        q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        handler = self.routes.get(parts.path)
        self._req = request
        if handler is None:
            r404 = make_response(request.url, 404, "<html><body>Not found</body></html>")
            r404.request = request
            return r404
        res = handler(request, q)
        if not isinstance(res, requests.Response):
            status, body, headers, cookies = (list(res) + [None, ()])[:4] if isinstance(res, tuple) else (200, res, None, ())
            res = make_response(request.url, status, body, headers, cookies or ())
        res.request = request  # real adapters set this; requests' redirect logic needs it
        return res

    def close(self):
        pass


def vulnerable_routes():
    def home(req, q):
        return 200, ('<html><head><title>Shop</title></head><body><h1>Welcome to the demo shop with many items</h1>'
                     '<a href="/item?id=1">Item 1</a> <a href="/search?q=a">Search</a> <a href="/safe?name=x">Safe</a> '
                     '<a href="/about">About</a> <a href="/files/a.txt">file</a> <a href="http://evil.example.org/x">external</a> <a href="/loop">loop</a> '
                     '<form action="/search" method="get"><input name="q"></form>'
                     '<form action="/login" method="post"><input name="user"><input type="password" name="pw"></form>'
                     '<!-- TODO: password = hunter2 --></body></html>'), \
            {"Content-Type": "text/html", "Server": "Apache/2.4.49"}, ["sessionid=abc123; Path=/"]

    def item(req, q):  # error-based SQLi: single quote breaks, doubled quote does not
        v = q.get("id", "")
        if v.count("'") % 2 == 1:
            return 500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version", {"Content-Type": "text/html"}
        return 200, f"<html><body><p>Item {len(v)}</p><a href='/'>home</a></body></html>"

    def search(req, q):  # reflected XSS: unescaped
        return 200, f"<html><body><p>Results for {q.get('q', '')}</p></body></html>"

    def safe(req, q):  # reflected but escaped
        from html import escape
        return 200, f"<html><body><p>Hello {escape(q.get('name', ''))}</p></body></html>"

    def generic500(req, q):
        return 500, "<html><body>Internal error</body></html>"

    return {
        "/": home, "/item": item, "/search": search, "/safe": safe,
        "/about": lambda r, q: "<html><body>About us. Traceback (most recent call last): boom</body></html>",
        "/loop": lambda r, q: (302, "", {"Location": "http://evil.example.org/steal", "Content-Type": "text/html"}),
        "/robots.txt": lambda r, q: (200, "User-agent: *\nDisallow: /private\n", {"Content-Type": "text/plain"}),
        "/private": lambda r, q: "<html><body>secret area</body></html>",
        "/.env": lambda r, q: (200, "DB_PASSWORD=supersecret\nAPI_KEY=abc\n", {"Content-Type": "text/plain"}),
        "/files/": lambda r, q: "<html><head><title>Index of /files</title></head><body><a href='a.txt'>a.txt</a></body></html>",
        "/files/a.txt": lambda r, q: (200, "hello", {"Content-Type": "text/plain"}),
    }


def build_client(routes=None, base="http://shop.test/", allow_private=False, limits=None, subdomains=False, resolver=PUBLIC_RESOLVER):
    from app.security.safe_http import SafeHTTPClient, ScanControl, ScanLimits
    from app.security.scope import Scope
    limits = limits or ScanLimits(min_interval=0, max_requests=500)
    control = ScanControl(limits)
    sess = requests.Session()
    adapter = FakeAdapter(routes if routes is not None else vulnerable_routes())
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)
    sess.trust_env = False
    client = SafeHTTPClient(Scope(base, allow_subdomains=subdomains), control, allow_private=allow_private, resolver=resolver, session=sess)
    return client, adapter, control
