"""Scope-bound web crawler (breadth-first).

Discovers pages, links, forms, query parameters and endpoints. It never
fetches anything outside the authorized scope: out-of-scope links are only
*counted*. All traffic goes through SafeHTTPClient.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

from app.security.netguard import normalize_url
from app.security.redact import redact_url
from app.security.safe_http import (BudgetExceeded, OutOfScope, RequestBlocked, SafeHTTPClient, ScanCancelled)

SKIP_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|css|woff2?|ttf|eot|otf|mp[34]|avi|mov|webm|zip|gz|tar|rar|7z|pdf|docx?|xlsx?|pptx?|exe|dmg|iso)$", re.I
)
SEARCH_NAMES = {"q", "s", "search", "query", "keyword", "term", "keywords"}
MAX_VARIANTS_PER_PATH = 3  # /item?id=1, ?id=2 ... would otherwise crawl forever


@dataclass
class CrawlConfig:
    max_depth: int = 2
    max_pages: int = 50
    respect_robots: bool = True
    seed_urls: list = field(default_factory=list)


@dataclass
class PageSample:
    url: str
    status: int
    headers: dict
    set_cookies: list
    text: str  # truncated body (HTML only) for passive checks
    content_type: str


@dataclass
class CrawlResult:
    assets: list = field(default_factory=list)       # dicts, stored as DiscoveredAsset rows
    samples: list = field(default_factory=list)       # PageSample for passive checks
    limitations: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    # convenience views used by the agent when selecting checks
    def of_type(self, t):
        return [a for a in self.assets if a["asset_type"] == t]


def normalize_link(base: str, href: str) -> Optional[str]:
    href = (href or "").strip()
    if not href or href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return None
    try:
        return normalize_url(urljoin(base, href))
    except ValueError:
        return None


def classify_page(url: str, content_type: str, status: int, forms: list) -> str:
    path = urlsplit(url).path.lower()
    if status >= 400:
        return "error"
    if "json" in content_type or path.startswith(("/api", "/rest", "/graphql")):
        return "api"
    if any(f["has_password"] for f in forms):
        return "login"
    if any(f["has_file"] for f in forms):
        return "upload"
    if "admin" in path:
        return "admin"
    if any(set(i["name"].lower() for i in f["inputs"]) & SEARCH_NAMES for f in forms):
        return "search"
    return "form" if forms else "content"


class Crawler:
    def __init__(self, client: SafeHTTPClient, config: CrawlConfig, on_log: Optional[Callable] = None):
        self.client = client
        self.cfg = config
        self.log = on_log or (lambda level, msg: None)

    # -- robots.txt ----------------------------------------------------
    def _load_robots(self, base_url: str) -> Optional[RobotFileParser]:
        if not self.cfg.respect_robots:
            return None
        p = urlsplit(base_url)
        robots_url = urlunsplit((p.scheme, p.netloc, "/robots.txt", "", ""))
        try:
            res = self.client.get(robots_url)
        except (OutOfScope, RequestBlocked) as exc:
            self.log("warning", f"robots.txt not fetched: {exc}")
            return None
        if res.status != 200 or "html" in res.content_type:
            return None
        rp = RobotFileParser()
        rp.parse(res.text.splitlines())
        self.log("info", "robots.txt loaded and will be respected")
        return rp

    # -- main loop -----------------------------------------------------
    def crawl(self, start_url: str) -> CrawlResult:
        result = CrawlResult()
        robots = self._load_robots(start_url)
        queue: deque = deque([(normalize_url(start_url), 0)])
        for s in self.cfg.seed_urls:  # extra in-scope entry points (e.g. REST endpoints of an SPA)
            if self.client.scope.in_scope(s):
                queue.append((normalize_url(s), 1))
        visited: set = set()
        variants: dict = {}
        seen_params: set = set()
        seen_forms: set = set()
        external_skipped = 0
        pages_fetched = 0
        errors = 0
        js_heavy = []

        while queue and pages_fetched < self.cfg.max_pages:
            url, depth = queue.popleft()
            if url in visited:
                continue
            path_key = urlsplit(url)._replace(query="", fragment="").geturl()
            if variants.get(path_key, 0) >= MAX_VARIANTS_PER_PATH and urlsplit(url).query:
                continue
            visited.add(url)
            variants[path_key] = variants.get(path_key, 0) + 1
            if robots and not robots.can_fetch(self.client.session.headers.get("User-Agent", "*"), url):
                self.log("info", f"robots.txt disallows {redact_url(url)} - skipped")
                continue
            try:
                res = self.client.get(url)
            except (ScanCancelled, BudgetExceeded):
                raise
            except (OutOfScope, RequestBlocked) as exc:
                self.log("warning", f"blocked: {exc}")
                errors += 1
                continue
            except Exception as exc:  # network error, timeout...
                self.log("warning", f"request failed for {redact_url(url)}: {exc.__class__.__name__}")
                errors += 1
                continue
            pages_fetched += 1
            if res.redirect_blocked_to:
                self.log("warning", f"redirect to out-of-scope URL not followed: {redact_url(res.redirect_blocked_to)}")
                result.limitations.append(f"{redact_url(url)} redirected outside scope; not followed")
                continue
            final = normalize_url(res.url)
            visited.add(final)
            is_html = "html" in res.content_type
            soup = BeautifulSoup(res.text, "html.parser") if is_html else None
            forms = self._extract_forms(soup, final) if soup else []
            ptype = classify_page(final, res.content_type, res.status, forms)
            result.assets.append({
                "asset_type": "page" if is_html else "endpoint", "url": final, "method": "GET",
                "status_code": res.status, "content_type": res.content_type, "depth": depth,
                "page_type": ptype, "params": [k for k, _ in parse_qsl(urlsplit(final).query)], "meta": {},
            })
            self._record_params(final, "GET", result, seen_params)
            if res.status == 200 and len(result.samples) < 25:
                result.samples.append(PageSample(final, res.status, res.headers, res.set_cookies,
                                                 res.text[:60_000] if is_html else "", res.content_type))
            if not soup:
                continue
            for f in forms:
                key = (f["action"], f["method"], tuple(sorted(i["name"] for i in f["inputs"])))
                if key in seen_forms:
                    continue
                seen_forms.add(key)
                result.assets.append({
                    "asset_type": "form", "url": f["action"], "method": f["method"], "status_code": None,
                    "content_type": "", "depth": depth, "page_type": "form",
                    "params": [i["name"] for i in f["inputs"]],
                    "meta": {"inputs": f["inputs"], "found_on": final, "in_scope": self.client.scope.in_scope(f["action"])},
                })
                for i in f["inputs"]:
                    pk = (f["action"], f["method"], i["name"])
                    if pk not in seen_params:
                        seen_params.add(pk)
                        result.assets.append({
                            "asset_type": "parameter", "url": f["action"], "method": f["method"], "status_code": None,
                            "content_type": "", "depth": depth, "page_type": "parameter", "params": [i["name"]],
                            "meta": {"source": "form", "input_type": i["type"], "found_on": final},
                        })
            if self._looks_js_rendered(soup):
                js_heavy.append(final)
            for a in soup.find_all(["a", "area", "iframe", "frame"]):
                link = normalize_link(final, a.get("href") or a.get("src"))
                if not link:
                    continue
                if not self.client.scope.in_scope(link):
                    external_skipped += 1
                    continue
                self._record_params(link, "GET", result, seen_params, found_on=final)
                if SKIP_EXT.search(urlsplit(link).path):
                    continue
                if depth < self.cfg.max_depth and link not in visited:
                    queue.append((link, depth + 1))

        if queue and pages_fetched >= self.cfg.max_pages:
            result.limitations.append(f"Page limit ({self.cfg.max_pages}) reached; {len(queue)} discovered URLs were not crawled.")
        for u in js_heavy[:5]:
            result.limitations.append(
                f"{redact_url(u)} appears to be rendered client-side (JavaScript). This crawler does not execute JavaScript, "
                "so content and links generated in the browser were NOT discovered. Use seed URLs for known API endpoints.")
        result.stats = {"pages_fetched": pages_fetched, "unique_urls": len(visited), "external_links_skipped": external_skipped,
                        "errors": errors, "requests": self.client.control.requests_made}
        return result

    # -- helpers -------------------------------------------------------
    def _record_params(self, url, method, result, seen, found_on=None):
        for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            base = urlsplit(url)._replace(query="", fragment="").geturl()
            key = (base, method, name)
            if key in seen:
                continue
            seen.add(key)
            result.assets.append({
                "asset_type": "parameter", "url": url, "method": method, "status_code": None, "content_type": "",
                "depth": 0, "page_type": "parameter", "params": [name], "meta": {"source": "query", "found_on": found_on or url},
            })

    def _extract_forms(self, soup, page_url) -> list:
        forms = []
        for f in soup.find_all("form"):
            action = normalize_link(page_url, f.get("action") or page_url) or page_url
            method = (f.get("method") or "GET").upper()
            inputs = []
            for el in f.find_all(["input", "textarea", "select"]):
                name = el.get("name")
                if not name:
                    continue
                itype = (el.get("type") or el.name).lower()
                inputs.append({"name": name, "type": itype})  # values deliberately not stored (may hold CSRF tokens)
            forms.append({
                "action": action, "method": method if method in ("GET", "POST") else "GET", "inputs": inputs,
                "has_password": any(i["type"] == "password" for i in inputs),
                "has_file": any(i["type"] == "file" for i in inputs),
            })
        return forms

    @staticmethod
    def _looks_js_rendered(soup) -> bool:
        body = soup.body
        if not body:
            return False
        text_len = len(body.get_text(" ", strip=True))
        scripts = len(soup.find_all("script", src=True)) + len(soup.find_all("script"))
        root = soup.find(id=re.compile(r"^(root|app|__next|__nuxt)$"))
        links = len(soup.find_all("a", href=True))
        return scripts > 0 and (root is not None or text_len < 120) and links <= 2 and text_len < 400
