from app.crawler.crawler import CrawlConfig, Crawler
from app.scanner.context import CheckContext, injection_points
from app.scanner.misconfig import (CookieSecurityCheck, DirectoryListingCheck, InformationDisclosureCheck,
                                   SecurityHeadersCheck, TransportSecurityCheck)
from app.scanner.registry import summarize_surface
from app.scanner.sqli import SQLInjectionCheck, find_db_error
from app.scanner.xss import XSSCheck
from tests.fakesite import build_client


def do_crawl(routes=None, **cfg):
    client, adapter, control = build_client(routes)
    crawl = Crawler(client, CrawlConfig(**cfg)).crawl("http://shop.test/")
    return client, adapter, crawl


def test_crawler_discovers_surface_and_stays_in_scope():
    client, adapter, crawl = do_crawl(max_depth=2, max_pages=30)
    urls = {a["url"] for a in crawl.assets if a["asset_type"] in ("page", "endpoint")}
    assert "http://shop.test/about" in urls and "http://shop.test/item?id=1" in urls
    assert crawl.stats["external_links_skipped"] >= 1
    assert all("evil.example.org" not in c for c in adapter.calls)
    forms = crawl.of_type("form")
    assert {f["method"] for f in forms} == {"GET", "POST"}
    assert any(a["page_type"] == "login" for a in crawl.assets)
    assert any(a["params"] == ["id"] for a in crawl.of_type("parameter"))


def test_crawler_no_duplicates_and_respects_robots():
    client, adapter, crawl = do_crawl()
    page_urls = [a["url"] for a in crawl.assets if a["asset_type"] == "page"]
    assert len(page_urls) == len(set(page_urls))
    assert not any(c.endswith("/private") for c in adapter.calls)


def test_crawler_page_and_depth_limits():
    _, _, crawl = do_crawl(max_pages=2)
    assert crawl.stats["pages_fetched"] <= 2
    assert any("Page limit" in l for l in crawl.limitations)
    _, _, crawl0 = do_crawl(max_depth=0, max_pages=50)
    assert {a["url"] for a in crawl0.of_type("page")} == {"http://shop.test/"}


def test_crawler_reports_js_rendered_pages():
    routes = {"/": lambda r, q: '<html><body><div id="root"></div><script src="/app.js"></script></body></html>'}
    _, _, crawl = do_crawl(routes)
    assert any("client-side" in l for l in crawl.limitations)


def ctx_for(client, crawl):
    return CheckContext(client=client, crawl=crawl, base_url="http://shop.test/")


def test_sqli_confirmed_only_with_differential_and_generic_500_ignored():
    client, _, crawl = do_crawl(max_depth=2, max_pages=30)
    fs = SQLInjectionCheck().run(ctx_for(client, crawl))
    sq = [f for f in fs if f.parameter == "id"]
    assert len(sq) == 1 and sq[0].verification_status == "confirmed" and sq[0].cwe == "CWE-89"
    assert "No data was extracted" in sq[0].evidence
    # generic 500 on both variants -> no finding
    routes = {"/": lambda r, q: "<a href='/p?x=1'>p</a>", "/p": lambda r, q: (500, "<html>Internal error</html>", {"Content-Type": "text/html"})}
    c2, _, cr2 = do_crawl(routes)
    assert SQLInjectionCheck().run(ctx_for(c2, cr2)) == []


def test_sqli_error_without_differential_is_only_potential():
    routes = {"/": lambda r, q: "<a href='/p?x=1'>p</a>",
              "/p": lambda r, q: (500, "SQLITE_ERROR: near \"'\": syntax error", {"Content-Type": "text/html"}) if "'" in q.get("x", "") else "<html>ok</html>"}
    c, _, cr = do_crawl(routes)
    fs = SQLInjectionCheck().run(ctx_for(c, cr))
    assert len(fs) == 1 and fs[0].verification_status == "potential"


def test_db_error_signatures_not_fooled_by_generic_text():
    assert find_db_error("Something went wrong, error 500") is None
    assert find_db_error("ORA-00933: SQL command not properly ended")[0] == "Oracle"


def test_xss_confirmed_on_unescaped_and_clean_on_escaped():
    client, _, crawl = do_crawl(max_depth=2, max_pages=30)
    fs = XSSCheck().run(ctx_for(client, crawl))
    by_param = {(f.target_url, f.verification_status) for f in fs}
    assert ("http://shop.test/search", "confirmed") in by_param
    safe = [f for f in fs if f.target_url.endswith("/safe")]
    assert safe and all(f.verification_status == "informational" for f in safe)
    assert all("<script" not in f.evidence.lower() for f in fs)


def test_headers_cookies_transport_info_dirlist():
    client, _, crawl = do_crawl(max_depth=2, max_pages=30)
    ctx = ctx_for(client, crawl)
    titles = [f.title for f in SecurityHeadersCheck().run(ctx)]
    assert "Missing Content-Security-Policy header" in titles
    assert any("version disclosure" in t for t in titles)
    assert not any("HSTS" in t for t in titles)  # http site: HSTS not applicable
    cookies = CookieSecurityCheck().run(ctx)
    assert any("HttpOnly" in f.title for f in cookies) and all("abc123" not in f.evidence for f in cookies)
    assert any("HTTP does not redirect to HTTPS" in f.title for f in TransportSecurityCheck().run(ctx))  # fake serves https too
    assert any(f.title == "Directory listing enabled" for f in DirectoryListingCheck().run(ctx))
    info = InformationDisclosureCheck().run(ctx)
    assert any(".env" in f.title for f in info) and all("supersecret" not in f.evidence for f in info)
    assert any("Python stack trace" in f.title for f in info)


def test_secure_site_has_few_findings():
    hdr = {"Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}
    routes = {"/": lambda r, q: (200, "<html><body>hi</body></html>", hdr, [])}
    c, _, cr = do_crawl(routes)
    assert SecurityHeadersCheck().run(ctx_for(c, cr)) == []


def test_surface_summary_and_injection_points():
    client, _, crawl = do_crawl(max_depth=2, max_pages=30)
    ctx = ctx_for(client, crawl)
    s = summarize_surface(crawl, ctx)
    assert s["injection_points"] >= 3 and s["forms"] == 2
    assert all(p["method"] == "GET" for p in injection_points(ctx))  # POST forms are not tested by default
