"""Registry of checks + attack-surface summary used by the agent to choose checks."""
from app.crawler.crawler import CrawlResult
from app.scanner.context import CheckContext, injection_points
from app.scanner.misconfig import (CookieSecurityCheck, DirectoryListingCheck, InformationDisclosureCheck,
                                   SecurityHeadersCheck, TransportSecurityCheck)
from app.scanner.sqli import SQLInjectionCheck
from app.scanner.xss import XSSCheck

ALL_CHECKS = {c.name: c for c in (
    SecurityHeadersCheck(), CookieSecurityCheck(), TransportSecurityCheck(), DirectoryListingCheck(),
    InformationDisclosureCheck(), SQLInjectionCheck(), XSSCheck())}

# Scan profiles decide which checks are *allowed*; the agent then drops the irrelevant ones.
PROFILES = {
    "quick": {"label": "Quick - passive configuration checks only", "checks": ["security_headers", "cookie_security", "transport_security"],
              "max_depth": 1, "max_pages": 15, "max_requests": 80, "max_params": 0},
    "standard": {"label": "Standard - configuration + injection checks", "checks": list(ALL_CHECKS),
                 "max_depth": 2, "max_pages": 40, "max_requests": 300, "max_params": 12},
    "deep": {"label": "Deep - larger crawl and more parameters", "checks": list(ALL_CHECKS),
             "max_depth": 3, "max_pages": 100, "max_requests": 800, "max_params": 30},
}


def summarize_surface(crawl: CrawlResult, ctx: CheckContext) -> dict:
    return {
        "pages": len(crawl.of_type("page")), "forms": len(crawl.of_type("form")),
        "parameters": len(crawl.of_type("parameter")), "endpoints": len(crawl.of_type("endpoint")),
        "injection_points": len(injection_points(ctx)),
        "cookies_seen": sum(len(s.set_cookies) for s in crawl.samples),
        "login_pages": sum(1 for a in crawl.assets if a.get("page_type") == "login"),
    }
