"""Context object handed to every check + helpers to enumerate injection points."""
from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import parse_qsl, urlsplit

from app.crawler.crawler import CrawlResult


@dataclass
class CheckContext:
    client: object                      # SafeHTTPClient
    crawl: CrawlResult
    base_url: str
    log: Callable = lambda level, msg: None
    max_params: int = 15                # cap on injection points tested
    test_post_forms: bool = False       # POST can change server state -> off by default
    extra: dict = field(default_factory=dict)


def injection_points(ctx: CheckContext) -> list:
    """Parameters that are safe & useful to test with benign probes."""
    points, seen = [], set()
    for a in ctx.crawl.assets:
        if a["asset_type"] == "parameter" and a["method"] == "GET" and a["meta"].get("source") == "query":
            parts = urlsplit(a["url"])
            base = parts._replace(query="", fragment="").geturl()
            params = dict(parse_qsl(parts.query, keep_blank_values=True))
            name = a["params"][0]
            key = (base, "GET", name)
            if key not in seen and name in params:
                seen.add(key)
                points.append({"url": base, "method": "GET", "params": params, "param": name, "source": "query", "asset_type": "api" if "/api" in base or "/rest" in base else "page"})
        elif a["asset_type"] == "form" and a["meta"].get("in_scope", True):
            if a["method"] == "POST" and not ctx.test_post_forms:
                continue
            inputs = [i for i in a["meta"].get("inputs", []) if i["type"] not in ("submit", "button", "file", "password", "hidden", "image", "reset", "checkbox", "radio")]
            if not inputs:
                continue
            base_params = {i["name"]: "test" for i in a["meta"].get("inputs", []) if i["type"] not in ("submit", "button", "file", "password", "image", "reset")}
            for i in inputs:
                key = (a["url"], a["method"], i["name"])
                if key in seen:
                    continue
                seen.add(key)
                points.append({"url": a["url"], "method": a["method"], "params": dict(base_params), "param": i["name"], "source": "form", "asset_type": "form"})
    return points[: ctx.max_params]


def send(ctx: CheckContext, point: dict, value: str):
    params = dict(point["params"])
    params[point["param"]] = value
    if point["method"] == "GET":
        return ctx.client.get(point["url"], params=params)
    return ctx.client.request("POST", point["url"], data=params)


def similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).quick_ratio() if len(a) + len(b) > 20000 else difflib.SequenceMatcher(None, a[:4000], b[:4000]).ratio()
