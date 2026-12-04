"""Agentic scan workflow (LangGraph) with a deterministic fallback runner.

Nine nodes share one structured state (a TypedDict). Each node reads the state,
does one job and returns state updates; conditional edges stop the graph on
failure/cancellation. The graph cannot weaken security: the SafeHTTPClient
(scope, SSRF, rate limits, budget, cancellation) is created by the *runtime*
before the graph starts and the nodes only ever receive that client - there is
no tool or node that can issue a raw request.

"Agentic" here means: the workflow observes the discovered attack surface and
*decides* which checks to run (and which to skip, with reasons), adapts when
nodes fail, and records every decision. The decision policy is deterministic;
an LLM is OPTIONAL and used only to phrase the executive summary
(see `_llm_summary`). With no API key everything still works.

If `langgraph` is not installed, the same node functions run through a tiny
sequential runner (engine reported as "sequential-fallback").
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, TypedDict

from app.crawler.crawler import CrawlConfig, Crawler, CrawlResult
from app.ml.risk_model import VALIDATION_MULT, RiskClassifier
from app.scanner.base import Finding
from app.scanner.context import CheckContext
from app.scanner.registry import ALL_CHECKS, PROFILES, summarize_surface
from app.security.netguard import URLValidationError, validate_url
from app.security.redact import redact_text, redact_url
from app.security.safe_http import (BudgetExceeded, SafeHTTPClient, ScanCancelled, ScanControl, ScanLimits)
from app.security.scope import Scope

try:  # LangGraph is the real orchestrator when available
    from langgraph.graph import END, START, StateGraph
    HAVE_LANGGRAPH = True
except Exception:  # pragma: no cover - depends on environment
    HAVE_LANGGRAPH = False

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0.5}
NODE_PROGRESS = {"validate_target": 5, "authorize_scope": 10, "analyze_surface": 45, "select_checks": 50,
                 "execute_scan": 85, "normalize_findings": 90, "classify_risk": 94, "prioritize_findings": 97, "generate_report": 100}


class ScanState(TypedDict, total=False):
    target_url: str
    options: dict
    authorized: bool
    status: str                 # running | failed | cancelled | completed
    error: Optional[str]
    validated: dict
    scope: dict
    surface: dict
    crawl_stats: dict
    limitations: list
    selected_checks: list       # [{name, reason}]
    skipped_checks: list        # [{name, reason}]
    raw_findings: list
    findings: list
    ml_status: dict
    summary: str
    summary_source: str
    result: dict


@dataclass
class Hooks:
    """Callbacks the runtime (database layer, tests) can attach."""
    log: Callable[[str, str, str], None] = lambda node, level, msg: None
    progress: Callable[[int, str], None] = lambda pct, stage: None
    assets: Callable[[list], None] = lambda assets: None


@dataclass
class Runtime:
    allow_private: bool
    resolver: Any = None
    session: Any = None
    classifier: Optional[RiskClassifier] = None
    hooks: Hooks = field(default_factory=Hooks)
    external_cancel: Optional[Callable[[], bool]] = None
    cancel_poll_interval: float = 1.0
    allowed_ports: Any = None
    control: Optional[ScanControl] = None
    client: Optional[SafeHTTPClient] = None
    crawl: Optional[CrawlResult] = None


def _node(rt: Runtime, name: str, fn):
    """Wrap a node: logging, progress, failure handling, cancellation."""
    def wrapped(state: ScanState) -> dict:
        rt.hooks.log(name, "info", "started")
        try:
            upd = fn(state) or {}
            rt.hooks.log(name, "info", upd.pop("_msg", "completed"))
        except ScanCancelled:
            rt.hooks.log(name, "warning", "scan cancelled - no further requests will be sent")
            return {"status": "cancelled", "error": "cancelled by user"}
        except BudgetExceeded as exc:  # not a failure: stop gracefully with partial results
            rt.hooks.log(name, "warning", f"limit reached: {exc}")
            return {"limitations": state.get("limitations", []) + [f"Scan stopped early: {exc}. Results are partial."]}
        except Exception as exc:  # a node failure must never crash the worker silently
            rt.hooks.log(name, "error", f"{exc.__class__.__name__}: {redact_text(str(exc), 300)}")
            return {"status": "failed", "error": f"{name}: {exc.__class__.__name__}: {redact_text(str(exc), 300)}"}
        rt.hooks.progress(NODE_PROGRESS[name], name)
        return upd
    return wrapped


# ----------------------------------------------------------------- nodes
def make_nodes(rt: Runtime) -> dict:
    def validate_target(state):
        v = validate_url(state["target_url"], rt.allow_private, rt.resolver, rt.allowed_ports)
        return {"validated": {"url": v.url, "host": v.host, "port": v.port, "ips": v.ips}, "target_url": v.url,
                "_msg": f"URL valid; {v.host} resolves to {', '.join(v.ips)} (all addresses allowed)"}

    def authorize_scope(state):
        if not state.get("authorized"):
            raise PermissionError("target is not authorized for active testing")  # hard stop, cannot be bypassed by the agent
        o = state["options"]
        scope = Scope(state["target_url"], o.get("allow_subdomains", False), o.get("extra_domains", []))
        limits = ScanLimits(max_requests=o["max_requests"], timeout=o["timeout"], min_interval=o["min_interval"], max_duration=o["max_duration"])
        rt.control = ScanControl(limits, rt.external_cancel, rt.cancel_poll_interval)
        rt.client = SafeHTTPClient(scope, rt.control, rt.allow_private, rt.resolver, rt.session, allowed_ports=rt.allowed_ports)
        return {"scope": scope.describe(), "_msg": f"authorization confirmed; scope locked to {scope.base_host}"
                f"{' + subdomains' if scope.allow_subdomains else ''}; budget {limits.max_requests} requests / {limits.max_duration:.0f}s"}

    def analyze_surface(state):
        o = state["options"]
        crawler = Crawler(rt.client, CrawlConfig(o["max_depth"], o["max_pages"], o.get("respect_robots", True), o.get("seed_urls", [])),
                          on_log=lambda lvl, m: rt.hooks.log("analyze_surface", lvl, m))
        try:
            rt.crawl = crawler.crawl(state["target_url"])
        except BudgetExceeded:
            raise
        ctx = CheckContext(rt.client, rt.crawl, state["target_url"], max_params=o.get("max_params", 12))
        surface = summarize_surface(rt.crawl, ctx)
        rt.hooks.assets(rt.crawl.assets)
        return {"surface": surface, "crawl_stats": rt.crawl.stats, "limitations": list(rt.crawl.limitations),
                "_msg": f"crawled {rt.crawl.stats['pages_fetched']} pages; {surface['forms']} forms, {surface['parameters']} parameters, "
                        f"{surface['injection_points']} testable input points"}

    def select_checks(state):
        allowed = PROFILES[state["options"]["profile"]]["checks"]
        sel, skip = [], []
        for name, check in ALL_CHECKS.items():
            if name not in allowed:
                skip.append({"name": name, "reason": f"not part of the '{state['options']['profile']}' profile"})
                continue
            ok, why = check.relevant(state["surface"])  # the agent's decision, based on observed surface
            (sel if ok else skip).append({"name": name, "reason": why})
        if state["options"].get("max_params", 1) == 0:
            for c in list(sel):
                if ALL_CHECKS[c["name"]].active:
                    sel.remove(c); skip.append({"name": c["name"], "reason": "profile forbids active (modified-request) tests"})
        return {"selected_checks": sel, "skipped_checks": skip,
                "_msg": f"selected {[c['name'] for c in sel]}; skipped {[c['name'] for c in skip]}"}

    def execute_scan(state):
        o = state["options"]
        ctx = CheckContext(rt.client, rt.crawl, state["target_url"], log=lambda l, m: rt.hooks.log("execute_scan", l, m),
                           max_params=o.get("max_params", 12), test_post_forms=o.get("test_post_forms", False))
        raw, notes = [], list(state.get("limitations", []))
        sel = state["selected_checks"]
        for i, c in enumerate(sel):
            if rt.control.cancelled:
                return {"raw_findings": raw, "status": "cancelled", "error": "cancelled by user", "limitations": notes}
            try:
                found = ALL_CHECKS[c["name"]].run(ctx)
                raw.extend(f.to_dict() for f in found)
                rt.hooks.log("execute_scan", "info", f"check '{c['name']}' finished: {len(found)} finding(s)")
            except (ScanCancelled, BudgetExceeded):
                rt.hooks.log("execute_scan", "warning", f"check '{c['name']}' interrupted")
                if rt.control.cancelled:  # keep what was found so far, mark cancelled
                    return {"raw_findings": raw, "status": "cancelled", "error": "cancelled by user", "limitations": notes}
                notes.append(f"Budget/time limit reached during '{c['name']}'; remaining checks were not run.")
                break
            except Exception as exc:  # one broken check must not kill the scan
                rt.hooks.log("execute_scan", "error", f"check '{c['name']}' failed: {exc.__class__.__name__}")
                notes.append(f"Check '{c['name']}' failed with {exc.__class__.__name__} and produced no results.")
            rt.hooks.progress(50 + int(35 * (i + 1) / max(1, len(sel))), "execute_scan")
        return {"raw_findings": raw, "limitations": notes, "_msg": f"{len(raw)} raw findings from {len(sel)} checks, {rt.control.requests_made} requests"}

    def normalize_findings(state):
        seen, out = set(), []
        for f in state.get("raw_findings", []):
            key = (f["title"], f["target_url"], f.get("parameter"))
            if key in seen:
                continue
            seen.add(key)
            f["evidence"] = redact_text(f["evidence"], 1200)
            f["target_url"] = redact_url(f["target_url"])
            f["confidence"] = round(max(0.0, min(1.0, float(f["confidence"]))), 2)
            if f["severity"] not in SEV_RANK:
                f["severity"] = "low"
            out.append(f)
        return {"findings": out, "_msg": f"{len(state.get('raw_findings', []))} -> {len(out)} unique findings (evidence redacted)"}

    def classify_risk(state):
        clf = rt.classifier or RiskClassifier()
        status = clf.status()
        findings = state["findings"]
        if not clf.ready:
            for f in findings:
                f["ml"] = None
            return {"ml_status": status, "_msg": "ML model not trained - rule-based severity only"}
        for f in findings:
            f["ml"] = clf.predict(f)
            # Decision support: ML never overwrites the rule-based severity, it is shown alongside it.
            r, m = SEV_RANK[f["severity"]], SEV_RANK[f["ml"]["label"]]
            f["ml"]["agreement"] = "agree" if abs(r - m) == 0 or (f["severity"] == "info" and f["ml"]["label"] == "low") else ("ml_higher" if m > r else "ml_lower")
        return {"findings": findings, "ml_status": status, "_msg": f"classified {len(findings)} findings with the trained model"}

    def prioritize_findings(state):
        for f in state["findings"]:
            score = SEV_WEIGHT[f["severity"]] * (0.5 + 0.5 * f["confidence"]) * VALIDATION_MULT.get(f["verification_status"], 0.5)
            if f.get("ml") and f["ml"]["agreement"] == "ml_higher":
                score += 0.5  # model thinks it is worse: nudge up and flag for human review
            f["priority_score"] = round(score, 2)
        ordered = sorted(state["findings"], key=lambda f: -f["priority_score"])
        for i, f in enumerate(ordered, 1):
            f["priority_rank"] = i
        text, src = _summary(state, ordered)
        return {"findings": ordered, "summary": text, "summary_source": src, "_msg": f"prioritised {len(ordered)} findings (summary: {src})"}

    def generate_report(state):
        findings = state.get("findings") or []
        if not findings and state.get("raw_findings"):  # cancelled before normalisation: still redact
            findings = [dict(f, evidence=redact_text(f["evidence"], 1200), target_url=redact_url(f["target_url"])) for f in state["raw_findings"]]
        counts = {s: 0 for s in SEV_RANK}
        for f in findings:
            counts[f["severity"]] += 1
        status = state.get("status", "running")
        final = "completed" if status == "running" else status
        result = {
            "engine": "langgraph" if HAVE_LANGGRAPH else "sequential-fallback",
            "status": final, "partial": final != "completed" or any("partial" in l or "stopped early" in l for l in state.get("limitations", [])),
            "target": state.get("target_url"), "scope": state.get("scope"), "surface": state.get("surface"), "crawl_stats": state.get("crawl_stats"),
            "selected_checks": state.get("selected_checks", []), "skipped_checks": state.get("skipped_checks", []),
            "findings": findings, "severity_counts": counts, "summary": state.get("summary", ""),
            "ml_status": state.get("ml_status"), "limitations": state.get("limitations", []),
            "requests_made": rt.control.requests_made if rt.control else 0, "error": state.get("error"),
        }
        return {"result": result, "status": final, "_msg": f"structured result built ({final})"}

    fns = dict(validate_target=validate_target, authorize_scope=authorize_scope, analyze_surface=analyze_surface,
               select_checks=select_checks, execute_scan=execute_scan, normalize_findings=normalize_findings,
               classify_risk=classify_risk, prioritize_findings=prioritize_findings, generate_report=generate_report)
    return {k: _node(rt, k, v) for k, v in fns.items()}


ORDER = ["validate_target", "authorize_scope", "analyze_surface", "select_checks", "execute_scan",
         "normalize_findings", "classify_risk", "prioritize_findings", "generate_report"]


def _route(idx):
    """Edge policy: early failure -> stop; later failure/cancel -> still build a partial report."""
    def r(state):
        if state.get("status") in ("failed", "cancelled"):
            return "stop" if idx < 2 else "report"
        return "next"
    return r


def _summary(state, ordered):
    counts = {}
    for f in ordered:
        if f["verification_status"] != "informational":
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    base = (f"Scan of {state.get('target_url')} found {len(ordered)} items ("
            + ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: -SEV_RANK[kv[0]])) + "). " if counts else
            f"Scan of {state.get('target_url')} found no actionable vulnerabilities in the tested checks. ")
    top = [f for f in ordered if f["verification_status"] != "informational"][:3]
    if top:
        base += "Fix first: " + "; ".join(f"{f['title']} ({f['severity']}, {f['verification_status']})" for f in top) + "."
    llm = _llm_summary(base, top)
    return (llm, "llm") if llm else (base, "deterministic")


def _llm_summary(base, top) -> Optional[str]:
    """Optional: let an LLM rewrite the summary. Never required; any failure -> None."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    try:  # pragma: no cover - needs network + key
        import anthropic
        msg = anthropic.Anthropic(api_key=key).messages.create(
            model=os.environ.get("LLM_MODEL", "claude-sonnet-5-5"), max_tokens=300,
            messages=[{"role": "user", "content": "Rewrite this security scan summary for a non-technical manager in 3 sentences. "
                       "Do not add facts that are not present.\n\n" + base}])
        return msg.content[0].text.strip()
    except Exception:
        return None


# ----------------------------------------------------------------- runners
def build_langgraph(nodes):
    g = StateGraph(ScanState)
    for name in ORDER:
        g.add_node(name, nodes[name])
    g.add_edge(START, ORDER[0])
    for i, name in enumerate(ORDER[:-1]):
        g.add_conditional_edges(name, _route(i), {"next": ORDER[i + 1], "stop": END, "report": "generate_report"})
    g.add_edge("generate_report", END)
    return g.compile()


def run_workflow(target_url: str, options: dict, authorized: bool, rt: Runtime, force_fallback: bool = False) -> dict:
    """Run the 9-node workflow and return the structured final result dict."""
    nodes = make_nodes(rt)
    state: ScanState = {"target_url": target_url, "options": options, "authorized": authorized, "status": "running",
                        "error": None, "limitations": [], "raw_findings": [], "findings": []}
    if HAVE_LANGGRAPH and not force_fallback:
        final = build_langgraph(nodes).invoke(state)
    else:  # deterministic sequential runner with identical routing
        final, i = dict(state), 0
        while i < len(ORDER):
            final.update(nodes[ORDER[i]](final))
            if ORDER[i] == "generate_report":
                break
            route = _route(i)(final)
            i = len(ORDER) if route == "stop" else (ORDER.index("generate_report") if route == "report" else i + 1)
        if "result" not in final:  # stopped before report: produce a minimal result
            final["result"] = {"engine": "sequential-fallback", "status": final.get("status"), "error": final.get("error"), "findings": [],
                               "severity_counts": {}, "limitations": final.get("limitations", []), "partial": True}
    result = final.get("result") or {"status": final.get("status", "failed"), "error": final.get("error"), "findings": [], "severity_counts": {}, "partial": True}
    result["status"] = final.get("status") if final.get("status") in ("failed", "cancelled") else result.get("status", "completed")
    if final.get("error"):
        result["error"] = final["error"]
    return result
