"""WebShield AI - Streamlit Community Cloud entry point.

Uses the exact same security controls, crawler, non-destructive scanners,
9-node LangGraph workflow, Random Forest risk model, and PDF/JSON report
generator as the Flask application, in a self-contained Streamlit interface.
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from urllib.parse import urlsplit

import pandas as pd
import requests
import streamlit as st

from app.agents.workflow import HAVE_LANGGRAPH, Hooks, Runtime, run_workflow
from app.ml.risk_model import RiskClassifier, train
from app.reports.generator import build_report_dict, report_to_json, report_to_pdf
from app.scanner.registry import PROFILES
from app.security.netguard import URLValidationError, validate_url
from app.security.safe_http import OutOfScope, RequestBlocked, SafeHTTPClient, ScanControl, ScanLimits
from app.security.scope import Scope
from scripts.demo_target import hardened_routes, misconfig_routes
from tests.fakesite import PUBLIC_RESOLVER, FakeAdapter, vulnerable_routes

ALLOWED_CLOUD_PORTS = (80, 443, 8080, 8443)
LAB_BUILDERS = {
    "Vulnerable Demo Shop (SQLi + XSS + .env + Weak Headers)": ("http://demo-shop.test/", vulnerable_routes),
    "Hardened Secure Portal (Clean Comparison Baseline)": ("http://secure-portal.test/", hardened_routes),
    "Misconfigured Static Site (No Params -> Agent Skips SQLi/XSS)": ("http://legacy-static.test/", misconfig_routes),
}

st.set_page_config(page_title="WebShield AI — Security Scanner", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_classifier() -> RiskClassifier:
    """Load the trained Random Forest model, or train from synthetic data if missing/incompatible."""
    clf = RiskClassifier()
    if not clf.ready:
        train()
        clf = RiskClassifier()
    return clf


def build_lab_session(routes_fn) -> requests.Session:
    sess = requests.Session()
    adapter = FakeAdapter(routes_fn())
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)
    sess.trust_env = False
    return sess


def verify_public_ownership(url: str, token: str) -> tuple[bool, str]:
    """Verify domain control via /.well-known/webshield-verification.txt or <meta> tag."""
    try:
        v = validate_url(url, allow_private=False, allowed_ports=ALLOWED_CLOUD_PORTS)
    except URLValidationError as exc:
        return False, f"Blocked by SSRF / URL guard: {exc}"
    scope = Scope(v.url, False, [])
    client = SafeHTTPClient(
        scope,
        ScanControl(ScanLimits(max_requests=4, timeout=8, min_interval=0.2, max_duration=30)),
        allow_private=False,
        allowed_ports=ALLOWED_CLOUD_PORTS,
    )
    parts = urlsplit(v.url)
    root = f"{parts.scheme}://{parts.netloc}"
    try:
        r = client.get(f"{root}/.well-known/webshield-verification.txt")
        if r.status == 200 and r.text.strip() == token:
            return True, "Verified via /.well-known/webshield-verification.txt"
        r2 = client.get(root + "/")
        if r2.status == 200 and re.search(
            r'<meta[^>]+name=["\']webshield-verification["\'][^>]+content=["\']' + re.escape(token) + r'["\']',
            r2.text,
            re.I,
        ):
            return True, "Verified via <meta name='webshield-verification'> tag"
        return False, "Verification token not found on target."
    except (RequestBlocked, OutOfScope) as exc:
        return False, f"Verification blocked: {exc}"
    except Exception as exc:
        return False, f"Could not reach target: {exc.__class__.__name__}"


def execute_scan(target_url: str, profile: str, authorization_label: str, lab_builder=None):
    clf = get_classifier()
    logs: list[dict] = []
    assets: list[dict] = []
    p = PROFILES[profile]
    options = {
        "profile": profile,
        "max_depth": p["max_depth"],
        "max_pages": p["max_pages"],
        "max_requests": p["max_requests"],
        "max_params": p["max_params"],
        "timeout": 8.0,
        "min_interval": 0.0 if lab_builder else 0.3,
        "max_duration": 120,
        "respect_robots": True,
        "seed_urls": [],
        "allow_subdomains": False,
        "extra_domains": [],
    }
    hooks = Hooks(
        log=lambda node, level, msg: logs.append({"node": node, "level": level, "message": str(msg)}),
        assets=lambda items: assets.extend(items),
    )
    if lab_builder is not None:
        rt = Runtime(
            allow_private=False,
            resolver=PUBLIC_RESOLVER,
            session=build_lab_session(lab_builder),
            classifier=clf,
            hooks=hooks,
        )
    else:
        rt = Runtime(allow_private=False, classifier=clf, hooks=hooks, allowed_ports=ALLOWED_CLOUD_PORTS)

    started = datetime.now(timezone.utc).isoformat()
    result = run_workflow(target_url, options, authorized=True, rt=rt)
    finished = datetime.now(timezone.utc).isoformat()
    result["assets_sample"] = assets[:200]

    meta = {
        "scan_uid": "SCAN-" + secrets.token_hex(5).upper(),
        "started_at": started,
        "finished_at": finished,
        "target_url": target_url,
        "authorization": authorization_label,
        "scope": urlsplit(target_url).netloc,
        "profile": profile,
        "status": result.get("status", "completed"),
        "configuration": options,
    }
    report_dict = build_report_dict(meta, result, clf.status().get("metrics"))
    st.session_state["last_run"] = {
        "result": result,
        "logs": logs,
        "assets": assets,
        "report_dict": report_dict,
        "pdf_bytes": report_to_pdf(report_dict),
        "json_text": report_to_json(report_dict),
        "meta": meta,
    }


def render_results():
    run = st.session_state.get("last_run")
    if not run:
        return
    res = run["result"]
    counts = res.get("severity_counts", {})
    findings = res.get("findings", [])
    crawl = res.get("crawl_stats") or {}

    st.divider()
    st.subheader(f"Scan Results — {run['meta']['target_url']} ({res.get('status', '').upper()})")
    if res.get("error"):
        st.error(res["error"])

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Engine", res.get("engine", "unknown"))
    c2.metric("Pages Crawled", crawl.get("pages_fetched", 0))
    c3.metric("Requests Made", res.get("requests_made", 0))
    c4.metric("Total Findings", len(findings))
    c5.metric("Critical / High", f"{counts.get('critical', 0)} / {counts.get('high', 0)}")

    if res.get("summary"):
        st.info(f"**AI Prioritization Summary:** {res['summary']}")

    sev_df = pd.DataFrame(
        [{"Severity": s.capitalize(), "Count": counts.get(s, 0)} for s in ("critical", "high", "medium", "low", "info")]
    ).set_index("Severity")
    st.bar_chart(sev_df)

    tab_f, tab_ml, tab_ai, tab_a, tab_r = st.tabs(
        ["Findings & Remediation", "ML Risk Model", "Agentic AI Decisions & Logs", "Discovered Assets", "Download Report (PDF / JSON)"]
    )

    with tab_f:
        if not findings:
            st.success("No vulnerabilities detected in the executed checks.")
        for f in findings:
            ml = f.get("ml") or {}
            badge = f"[{f['severity'].upper()} | {f['verification_status']}]"
            with st.expander(f"#{f.get('priority_rank', '-')} {badge} {f['title']} — {f.get('parameter') or 'configuration'}"):
                st.markdown(f"**URL:** `{f['target_url']}`  \n**Category:** `{f['category']}` | **CWE:** `{f.get('cwe') or '-'}` | **OWASP:** `{f.get('owasp') or '-'}`")
                st.markdown(f"**Detection Method:** {f['detection_method']}  \n**Confidence:** `{f['confidence']}` | **Priority Score:** `{f.get('priority_score', '-')}`")
                if ml:
                    st.markdown(f"**Random Forest ML Prediction:** `{ml.get('label')}` (confidence `{ml.get('confidence')}`, agreement: `{ml.get('agreement')}`)")
                st.markdown("**Observed Evidence (Redacted):**")
                st.code(f["evidence"], language="text")
                st.markdown(f"**Remediation:** {f['remediation']}")

    with tab_ml:
        clf = get_classifier()
        metrics = clf.status().get("metrics") or {}
        if metrics:
            m1, m2, m3 = st.columns(3)
            m1.metric("Random Forest Accuracy (Synthetic)", f"{metrics.get('accuracy', 0):.3f}")
            m2.metric("Majority Baseline Accuracy", f"{metrics.get('majority_baseline_accuracy', 0):.3f}")
            m3.metric("Macro F1", f"{metrics.get('macro_f1', 0):.3f}")
        st.caption("Trained on synthetic rule-generated data with noise; ML serves as decision support alongside deterministic rule severity.")
        if findings:
            rows = [
                {
                    "Rank": f.get("priority_rank"),
                    "Finding": f["title"],
                    "Rule Severity": f["severity"],
                    "ML Prediction": (f.get("ml") or {}).get("label", "-"),
                    "ML Confidence": (f.get("ml") or {}).get("confidence", "-"),
                    "Agreement": (f.get("ml") or {}).get("agreement", "-"),
                    "Priority Score": f.get("priority_score"),
                }
                for f in findings
            ]
            st.dataframe(pd.DataFrame(rows), width="stretch")

    with tab_ai:
        col_sel, col_skip = st.columns(2)
        with col_sel:
            st.markdown("**Checks Selected by Agent (`select_checks`)**")
            st.dataframe(pd.DataFrame(res.get("selected_checks") or [{"name": "-", "reason": "none"}]), width="stretch")
        with col_skip:
            st.markdown("**Checks Skipped by Agent (with reasons)**")
            st.dataframe(pd.DataFrame(res.get("skipped_checks") or [{"name": "-", "reason": "none"}]), width="stretch")
        st.markdown("**9-Node LangGraph Execution Log**")
        st.dataframe(pd.DataFrame(run["logs"]), width="stretch")

    with tab_a:
        assets = run["assets"]
        if assets:
            st.dataframe(pd.DataFrame(assets), width="stretch")
        else:
            st.info("No assets recorded.")
        if res.get("limitations"):
            st.warning("Limitations noted: " + " | ".join(res["limitations"]))

    with tab_r:
        uid = run["meta"]["scan_uid"]
        d1, d2 = st.columns(2)
        d1.download_button(
            "Download PDF Security Report",
            data=run["pdf_bytes"],
            file_name=f"{uid}.pdf",
            mime="application/pdf",
            type="primary",
        )
        d2.download_button(
            "Download JSON Report",
            data=run["json_text"],
            file_name=f"{uid}.json",
            mime="application/json",
        )
        with st.expander("Preview JSON Report"):
            st.json(run["report_dict"])


def main():
    clf = get_classifier()
    st.title("🛡️ WebShield AI")
    st.caption(
        "An Agentic AI-Powered Web Application Vulnerability Scanner for Automated Security Assessment "
        f"| Engine: {'LangGraph (9-node)' if HAVE_LANGGRAPH else 'Sequential Fallback'} | ML Model: {'Ready' if clf.ready else 'Not trained'}"
    )

    with st.sidebar:
        st.header("Defensive Controls")
        st.markdown(
            "- **Authorization gate** required for public URLs\n"
            "- **SSRF guard** blocks `127.0.0.1`, private IPs & `169.254.169.254`\n"
            "- **Non-destructive probes** only (no data extraction / exploit payloads)\n"
            "- **Rate & budget caps** enforced per scan"
        )
        profile = st.selectbox("Scan Profile", list(PROFILES.keys()), index=1, format_func=lambda k: f"{k} — {PROFILES[k]['label']}")

    tab_lab, tab_pub = st.tabs(["1. Built-in Controlled Lab Targets (Demo Ready)", "2. Scan Your Own Public Website (Ownership Verified)"])

    with tab_lab:
        st.markdown("Run the full **crawler + LangGraph agent + SQLi/XSS/misconfig checks + ML classifier + PDF report** safely against controlled in-memory lab targets.")
        choice = st.selectbox("Choose a controlled demo target", list(LAB_BUILDERS.keys()))
        if st.button("Run Lab Scan", type="primary"):
            url, builder = LAB_BUILDERS[choice]
            with st.spinner(f"Running 9-node LangGraph scan on {url}..."):
                execute_scan(url, profile, f"Built-in controlled lab ({choice})", lab_builder=builder)

    with tab_pub:
        st.markdown("Test SSRF validation or scan a **public website you own** (ownership must be verified with a file or `<meta>` tag).")
        if "verify_token" not in st.session_state:
            st.session_state["verify_token"] = "webshield-" + secrets.token_hex(12)
        tok = st.session_state["verify_token"]

        pub_url = st.text_input("Public Website URL", placeholder="https://your-own-site.example.com")
        confirm = st.checkbox("I confirm I own this website or hold explicit written permission to run non-destructive security tests.")

        st.markdown("Publish this token at `/.well-known/webshield-verification.txt` or in `<head>`:")
        st.code(f'<meta name="webshield-verification" content="{tok}">', language="html")

        col_v, col_s = st.columns(2)
        if col_v.button("1. Validate URL & Verify Ownership"):
            if not confirm:
                st.error("Please confirm authorization first.")
            elif not pub_url.strip():
                st.error("Enter a URL.")
            else:
                ok, msg = verify_public_ownership(pub_url.strip(), tok)
                if ok:
                    st.session_state["verified_url"] = pub_url.strip()
                    st.success(msg)
                else:
                    st.session_state.pop("verified_url", None)
                    st.error(msg)

        verified = st.session_state.get("verified_url") == pub_url.strip() and bool(pub_url.strip())
        if col_s.button("2. Run Authorized Public Scan", disabled=not verified):
            with st.spinner("Scanning verified public target..."):
                execute_scan(pub_url.strip(), profile, "Ownership verified (token/meta)")

    render_results()


if __name__ == "__main__":
    main()
