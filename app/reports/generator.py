"""Report generation: JSON export and PDF (ReportLab). Works on plain dicts so it is testable without a database."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.security.redact import redact_text

PROJECT = "WebShield AI - Automated Web Security Assessment Report"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#6b7280"}

METHODOLOGY = [
    "Target validation: URL syntax, scheme, DNS resolution and SSRF checks (private, loopback, link-local and metadata addresses are blocked).",
    "Authorization and scope: scanning proceeds only for authorized targets; every request is checked against the host/subdomain scope, including each redirect hop.",
    "Attack-surface discovery: a rate-limited breadth-first crawler collects same-scope pages, links, forms, parameters and endpoints (robots.txt respected where configured).",
    "Check selection: an agentic workflow (LangGraph) chooses only the checks relevant to the discovered surface and records why others were skipped.",
    "Safe testing: non-destructive probes only - quote-balancing differentials for SQL injection, inert unique markers for XSS, and passive inspection for headers, cookies and configuration.",
    "Classification: rule-based severity with an ML model (trained on synthetic data) shown as decision support; findings are ranked by a deterministic priority score.",
]
STANDING_LIMITATIONS = [
    "Automated scanning cannot prove the absence of vulnerabilities; absence of findings is not a guarantee of security.",
    "No JavaScript is executed: client-rendered content and DOM-based issues are not covered, and XSS is detected by parsing server responses, not by running payloads in a browser.",
    "Only unauthenticated, read-oriented requests were made; POST forms were not tested by default; authenticated areas were not assessed.",
    "'Potential' findings are heuristic and require manual verification. 'Confirmed' means the evidence described was directly observed, not that exploitation was demonstrated.",
    "The ML model is trained on SYNTHETIC data and learns a documented scoring rule; it is decision support and never overrides rule-based severity.",
]


def build_report_dict(scan: dict, result: dict, ml_metrics: dict | None = None) -> dict:
    """Assemble the exportable report (JSON structure shared by the JSON and PDF outputs)."""
    findings = result.get("findings", [])
    return {
        "report_title": PROJECT,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": scan,   # id, timestamps, target, authorization, scope, configuration
        "executive_summary": result.get("summary") or "No summary available.",
        "methodology": METHODOLOGY,
        "attack_surface": {"summary": result.get("surface"), "crawl_stats": result.get("crawl_stats"), "assets": result.get("assets_sample", [])},
        "checks": {"selected": result.get("selected_checks", []), "skipped": result.get("skipped_checks", [])},
        "severity_distribution": result.get("severity_counts", {}),
        "findings": findings,
        "ml": {"status": (result.get("ml_status") or {}).get("trained"), "metrics": ml_metrics,
               "note": "Synthetic training data; decision support only."},
        "limitations": STANDING_LIMITATIONS + list(result.get("limitations", [])),
        "conclusion": _conclusion(result),
    }


def _conclusion(result):
    c = result.get("severity_counts", {})
    serious = c.get("critical", 0) + c.get("high", 0)
    status = result.get("status", "completed")
    base = ("The scan was %s. " % status) + ("Results are partial. " if result.get("partial") else "")
    if serious:
        return base + f"{serious} high-or-critical finding(s) should be remediated first, then medium and low items. Re-scan after fixes to verify."
    if sum(c.values()):
        return base + "No high-severity issues were observed in the tested checks; remaining items are hardening recommendations. Re-scan after changes."
    return base + "No issues were observed in the tested checks, which does not guarantee the absence of vulnerabilities."


def report_to_json(report: dict) -> str:
    import json
    return json.dumps(report, indent=2, default=str)


def _p(text, style):
    return Paragraph(escape(redact_text(str(text), 4000)), style)


def report_to_pdf(report: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=PROJECT, author="WebShield AI")
    ss = getSampleStyleSheet()
    H1 = ParagraphStyle("H1", parent=ss["Heading1"], textColor=colors.HexColor("#0f172a"), spaceAfter=6)
    H2 = ParagraphStyle("H2", parent=ss["Heading2"], textColor=colors.HexColor("#0f766e"), spaceBefore=10, spaceAfter=4)
    B = ParagraphStyle("B", parent=ss["BodyText"], fontSize=9.5, leading=13)
    S = ParagraphStyle("S", parent=B, fontSize=8.5, leading=11, textColor=colors.HexColor("#334155"))
    el = []
    scan = report["scan"]
    el += [Paragraph("WebShield AI", H1), Paragraph("Security Assessment Report", ss["Heading2"]), Spacer(1, 6)]
    meta = [["Scan ID", scan.get("scan_uid", "")], ["Scan date (UTC)", scan.get("started_at", "")], ["Finished (UTC)", scan.get("finished_at", "")],
            ["Target", scan.get("target_url", "")], ["Authorization", scan.get("authorization", "")],
            ["Scope", scan.get("scope", "")], ["Profile", scan.get("profile", "")], ["Status", scan.get("status", "")]]
    t = Table([[_p(a, B), _p(b, B)] for a, b in meta], colWidths=[40 * mm, 130 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [t, Spacer(1, 6), Paragraph("Scan configuration", H2), _p(", ".join(f"{k}={v}" for k, v in (scan.get("configuration") or {}).items()), S)]
    el += [Paragraph("1. Executive summary", H2), _p(report["executive_summary"], B)]
    el += [Paragraph("2. Methodology", H2)] + [_p("• " + m, B) for m in report["methodology"]]
    surf = report["attack_surface"].get("summary") or {}
    el += [Paragraph("3. Discovered attack surface", H2),
           _p(", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in surf.items()) or "No surface data (scan ended early).", B)]
    st = report["attack_surface"].get("crawl_stats") or {}
    if st:
        el.append(_p("Crawl: " + ", ".join(f"{k.replace('_', ' ')}={v}" for k, v in st.items()), S))
    chk = report["checks"]
    el.append(_p("Checks run: " + (", ".join(c["name"] for c in chk["selected"]) or "none"), S))
    for c in chk["skipped"]:
        el.append(_p(f"Skipped {c['name']}: {c['reason']}", S))
    dist = report["severity_distribution"]
    el += [Paragraph("4. Severity distribution", H2)]
    dt = Table([["Severity"] + [s.title() for s in SEV_ORDER], ["Findings"] + [str(dist.get(s, 0)) for s in SEV_ORDER]])
    dt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("ALIGN", (1, 0), (-1, -1), "CENTER")]))
    el += [dt, Paragraph("5. Vulnerability findings, evidence and recommendations", H2)]
    if not report["findings"]:
        el.append(_p("No findings were produced by the executed checks.", B))
    for i, f in enumerate(report["findings"], 1):
        col = SEV_COLOR.get(f["severity"], "#444")
        ml = f.get("ml")
        head = Paragraph(f'<font color="{col}"><b>[{escape(f["severity"].upper())}]</b></font> <b>{i}. {escape(f["title"])}</b> '
                         f'<font size="8">({escape(f.get("finding_id", ""))})</font>', B)
        rows = [["Status / confidence", f"{f['verification_status']} / {f['confidence']}"], ["Target", f["target_url"]],
                ["Parameter", f.get("parameter") or "-"], ["CWE / OWASP", f"{f.get('cwe') or '-'} / {f.get('owasp') or '-'}"],
                ["Detection method", f["detection_method"]], ["Timestamp", f.get("timestamp", "")],
                ["ML risk (decision support)", f"{ml['label']} ({ml['confidence']:.2f}), {ml.get('agreement', '')}" if ml else "not available"],
                ["Evidence", f["evidence"]], ["Remediation", f["remediation"]]]
        ft = Table([[_p(a, S), _p(b, S)] for a, b in rows], colWidths=[38 * mm, 132 * mm])
        ft.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        el += [head, ft, Spacer(1, 6)]
    ml = report["ml"]
    el.append(Paragraph("6. Risk classification (ML)", H2))
    if ml.get("metrics"):
        m = ml["metrics"]
        el.append(_p(f"Model evaluated on a held-out synthetic test set: accuracy {m['accuracy']:.3f}, macro precision {m['macro_precision']:.3f}, "
                     f"recall {m['macro_recall']:.3f}, F1 {m['macro_f1']:.3f}. These figures describe agreement with a synthetic scoring rule, not real-world accuracy.", B))
    else:
        el.append(_p("ML model was not trained for this scan; rule-based severities are shown.", B))
    el += [Paragraph("7. Limitations", H2)] + [_p("• " + l, B) for l in report["limitations"]]
    el += [Paragraph("8. Conclusion", H2), _p(report["conclusion"], B), Spacer(1, 8),
           _p("Secrets, cookie values, tokens and e-mail addresses are redacted from this report.", S)]
    doc.build(el)
    return buf.getvalue()
