"""Business logic shared by the HTML routes and the REST API (so they can never disagree)."""
import json
import re
from urllib.parse import urlsplit

from flask import current_app
from sqlalchemy import func

from app.extensions import db
from app.ml.risk_model import RiskClassifier
from app.models import (AuthorizedTarget, DiscoveredAsset, GeneratedReport, ScanConfiguration, ScanJob, User, VulnerabilityFinding, utcnow)
from app.reports.generator import build_report_dict, report_to_json, report_to_pdf
from app.scanner.registry import PROFILES
from app.security.netguard import URLValidationError, is_ip_allowed, validate_url
from app.security.redact import redact_url
from app.security.safe_http import OutOfScope, RequestBlocked, SafeHTTPClient, ScanControl, ScanLimits
from app.security.scope import Scope

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class OpError(Exception):
    def __init__(self, message, code="bad_request", status=400):
        super().__init__(message)
        self.message, self.code, self.status = message, code, status


# ------------------------------------------------------------------ users
def register_user(email, username, password):
    email = (email or "").strip().lower()
    username = (username or "").strip()
    if not EMAIL_RE.match(email):
        raise OpError("Enter a valid e-mail address.", "invalid_email")
    if not 2 <= len(username) <= 40:
        raise OpError("Username must be 2-40 characters.", "invalid_username")
    if len(password or "") < 8 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise OpError("Password must be at least 8 characters and contain a letter and a digit.", "weak_password")
    if User.query.filter_by(email=email).first():
        raise OpError("An account with this e-mail already exists.", "email_taken", 409)
    user = User(email=email, username=username, role="admin" if User.query.count() == 0 else "user")  # first account = admin
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


# ---------------------------------------------------------------- targets
def create_target(user, url, name=None, allow_subdomains=False, extra_domains=""):
    cfg = current_app.config
    try:
        v = validate_url(url, cfg["ALLOW_PRIVATE_TARGETS"], allowed_ports=cfg["ALLOWED_PORTS"])
    except URLValidationError as exc:
        raise OpError(str(exc), "invalid_target")
    extras = []
    for d in re.split(r"[,\s]+", extra_domains or ""):
        d = d.strip().lower()
        if not d:
            continue
        if not DOMAIN_RE.match(d):
            raise OpError(f"'{d}' is not a valid domain.", "invalid_domain")
        extras.append(d)
    is_lab = any(not is_ip_allowed(ip, False) for ip in v.ips)  # only reachable in lab mode
    t = AuthorizedTarget(user_id=user.id, name=(name or v.host)[:120], url=v.url, host=v.host, allow_subdomains=bool(allow_subdomains),
                         extra_domains=",".join(extras), is_lab=is_lab)
    db.session.add(t)
    db.session.commit()
    return t


def _verify_client(target):
    scope = Scope(target.url, False, [])
    control = ScanControl(ScanLimits(max_requests=4, timeout=8, min_interval=0.2, max_duration=40))
    return SafeHTTPClient(scope, control, current_app.config["ALLOW_PRIVATE_TARGETS"], allowed_ports=current_app.config["ALLOWED_PORTS"])


def verify_target(target, client=None):
    """Prove control of the site: well-known file or <meta> tag containing the target's token."""
    client = client or _verify_client(target)
    base = urlsplit(target.url)
    root = f"{base.scheme}://{base.netloc}"
    tok = target.verification_token
    try:
        r = client.get(f"{root}/.well-known/webshield-verification.txt")
        if r.status == 200 and r.text.strip() == tok:
            method = "well-known-file"
        else:
            r2 = client.get(root + "/")
            method = "meta-tag" if r2.status == 200 and re.search(
                r'<meta[^>]+name=["\']webshield-verification["\'][^>]+content=["\']' + re.escape(tok) + r'["\']', r2.text, re.I) else None
    except (RequestBlocked, OutOfScope) as exc:
        raise OpError(f"Verification request blocked: {exc}", "verification_blocked")
    except Exception as exc:
        raise OpError(f"Could not reach the target: {exc.__class__.__name__}", "unreachable", 502)
    if not method:
        raise OpError("Token not found. Publish it at /.well-known/webshield-verification.txt (file contains only the token) or add the meta tag, then retry.", "token_missing", 422)
    target.status, target.verification_method, target.verified_at = "verified", method, utcnow()
    db.session.commit()
    return target


def attest_target(target, statement, ip):
    """Documented authorization: the user asserts, in writing, that they own the site or hold permission. Audited."""
    cfg = current_app.config
    if not (cfg["ALLOW_ATTESTATION"] or (target.is_lab and cfg["ALLOW_PRIVATE_TARGETS"])):
        raise OpError("Attestation is disabled on this server; verify ownership with the token instead.", "attestation_disabled", 403)
    if len((statement or "").strip()) < 20 or "authoriz" not in statement.lower() and "own" not in statement.lower():
        raise OpError("Write a statement (min. 20 characters) saying you own the target or have written authorization to test it.", "statement_required")
    target.status, target.verification_method = "attested", "attestation"
    target.attestation_text, target.attestation_ip, target.verified_at = statement.strip()[:1000], ip, utcnow()
    db.session.commit()
    current_app.logger.info("AUDIT attestation target=%s user=%s ip=%s", target.id, target.user_id, ip)
    return target


def target_dict(t):
    return {"id": t.id, "name": t.name, "url": t.url, "host": t.host, "status": t.status, "authorized": t.is_authorized,
            "verification_method": t.verification_method, "allow_subdomains": t.allow_subdomains, "extra_domains": t.extra_list,
            "is_lab": t.is_lab, "created_at": t.created_at.isoformat()}


# ------------------------------------------------------------------ scans
def _clamp(val, lo, hi, default, cast=int):
    try:
        v = cast(val if val not in (None, "") else default)
    except (TypeError, ValueError):
        raise OpError("Invalid numeric scan setting.", "invalid_config")
    return max(lo, min(hi, v))


def create_scan(user, target, profile="standard", overrides=None):
    cfg, ov = current_app.config, overrides or {}
    if not target.is_authorized:
        raise OpError("This target is not authorized. Verify ownership or provide an authorization statement first.", "not_authorized", 403)
    if profile not in PROFILES:
        raise OpError("Unknown scan profile.", "invalid_profile")
    active = ScanJob.query.filter(ScanJob.user_id == user.id, ScanJob.status.in_(["queued", "running"])).count()
    if active >= cfg["MAX_CONCURRENT_SCANS_PER_USER"]:
        raise OpError("You already have the maximum number of active scans. Wait or cancel one.", "too_many_scans", 429)
    try:  # re-validate right before queueing (DNS may have changed since the target was added)
        validate_url(target.url, cfg["ALLOW_PRIVATE_TARGETS"], allowed_ports=cfg["ALLOWED_PORTS"])
    except URLValidationError as exc:
        raise OpError(f"Target no longer passes safety validation: {exc}", "invalid_target")
    p = PROFILES[profile]
    seeds = []
    for s in (ov.get("seed_urls") or []):
        s = (s or "").strip()
        if not s:
            continue
        sc = Scope(target.url, target.allow_subdomains, target.extra_list)
        if not sc.in_scope(s):
            raise OpError(f"Seed URL is outside the authorized scope: {redact_url(s)}", "seed_out_of_scope")
        seeds.append(s)
    scan = ScanJob(user_id=user.id, target_id=target.id)
    scan.config = ScanConfiguration(
        profile=profile,
        max_depth=_clamp(ov.get("max_depth"), 0, cfg["CAP_MAX_DEPTH"], p["max_depth"]),
        max_pages=_clamp(ov.get("max_pages"), 1, cfg["CAP_MAX_PAGES"], p["max_pages"]),
        max_requests=_clamp(ov.get("max_requests"), 10, cfg["CAP_MAX_REQUESTS"], p["max_requests"]),
        max_params=_clamp(ov.get("max_params"), 0, 40, p["max_params"]) if p["max_params"] else 0,
        timeout=_clamp(ov.get("timeout"), 2, cfg["CAP_TIMEOUT"], 8, float),
        min_interval=_clamp(ov.get("min_interval"), cfg["FLOOR_MIN_INTERVAL"], 5, 0.3, float),  # cannot be set below the floor
        max_duration=_clamp(ov.get("max_duration"), 30, cfg["CAP_MAX_DURATION"], 300),
        respect_robots=bool(ov.get("respect_robots", True)), seed_urls=json.dumps(seeds))
    db.session.add(scan)
    db.session.commit()
    from app.services.scan_runner import manager
    manager.submit(current_app._get_current_object(), scan.id)
    return scan


def cancel_scan(scan):
    if not scan.is_active:
        raise OpError("Scan is not running.", "not_active", 409)
    scan.cancel_requested = True  # polled by the worker; stops further requests within ~1 second
    db.session.commit()
    from app.services.scan_runner import manager
    manager.cancel(scan.id)
    return scan


def scan_dict(s):
    return {"id": s.id, "scan_uid": s.scan_uid, "target_id": s.target_id, "target_url": s.target.url, "status": s.status, "progress": s.progress,
            "stage": s.stage, "cancel_requested": s.cancel_requested, "error": s.error, "engine": s.engine, "requests_made": s.requests_made,
            "created_at": s.created_at.isoformat(), "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None, "summary": s.summary,
            "config": s.config.as_dict() if s.config else None, "findings_count": s.findings.count(), "assets_count": s.assets.count()}


# ---------------------------------------------------------------- reports
def generate_report(scan):
    if scan.is_active:
        raise OpError("Wait for the scan to finish before generating a report.", "scan_active", 409)
    if not scan.result_json:
        raise OpError("This scan produced no result to report on.", "no_result", 409)
    result = json.loads(scan.result_json)
    result["assets_sample"] = [a.as_dict() for a in scan.assets.limit(200)]
    # authoritative findings come from the DB (they may have been reviewed / marked false positive)
    db_findings = [f.as_dict() for f in scan.findings.order_by(VulnerabilityFinding.priority_rank)]
    for f in db_findings:
        f["finding_id"] = f.pop("finding_uid")
    result["findings"] = [f for f in db_findings if f["verification_status"] != "false_positive"] or []
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in result["findings"]:
        counts[f["severity"]] += 1
    result["severity_counts"] = counts
    t, c = scan.target, scan.config
    meta = {"scan_uid": scan.scan_uid, "started_at": str(scan.started_at or ""), "finished_at": str(scan.finished_at or ""), "target_url": t.url,
            "authorization": t.authorization_label, "scope": f"{t.host}" + (" + subdomains" if t.allow_subdomains else "") + (f" + {', '.join(t.extra_list)}" if t.extra_list else ""),
            "profile": c.profile if c else "", "status": scan.status, "configuration": c.as_dict() if c else {}}
    clf = RiskClassifier()
    rd = build_report_dict(meta, result, clf.status().get("metrics"))
    rep = GeneratedReport(scan_id=scan.id, user_id=scan.user_id, json_text=report_to_json(rd), pdf_blob=report_to_pdf(rd))
    db.session.add(rep)
    db.session.commit()
    return rep


# -------------------------------------------------------------- dashboard
SEVS = ["critical", "high", "medium", "low", "info"]


def dashboard_stats(user):
    scans = ScanJob.query.filter_by(user_id=user.id)
    ids = [r[0] for r in db.session.query(ScanJob.id).filter_by(user_id=user.id)]
    sev = {s: 0 for s in SEVS}
    status = {k: 0 for k in ("queued", "running", "completed", "failed", "cancelled")}
    for st, n in db.session.query(ScanJob.status, func.count()).filter_by(user_id=user.id).group_by(ScanJob.status):
        status[st] = n
    urls = 0
    if ids:
        for s, n in db.session.query(VulnerabilityFinding.severity, func.count()).filter(
                VulnerabilityFinding.scan_id.in_(ids), VulnerabilityFinding.verification_status != "false_positive").group_by(VulnerabilityFinding.severity):
            sev[s] = n
        urls = DiscoveredAsset.query.filter(DiscoveredAsset.scan_id.in_(ids), DiscoveredAsset.asset_type.in_(["page", "endpoint"])).count()
    latest = scans.filter(ScanJob.summary.isnot(None)).order_by(ScanJob.id.desc()).first()
    return {
        "total_scans": scans.count(), "active_scans": status["queued"] + status["running"], "completed_scans": status["completed"],
        "discovered_urls": urls, "total_findings": sum(sev.values()), "severity": sev, "status": status,
        "recent_scans": scans.order_by(ScanJob.id.desc()).limit(6).all(),
        "latest_findings": VulnerabilityFinding.query.filter(VulnerabilityFinding.scan_id.in_(ids)).order_by(VulnerabilityFinding.id.desc()).limit(6).all() if ids else [],
        "ai_summary": latest.summary if latest else None, "ai_summary_scan": latest.scan_uid if latest else None,
    }
