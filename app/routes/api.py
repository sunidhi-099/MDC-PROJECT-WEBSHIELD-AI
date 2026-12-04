"""REST API (JSON). Session-cookie auth; mutating calls need the X-CSRFToken header (GET /api/v1/csrf).

Errors are always {"error": {"code": ..., "message": ...}} with a meaningful HTTP status.
"""
import json
from functools import wraps

from flask import Blueprint, Response, jsonify, request
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf

from app.extensions import csrf, db
from app.ml.risk_model import RiskClassifier
from app.models import AuthorizedTarget, DiscoveredAsset, GeneratedReport, ScanJob, User, VulnerabilityFinding
from app.routes.helpers import owned_or_404
from app.services import ops, ratelimit

bp = Blueprint("api", __name__, url_prefix="/api/v1")


def err(code, message, status=400):
    return jsonify({"error": {"code": code, "message": message}}), status


@bp.errorhandler(ops.OpError)
def _operr(e):
    return err(e.code, e.message, e.status)


def json_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ops.OpError("Request body must be a JSON object.", "invalid_json")
    return data


def api(fn):  # login + per-user rate limit
    @wraps(fn)
    @login_required
    @ratelimit.limited("api", "API_RATE_LIMIT")
    def inner(*a, **k):
        return fn(*a, **k)
    return inner


@bp.route("/csrf")
def csrf_token():
    return jsonify({"csrf_token": generate_csrf()})


# --------------------------------------------------------------- auth
@bp.route("/auth/register", methods=["POST"])
@ratelimit.limited("api-auth", "AUTH_RATE_LIMIT", by_user=False)
def register():
    d = json_body()
    user = ops.register_user(d.get("email"), d.get("username"), d.get("password"))
    login_user(user)
    return jsonify({"user": {"id": user.id, "email": user.email, "username": user.username, "role": user.role}}), 201


@bp.route("/auth/login", methods=["POST"])
@ratelimit.limited("api-auth", "AUTH_RATE_LIMIT", by_user=False)
def login():
    d = json_body()
    user = User.query.filter_by(email=(d.get("email") or "").strip().lower()).first()
    if not user or not user.check_password(d.get("password") or ""):
        return err("invalid_credentials", "Invalid e-mail or password.", 401)
    login_user(user)
    return jsonify({"user": {"id": user.id, "email": user.email, "username": user.username, "role": user.role}})


csrf.exempt(register)   # no session exists yet; protected by rate limiting + validation
csrf.exempt(login)


@bp.route("/auth/logout", methods=["POST"])
@api
def logout():
    logout_user()
    return jsonify({"ok": True})


@bp.route("/auth/me")
@api
def me():
    return jsonify({"user": {"id": current_user.id, "email": current_user.email, "username": current_user.username, "role": current_user.role}})


# ------------------------------------------------------------ targets
@bp.route("/targets", methods=["GET"])
@api
def targets_list():
    ts = AuthorizedTarget.query.filter_by(user_id=current_user.id).order_by(AuthorizedTarget.id.desc()).all()
    return jsonify({"targets": [ops.target_dict(t) for t in ts]})


@bp.route("/targets", methods=["POST"])
@api
def targets_create():
    d = json_body()
    if d.get("confirm_authorized") is not True:
        raise ops.OpError("confirm_authorized must be true: you must confirm you are authorized to test this site.", "authorization_confirmation_required")
    t = ops.create_target(current_user, d.get("url"), d.get("name"), bool(d.get("allow_subdomains")), d.get("extra_domains", ""))
    out = ops.target_dict(t)
    out["verification"] = {"token": t.verification_token, "file": "/.well-known/webshield-verification.txt",
                           "meta": f'<meta name="webshield-verification" content="{t.verification_token}">'}
    return jsonify({"target": out}), 201


@bp.route("/targets/<int:tid>", methods=["GET"])
@api
def targets_get(tid):
    t = owned_or_404(AuthorizedTarget, tid)
    out = ops.target_dict(t)
    if not t.is_authorized:
        out["verification_token"] = t.verification_token
    return jsonify({"target": out})


@bp.route("/targets/<int:tid>", methods=["DELETE"])
@api
def targets_delete(tid):
    t = owned_or_404(AuthorizedTarget, tid)
    if t.scans.count():
        raise ops.OpError("Target has scan history and cannot be deleted.", "target_in_use", 409)
    db.session.delete(t)
    db.session.commit()
    return jsonify({"ok": True})


@bp.route("/targets/<int:tid>/verify", methods=["POST"])
@api
def targets_verify(tid):
    t = ops.verify_target(owned_or_404(AuthorizedTarget, tid))
    return jsonify({"target": ops.target_dict(t)})


@bp.route("/targets/<int:tid>/attest", methods=["POST"])
@api
def targets_attest(tid):
    t = ops.attest_target(owned_or_404(AuthorizedTarget, tid), json_body().get("statement"), request.remote_addr)
    return jsonify({"target": ops.target_dict(t)})


# -------------------------------------------------------------- scans
@bp.route("/scans", methods=["GET"])
@api
def scans_list():
    ss = ScanJob.query.filter_by(user_id=current_user.id).order_by(ScanJob.id.desc()).limit(100).all()
    return jsonify({"scans": [ops.scan_dict(s) for s in ss]})


@bp.route("/scans", methods=["POST"])
@api
def scans_create():
    d = json_body()
    t = owned_or_404(AuthorizedTarget, d.get("target_id") if isinstance(d.get("target_id"), int) else -1)
    scan = ops.create_scan(current_user, t, d.get("profile", "standard"), d.get("config") or {})
    return jsonify({"scan": ops.scan_dict(scan)}), 202


def _scan(sid):
    return owned_or_404(ScanJob, sid)


@bp.route("/scans/<int:sid>", methods=["GET"])
@api
def scans_get(sid):
    return jsonify({"scan": ops.scan_dict(_scan(sid))})


@bp.route("/scans/<int:sid>/cancel", methods=["POST"])
@api
def scans_cancel(sid):
    return jsonify({"scan": ops.scan_dict(ops.cancel_scan(_scan(sid)))})


@bp.route("/scans/<int:sid>/assets")
@api
def scans_assets(sid):
    s = _scan(sid)
    q = s.assets
    if request.args.get("type"):
        q = q.filter_by(asset_type=request.args["type"])
    return jsonify({"assets": [a.as_dict() for a in q.order_by(DiscoveredAsset.id).limit(1000)]})


@bp.route("/scans/<int:sid>/findings")
@api
def scans_findings(sid):
    s = _scan(sid)
    q = s.findings
    for key in ("severity", "verification_status", "category"):
        if request.args.get(key):
            q = q.filter(getattr(VulnerabilityFinding, key) == request.args[key])
    return jsonify({"findings": [f.as_dict() for f in q.order_by(VulnerabilityFinding.priority_rank)]})


@bp.route("/scans/<int:sid>/risk")
@api
def scans_risk(sid):
    s = _scan(sid)
    return jsonify({"model": RiskClassifier().status(), "summary": s.summary,
                    "classifications": [{"finding_uid": f.finding_uid, "title": f.title, "rule_severity": f.severity,
                                         "ml": f.ml.as_dict() if f.ml else None, "priority_score": f.priority_score, "priority_rank": f.priority_rank}
                                        for f in s.findings.order_by(VulnerabilityFinding.priority_rank)]})


@bp.route("/scans/<int:sid>/logs")
@api
def scans_logs(sid):
    s = _scan(sid)
    after = request.args.get("after", 0, type=int)
    from app.models import AgentExecutionLog
    return jsonify({"logs": [l.as_dict() for l in s.logs.filter(AgentExecutionLog.id > after).order_by(AgentExecutionLog.id).limit(500)]})


# ------------------------------------------------------------ reports
@bp.route("/scans/<int:sid>/report", methods=["POST"])
@api
def reports_create(sid):
    rep = ops.generate_report(_scan(sid))
    return jsonify({"report": {"id": rep.id, "report_uid": rep.report_uid, "scan_id": rep.scan_id, "created_at": rep.created_at.isoformat(),
                               "download": {"pdf": f"/api/v1/reports/{rep.id}/download?format=pdf", "json": f"/api/v1/reports/{rep.id}/download?format=json"}}}), 201


@bp.route("/reports/<int:rid>/download")
@api
def reports_download(rid):
    rep = owned_or_404(GeneratedReport, rid)
    fmt = request.args.get("format", "json")
    if fmt == "pdf":
        return Response(rep.pdf_blob, mimetype="application/pdf", headers={"Content-Disposition": f"attachment; filename={rep.report_uid}.pdf"})
    if fmt == "json":
        return Response(rep.json_text, mimetype="application/json")
    return err("invalid_format", "format must be pdf or json")


@bp.route("/ml/status")
@api
def ml_status():
    return jsonify(RiskClassifier().status())
