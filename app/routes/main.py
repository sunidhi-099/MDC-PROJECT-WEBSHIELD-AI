from flask import Blueprint, current_app, jsonify, render_template
from flask_login import current_user, login_required
from sqlalchemy import text

from app.extensions import db
from app.ml.risk_model import RiskClassifier
from app.agents.workflow import HAVE_LANGGRAPH
from app.services import ops

bp = Blueprint("main", __name__)


@bp.route("/")
def landing():
    return render_template("landing.html")


@bp.route("/about")
def about():
    return render_template("about.html", have_langgraph=HAVE_LANGGRAPH)


@bp.route("/health")
@bp.route("/healthz")
def health():
    """Health check for Render/AWS load balancers: verifies the DB is reachable."""
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify({"status": "ok", "database": "ok"}), 200
    except Exception:
        current_app.logger.exception("health check failed")
        return jsonify({"status": "degraded", "database": "error"}), 503


@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", s=ops.dashboard_stats(current_user), ml=RiskClassifier().status())


@bp.route("/settings")
@login_required
def settings():
    cfg = current_app.config
    return render_template("settings.html", ml=RiskClassifier().status(), have_langgraph=HAVE_LANGGRAPH, caps={
        "Max pages": cfg["CAP_MAX_PAGES"], "Max crawl depth": cfg["CAP_MAX_DEPTH"], "Max requests/scan": cfg["CAP_MAX_REQUESTS"],
        "Max scan duration (s)": cfg["CAP_MAX_DURATION"], "Minimum request interval (s)": cfg["FLOOR_MIN_INTERVAL"],
        "Concurrent scans/user": cfg["MAX_CONCURRENT_SCANS_PER_USER"]},
        lab=cfg["ALLOW_PRIVATE_TARGETS"], attest=cfg["ALLOW_ATTESTATION"])
