from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import AuthorizedTarget
from app.scanner.registry import PROFILES
from app.services import ops
from app.routes.helpers import owned_or_404

bp = Blueprint("targets", __name__, url_prefix="/targets")


@bp.route("/")
@login_required
def list_targets():
    ts = AuthorizedTarget.query.filter_by(user_id=current_user.id).order_by(AuthorizedTarget.id.desc()).all()
    return render_template("targets.html", targets=ts)


@bp.route("/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        if not request.form.get("confirm_authorized"):
            flash("You must confirm that you are authorized to test this website.", "danger")
            return render_template("target_add.html"), 400
        try:
            t = ops.create_target(current_user, request.form.get("url"), request.form.get("name"),
                                  bool(request.form.get("allow_subdomains")), request.form.get("extra_domains", ""))
        except ops.OpError as e:
            flash(e.message, "danger")
            return render_template("target_add.html"), e.status
        flash("Target added. Now verify ownership to enable scanning.", "success")
        return redirect(url_for("targets.detail", target_id=t.id))
    return render_template("target_add.html")


@bp.route("/<int:target_id>")
@login_required
def detail(target_id):
    t = owned_or_404(AuthorizedTarget, target_id)
    from flask import current_app
    return render_template("target_detail.html", t=t, scans=t.scans.order_by(db.text("id desc")).all(), profiles=PROFILES,
                           attest_ok=current_app.config["ALLOW_ATTESTATION"] or (t.is_lab and current_app.config["ALLOW_PRIVATE_TARGETS"]))


@bp.route("/<int:target_id>/verify", methods=["POST"])
@login_required
def verify(target_id):
    t = owned_or_404(AuthorizedTarget, target_id)
    try:
        ops.verify_target(t)
        flash(f"Ownership verified via {t.verification_method}.", "success")
    except ops.OpError as e:
        flash(e.message, "danger")
    return redirect(url_for("targets.detail", target_id=t.id))


@bp.route("/<int:target_id>/attest", methods=["POST"])
@login_required
def attest(target_id):
    t = owned_or_404(AuthorizedTarget, target_id)
    try:
        ops.attest_target(t, request.form.get("statement"), request.remote_addr)
        flash("Authorization statement recorded.", "success")
    except ops.OpError as e:
        flash(e.message, "danger")
    return redirect(url_for("targets.detail", target_id=t.id))


@bp.route("/<int:target_id>/delete", methods=["POST"])
@login_required
def delete(target_id):
    t = owned_or_404(AuthorizedTarget, target_id)
    if t.scans.filter(db.text("status in ('queued','running')")).count():
        flash("Cancel the active scan before removing this target.", "danger")
        return redirect(url_for("targets.detail", target_id=t.id))
    if t.scans.count():  # keep scan history/reports consistent: scans reference the target
        flash("This target has scan history and cannot be removed. Revoke authorization instead.", "warning")
        t.status, t.verification_method = "pending", None
        db.session.commit()
        return redirect(url_for("targets.detail", target_id=t.id))
    db.session.delete(t)
    db.session.commit()
    flash("Target removed.", "info")
    return redirect(url_for("targets.list_targets"))


@bp.route("/<int:target_id>/scan/new", methods=["GET", "POST"])
@login_required
def new_scan(target_id):
    t = owned_or_404(AuthorizedTarget, target_id)
    if request.method == "POST":
        f = request.form
        try:
            scan = ops.create_scan(current_user, t, f.get("profile", "standard"), {
                "max_depth": f.get("max_depth"), "max_pages": f.get("max_pages"), "max_requests": f.get("max_requests"), "timeout": f.get("timeout"),
                "min_interval": f.get("min_interval"), "max_duration": f.get("max_duration"), "max_params": f.get("max_params"),
                "respect_robots": bool(f.get("respect_robots")), "seed_urls": [s for s in (f.get("seed_urls") or "").splitlines() if s.strip()]})
        except ops.OpError as e:
            flash(e.message, "danger")
            return render_template("scan_new.html", t=t, profiles=PROFILES), e.status
        flash("Scan queued.", "success")
        return redirect(url_for("scans.progress", scan_id=scan.id))
    return render_template("scan_new.html", t=t, profiles=PROFILES)
