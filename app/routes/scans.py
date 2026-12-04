import json

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.ml.risk_model import RiskClassifier
from app.models import AgentExecutionLog, DiscoveredAsset, GeneratedReport, ScanJob, VulnerabilityFinding
from app.routes.helpers import owned_or_404, scan_or_404
from app.services import ops

bp = Blueprint("scans", __name__)


def _scans_q():
    q = ScanJob.query
    return q if current_user.is_admin else q.filter_by(user_id=current_user.id)


@bp.route("/scans")
@login_required
def history():
    return render_template("history.html", scans=_scans_q().order_by(ScanJob.id.desc()).limit(200).all())


@bp.route("/scans/<int:scan_id>")
@login_required
def progress(scan_id):
    scan = scan_or_404(scan_id)
    return render_template("scan_progress.html", scan=scan, logs=scan.logs.order_by(AgentExecutionLog.id).all())


@bp.route("/scans/<int:scan_id>/cancel", methods=["POST"])
@login_required
def cancel(scan_id):
    try:
        ops.cancel_scan(scan_or_404(scan_id))
        flash("Cancellation requested; the scan will stop sending requests immediately.", "info")
    except ops.OpError as e:
        flash(e.message, "warning")
    return redirect(url_for("scans.progress", scan_id=scan_id))


@bp.route("/scans/<int:scan_id>/assets")
@login_required
def assets(scan_id):
    scan = scan_or_404(scan_id)
    t = request.args.get("type")
    q = scan.assets
    if t in ("page", "form", "parameter", "endpoint"):
        q = q.filter_by(asset_type=t)
    counts = dict(db.session.query(DiscoveredAsset.asset_type, db.func.count()).filter_by(scan_id=scan.id).group_by(DiscoveredAsset.asset_type).all())
    limitations = (json.loads(scan.result_json).get("limitations", []) if scan.result_json else [])
    return render_template("assets.html", scan=scan, assets=q.order_by(DiscoveredAsset.id).limit(500).all(), counts=counts, active=t, limitations=limitations)


@bp.route("/scans/<int:scan_id>/findings")
@login_required
def findings(scan_id):
    scan = scan_or_404(scan_id)
    q = scan.findings
    sev, status = request.args.get("severity"), request.args.get("status")
    if sev:
        q = q.filter_by(severity=sev)
    if status:
        q = q.filter_by(verification_status=status)
    return render_template("findings.html", scan=scan, findings=q.order_by(VulnerabilityFinding.priority_rank).all(), sev_f=sev, status_f=status)


@bp.route("/findings/<int:finding_id>")
@login_required
def finding_detail(finding_id):
    f = db.session.get(VulnerabilityFinding, finding_id)
    if f is None:
        abort(404)
    scan_or_404(f.scan_id)
    return render_template("finding_detail.html", f=f, scan=f.scan)


@bp.route("/findings/<int:finding_id>/status", methods=["POST"])
@login_required
def finding_status(finding_id):
    f = db.session.get(VulnerabilityFinding, finding_id)
    if f is None:
        abort(404)
    scan_or_404(f.scan_id)
    new = request.form.get("status")
    if new not in ("confirmed", "potential", "informational", "not_verified", "false_positive"):
        abort(400)
    f.verification_status = new  # human triage: e.g. mark a false positive
    db.session.commit()
    flash("Verification status updated.", "success")
    return redirect(url_for("scans.finding_detail", finding_id=f.id))


@bp.route("/scans/<int:scan_id>/risk")
@login_required
def risk(scan_id):
    scan = scan_or_404(scan_id)
    fs = scan.findings.order_by(VulnerabilityFinding.priority_rank).all()
    return render_template("risk.html", scan=scan, findings=fs, ml=RiskClassifier().status())


@bp.route("/scans/<int:scan_id>/logs")
@login_required
def logs(scan_id):
    scan = scan_or_404(scan_id)
    return render_template("logs.html", scan=scan, logs=scan.logs.order_by(db.text("id")).all())


# ------------------------------------------------------------------ reports
@bp.route("/scans/<int:scan_id>/report", methods=["POST"])
@login_required
def make_report(scan_id):
    scan = scan_or_404(scan_id)
    try:
        rep = ops.generate_report(scan)
    except ops.OpError as e:
        flash(e.message, "danger")
        return redirect(url_for("scans.progress", scan_id=scan_id))
    flash("Report generated.", "success")
    return redirect(url_for("scans.report_view", report_id=rep.id))


@bp.route("/reports")
@login_required
def reports():
    q = GeneratedReport.query
    q = q if current_user.is_admin else q.filter_by(user_id=current_user.id)
    return render_template("reports.html", reports=q.order_by(GeneratedReport.id.desc()).all())


@bp.route("/reports/<int:report_id>")
@login_required
def report_view(report_id):
    rep = owned_or_404(GeneratedReport, report_id)
    return render_template("report_view.html", rep=rep, data=json.loads(rep.json_text))


@bp.route("/reports/<int:report_id>/download.<fmt>")
@login_required
def report_download(report_id, fmt):
    rep = owned_or_404(GeneratedReport, report_id)
    if fmt == "pdf":
        return Response(rep.pdf_blob, mimetype="application/pdf", headers={"Content-Disposition": f"attachment; filename={rep.report_uid}.pdf"})
    if fmt == "json":
        return Response(rep.json_text, mimetype="application/json", headers={"Content-Disposition": f"attachment; filename={rep.report_uid}.json"})
    abort(404)
