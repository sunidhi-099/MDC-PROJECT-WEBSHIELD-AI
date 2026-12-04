"""Background scan execution.

Scans run in a ThreadPoolExecutor so the Flask request returns immediately.
The worker persists progress/logs/assets/findings to the database as it goes,
and polls the `cancel_requested` column so a cancel issued in *any* process
stops the scan. Production uses 1 Gunicorn worker + threads (see gunicorn.conf.py);
for several workers use a real queue (RQ/Celery) - documented in the deployment guide.
"""
import json
import threading
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy.orm import Session

from app.agents.workflow import Hooks, Runtime, run_workflow
from app.extensions import db
from app.ml.risk_model import RiskClassifier
from app.models import (AgentExecutionLog, DiscoveredAsset, MLClassification, ScanJob, VulnerabilityFinding, utcnow)


class ScanManager:
    def __init__(self):
        self._executor = None
        self._events = {}
        self._lock = threading.Lock()

    def _pool(self, app):
        with self._lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(max_workers=app.config["SCAN_WORKERS"], thread_name_prefix="scan")
            return self._executor

    def submit(self, app, scan_id):
        if app.config.get("TESTING") and app.config.get("SCAN_SYNC"):
            _run(app, scan_id)  # tests run scans inline for determinism
        else:
            self._pool(app).submit(_run, app, scan_id)

    def cancel(self, scan_id):  # in-process fast path; DB flag covers other processes
        ev = self._events.get(scan_id)
        if ev:
            ev.set()

    def register(self, scan_id):
        ev = self._events[scan_id] = threading.Event()
        return ev


manager = ScanManager()


def recover_stale_scans(app):
    """Failure recovery: scans left queued/running by a crashed or restarted process can never finish."""
    with app.app_context():
        n = ScanJob.query.filter(ScanJob.status.in_(["queued", "running"])).update(
            {"status": "failed", "error": "Interrupted by server restart", "finished_at": utcnow()}, synchronize_session=False)
        db.session.commit()
        if n:
            app.logger.warning("Marked %s interrupted scan(s) as failed", n)


def _run(app, scan_id):
    with app.app_context():
        scan = db.session.get(ScanJob, scan_id)
        if scan is None:
            return
        ev = manager.register(scan_id)
        try:
            if scan.cancel_requested:
                scan.status, scan.finished_at, scan.stage = "cancelled", utcnow(), "cancelled before start"
                db.session.commit()
                return
            scan.status, scan.started_at, scan.stage = "running", utcnow(), "starting"
            db.session.commit()
            c, t = scan.config, scan.target

            def log(node, level, msg):
                db.session.add(AgentExecutionLog(scan_id=scan_id, node=node, level=level, message=str(msg)[:2000]))
                db.session.commit()
                app.logger.info("scan=%s node=%s %s %s", scan.scan_uid, node, level, msg)  # audit trail

            def progress(pct, stage):
                scan.progress, scan.stage = pct, stage
                db.session.commit()

            def save_assets(assets):
                for a in assets:
                    db.session.add(DiscoveredAsset(scan_id=scan_id, asset_type=a["asset_type"], url=a["url"][:2048], method=a.get("method"),
                                                   status_code=a.get("status_code"), content_type=(a.get("content_type") or "")[:120], page_type=a.get("page_type"),
                                                   depth=a.get("depth", 0), params=json.dumps(a.get("params", [])), meta=json.dumps(a.get("meta", {}))))
                db.session.commit()

            def external_cancel():  # separate short session: sees commits from other requests immediately
                if ev.is_set():
                    return True
                with Session(db.engine) as s:
                    return bool(s.query(ScanJob.cancel_requested).filter(ScanJob.id == scan_id).scalar())

            options = {**c.as_dict(), "allow_subdomains": t.allow_subdomains, "extra_domains": t.extra_list}
            rt = Runtime(allow_private=app.config["ALLOW_PRIVATE_TARGETS"], classifier=RiskClassifier(), hooks=Hooks(log, progress, save_assets),
                         external_cancel=external_cancel, allowed_ports=app.config["ALLOWED_PORTS"])
            result = run_workflow(t.url, options, t.is_authorized, rt)
            _persist(scan, result)
        except Exception as exc:  # never leave a scan stuck in "running"
            db.session.rollback()
            app.logger.exception("scan %s crashed", scan_id)
            scan = db.session.get(ScanJob, scan_id)
            scan.status, scan.error, scan.finished_at = "failed", f"{exc.__class__.__name__}: {exc}"[:500], utcnow()
            db.session.commit()
        finally:
            manager._events.pop(scan_id, None)
            db.session.remove()


def _persist(scan, result):
    for f in result.get("findings", []):
        row = VulnerabilityFinding(
            finding_uid=f["finding_id"], scan_id=scan.id, title=f["title"][:255], category=f["category"], target_url=f["target_url"][:2048],
            parameter=f.get("parameter"), severity=f["severity"], confidence=f["confidence"], evidence=f["evidence"], detection_method=f["detection_method"][:255],
            cwe=f.get("cwe"), owasp=f.get("owasp"), remediation=f["remediation"], verification_status=f["verification_status"], impact=f.get("impact", 2),
            evidence_strength=f.get("evidence_strength", 0.5), asset_type=f.get("asset_type"), priority_score=f.get("priority_score", 0),
            priority_rank=f.get("priority_rank"), timestamp=f.get("timestamp"))
        if f.get("ml"):
            row.ml = MLClassification(predicted_label=f["ml"]["label"], confidence=f["ml"]["confidence"], probabilities=json.dumps(f["ml"]["probabilities"]),
                                      agreement=f["ml"].get("agreement"))
        db.session.add(row)
    status = result.get("status", "failed")
    scan.status = status if status in ("completed", "failed", "cancelled") else "failed"
    scan.error, scan.engine, scan.summary = result.get("error"), result.get("engine"), result.get("summary")
    scan.requests_made, scan.finished_at = result.get("requests_made", 0), utcnow()
    scan.progress = 100 if scan.status == "completed" else scan.progress
    scan.stage = scan.status
    scan.result_json = json.dumps({k: v for k, v in result.items() if k != "findings"} | {"findings": result.get("findings", [])}, default=str)
    db.session.commit()
