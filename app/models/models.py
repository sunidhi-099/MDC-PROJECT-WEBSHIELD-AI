"""Database models (SQLAlchemy). One file keeps the schema easy to read for the viva."""
import json
import secrets
import uuid
from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db, login_manager


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)  # naive UTC: works identically on SQLite and PostgreSQL


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    username = db.Column(db.String(80), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)  # never plaintext
    role = db.Column(db.String(20), nullable=False, default="user")  # user | admin
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    targets = db.relationship("AuthorizedTarget", backref="owner", cascade="all, delete-orphan", lazy="dynamic")
    scans = db.relationship("ScanJob", backref="user", lazy="dynamic")

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)  # salted scrypt/pbkdf2 via Werkzeug

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    @property
    def is_admin(self):
        return self.role == "admin"


@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


class AuthorizedTarget(db.Model):
    __tablename__ = "authorized_targets"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    url = db.Column(db.String(2048), nullable=False)
    host = db.Column(db.String(255), nullable=False, index=True)
    allow_subdomains = db.Column(db.Boolean, default=False, nullable=False)
    extra_domains = db.Column(db.Text, default="", nullable=False)  # comma separated, explicitly authorized hosts
    verification_token = db.Column(db.String(64), nullable=False, default=lambda: "webshield-" + secrets.token_hex(16))
    status = db.Column(db.String(20), nullable=False, default="pending")  # pending | verified | attested
    verification_method = db.Column(db.String(30))  # well-known-file | meta-tag | attestation
    verified_at = db.Column(db.DateTime)
    attestation_text = db.Column(db.Text)
    attestation_ip = db.Column(db.String(64))
    is_lab = db.Column(db.Boolean, default=False, nullable=False)  # resolves to private/loopback (lab mode only)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    scans = db.relationship("ScanJob", backref="target", lazy="dynamic")

    @property
    def is_authorized(self):
        return self.status in ("verified", "attested")

    @property
    def extra_list(self):
        return [d.strip() for d in (self.extra_domains or "").split(",") if d.strip()]

    @property
    def authorization_label(self):
        return {"verified": f"Ownership verified ({self.verification_method})", "attested": "Documented authorization (attestation)"}.get(self.status, "Not authorized")


class ScanJob(db.Model):
    __tablename__ = "scan_jobs"
    id = db.Column(db.Integer, primary_key=True)
    scan_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: "SCAN-" + uuid.uuid4().hex[:10].upper())
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    target_id = db.Column(db.Integer, db.ForeignKey("authorized_targets.id"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="queued", index=True)  # queued|running|completed|failed|cancelled
    progress = db.Column(db.Integer, default=0, nullable=False)
    stage = db.Column(db.String(60), default="queued")
    cancel_requested = db.Column(db.Boolean, default=False, nullable=False)
    error = db.Column(db.Text)
    engine = db.Column(db.String(30))
    summary = db.Column(db.Text)
    result_json = db.Column(db.Text)
    requests_made = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    config = db.relationship("ScanConfiguration", backref="scan", uselist=False, cascade="all, delete-orphan")
    assets = db.relationship("DiscoveredAsset", backref="scan", cascade="all, delete-orphan", lazy="dynamic")
    findings = db.relationship("VulnerabilityFinding", backref="scan", cascade="all, delete-orphan", lazy="dynamic")
    logs = db.relationship("AgentExecutionLog", backref="scan", cascade="all, delete-orphan", lazy="dynamic")
    reports = db.relationship("GeneratedReport", backref="scan", cascade="all, delete-orphan", lazy="dynamic")

    @property
    def is_active(self):
        return self.status in ("queued", "running")


class ScanConfiguration(db.Model):
    __tablename__ = "scan_configurations"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), unique=True, nullable=False)
    profile = db.Column(db.String(20), nullable=False, default="standard")
    max_depth = db.Column(db.Integer, nullable=False)
    max_pages = db.Column(db.Integer, nullable=False)
    max_requests = db.Column(db.Integer, nullable=False)
    max_params = db.Column(db.Integer, nullable=False, default=12)
    timeout = db.Column(db.Float, nullable=False)
    min_interval = db.Column(db.Float, nullable=False)   # rate limit: seconds between requests
    max_duration = db.Column(db.Integer, nullable=False)
    respect_robots = db.Column(db.Boolean, nullable=False, default=True)
    seed_urls = db.Column(db.Text, default="[]")

    def as_dict(self):
        return {"profile": self.profile, "max_depth": self.max_depth, "max_pages": self.max_pages, "max_requests": self.max_requests,
                "max_params": self.max_params, "timeout": self.timeout, "min_interval": self.min_interval, "max_duration": self.max_duration,
                "respect_robots": self.respect_robots, "seed_urls": json.loads(self.seed_urls or "[]")}


class DiscoveredAsset(db.Model):
    __tablename__ = "discovered_assets"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), nullable=False, index=True)
    asset_type = db.Column(db.String(20), nullable=False, index=True)  # page|form|parameter|endpoint
    url = db.Column(db.String(2048), nullable=False)
    method = db.Column(db.String(10))
    status_code = db.Column(db.Integer)
    content_type = db.Column(db.String(120))
    page_type = db.Column(db.String(30))
    depth = db.Column(db.Integer, default=0)
    params = db.Column(db.Text, default="[]")
    meta = db.Column(db.Text, default="{}")

    def as_dict(self):
        return {"id": self.id, "asset_type": self.asset_type, "url": self.url, "method": self.method, "status_code": self.status_code,
                "content_type": self.content_type, "page_type": self.page_type, "depth": self.depth, "params": json.loads(self.params or "[]")}


class VulnerabilityFinding(db.Model):
    __tablename__ = "vulnerability_findings"
    id = db.Column(db.Integer, primary_key=True)
    finding_uid = db.Column(db.String(20), nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    category = db.Column(db.String(60), nullable=False, index=True)
    target_url = db.Column(db.String(2048), nullable=False)
    parameter = db.Column(db.String(255))
    severity = db.Column(db.String(10), nullable=False, index=True)
    confidence = db.Column(db.Float, nullable=False)
    evidence = db.Column(db.Text, nullable=False)  # already redacted by the workflow
    detection_method = db.Column(db.String(255), nullable=False)
    cwe = db.Column(db.String(20))
    owasp = db.Column(db.String(60))
    remediation = db.Column(db.Text, nullable=False)
    verification_status = db.Column(db.String(20), nullable=False, index=True)
    impact = db.Column(db.Integer, default=2)
    evidence_strength = db.Column(db.Float, default=0.5)
    asset_type = db.Column(db.String(20))
    priority_score = db.Column(db.Float, default=0)
    priority_rank = db.Column(db.Integer)
    timestamp = db.Column(db.String(40))
    ml = db.relationship("MLClassification", backref="finding", uselist=False, cascade="all, delete-orphan")

    def as_dict(self):
        d = {c: getattr(self, c) for c in ("finding_uid", "title", "category", "target_url", "parameter", "severity", "confidence", "evidence",
                                             "detection_method", "cwe", "owasp", "remediation", "verification_status", "priority_score", "priority_rank", "timestamp")}
        d["id"] = self.id
        d["ml"] = self.ml.as_dict() if self.ml else None
        return d


class MLClassification(db.Model):
    __tablename__ = "ml_classifications"
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("vulnerability_findings.id"), unique=True, nullable=False)
    predicted_label = db.Column(db.String(10), nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    probabilities = db.Column(db.Text, default="{}")
    agreement = db.Column(db.String(12))
    training_data = db.Column(db.String(30), default="synthetic", nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def as_dict(self):
        return {"label": self.predicted_label, "confidence": self.confidence, "probabilities": json.loads(self.probabilities or "{}"),
                "agreement": self.agreement, "training_data": self.training_data}


class AgentExecutionLog(db.Model):
    __tablename__ = "agent_execution_logs"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), nullable=False, index=True)
    node = db.Column(db.String(40), nullable=False)
    level = db.Column(db.String(10), nullable=False, default="info")
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def as_dict(self):
        return {"id": self.id, "node": self.node, "level": self.level, "message": self.message, "created_at": self.created_at.isoformat()}


class GeneratedReport(db.Model):
    __tablename__ = "generated_reports"
    id = db.Column(db.Integer, primary_key=True)
    report_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: "RPT-" + uuid.uuid4().hex[:10].upper())
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    json_text = db.Column(db.Text, nullable=False)
    pdf_blob = db.Column(db.LargeBinary, nullable=False)  # stored in the DB so it survives ephemeral cloud disks
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
