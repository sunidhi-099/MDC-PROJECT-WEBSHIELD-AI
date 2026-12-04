"""WebShield AI - Flask application factory."""
import logging
import os

from flask import Flask, jsonify, redirect, render_template, request, url_for

from app.config import CONFIGS

CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


def create_app(config_name=None):
    # extensions are imported here (not at module level) so the scanner core stays importable/testable without the web stack
    from app.extensions import csrf, db, login_manager

    config_name = config_name or os.environ.get("APP_ENV", "development")
    cfg = CONFIGS[config_name]
    if hasattr(cfg, "validate"):
        cfg.validate()
    app = Flask(__name__)
    app.config.from_object(cfg)
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")

    import json as _json
    app.jinja_env.filters["fromjson"] = lambda v: _json.loads(v or "[]")
    db.init_app(app)
    csrf.init_app(app)
    try:  # optional schema migrations (flask db init/migrate/upgrade) - see migrations/README.md
        from flask_migrate import Migrate
        Migrate(app, db, directory="alembic")
    except ImportError:
        pass
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    @login_manager.unauthorized_handler
    def _unauth():
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "unauthenticated", "message": "Login required."}}), 401
        return redirect(url_for("auth.login", next=request.path))

    from app.routes.api import bp as api_bp
    from app.routes.auth import bp as auth_bp
    from app.routes.main import bp as main_bp
    from app.routes.scans import bp as scans_bp
    from app.routes.targets import bp as targets_bp
    for b in (main_bp, auth_bp, targets_bp, scans_bp, api_bp):
        app.register_blueprint(b)

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if app.config.get("SESSION_COOKIE_SECURE"):
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.path.startswith(("/api/", "/reports/")):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def _err(code, name, msg):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": name, "message": msg}}), code
        return render_template("error.html", code=code, message=msg), code

    for code, name, msg in [(400, "bad_request", "Bad request."), (403, "forbidden", "You do not have access to this resource."),
                            (404, "not_found", "Page not found."), (405, "method_not_allowed", "Method not allowed."),
                            (413, "too_large", "Request too large."), (429, "rate_limited", "Too many requests.")]:
        app.register_error_handler(code, lambda e, c=code, n=name, m=msg: _err(c, n, m))

    @app.errorhandler(500)
    def _500(e):
        app.logger.exception("Unhandled error")
        return _err(500, "server_error", "Something went wrong on our side. The error was logged.")

    from flask_wtf.csrf import CSRFError

    @app.errorhandler(CSRFError)
    def _csrf(e):
        return _err(400, "csrf_failed", "Security token missing or expired. Refresh the page and try again.")

    with app.app_context():
        from app import models  # noqa: F401  (register tables)
        db.create_all()  # simple bootstrap; Alembic migrations are documented for evolving schemas
    if app.config.get("RECOVER_STALE_SCANS"):
        from app.services.scan_runner import recover_stale_scans
        recover_stale_scans(app)

    @app.cli.command("init-db")
    def init_db():
        """Create all tables."""
        db.create_all()
        print("Database initialised.")

    @app.cli.command("train-model")
    def train_model():
        """Generate the synthetic dataset (if missing) and train the ML model."""
        from app.ml.risk_model import train
        m = train()
        print({k: m[k] for k in ("accuracy", "macro_f1")})

    return app
