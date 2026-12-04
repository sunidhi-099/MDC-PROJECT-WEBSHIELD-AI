"""Web-layer tests (Flask test client). They need the full stack from requirements.txt
(Flask-SQLAlchemy, Flask-Login, Flask-WTF); they are skipped automatically if it is missing."""
import json

import pytest

pytest.importorskip("flask_sqlalchemy")
pytest.importorskip("flask_login")
pytest.importorskip("flask_wtf")

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import AuthorizedTarget, ScanJob  # noqa: E402
from app.services import ratelimit, scan_runner  # noqa: E402
from tests.fakesite import PUBLIC_RESOLVER, build_client  # noqa: E402


@pytest.fixture()
def app(monkeypatch):
    ratelimit.reset()
    monkeypatch.setattr("app.security.netguard.default_resolver", PUBLIC_RESOLVER)  # no real DNS in tests
    a = create_app("testing")
    a.config["SCAN_SYNC"] = True  # run scans inline
    client, adapter, _ = build_client()
    orig = scan_runner.Runtime
    monkeypatch.setattr(scan_runner, "Runtime", lambda **kw: orig(**kw, session=client.session, resolver=PUBLIC_RESOLVER))
    monkeypatch.setattr("app.services.ops._verify_client", lambda target: build_client_with(adapter))
    a.fake_adapter = adapter
    yield a
    with a.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def c(app):
    return app.test_client()


def register(c, email="a@example.com", pw="Passw0rdXYZ", name="alice"):
    return c.post("/api/v1/auth/register", json={"email": email, "username": name, "password": pw})


def make_target(c, url="http://shop.test/"):
    r = c.post("/api/v1/targets", json={"url": url, "confirm_authorized": True})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["target"]


def authorize(c, tid):
    return c.post(f"/api/v1/targets/{tid}/attest", json={"statement": "I own this system and authorize testing of it."})


# ----- auth
def test_registration_login_logout_and_password_hashing(c, app):
    assert register(c).status_code == 201
    from app.models import User
    with app.app_context():
        u = User.query.filter_by(email="a@example.com").first()
        assert u.password_hash != "Passw0rdXYZ" and u.role == "admin"
    assert c.get("/api/v1/auth/me").status_code == 200
    assert c.post("/api/v1/auth/logout").status_code == 200
    assert c.get("/api/v1/auth/me").status_code == 401
    assert c.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "wrong"}).status_code == 401
    assert c.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "Passw0rdXYZ"}).status_code == 200


def test_weak_password_and_duplicate_email_rejected(c):
    assert register(c, pw="short").status_code == 400
    assert register(c).status_code == 201
    c.post("/api/v1/auth/logout")
    assert register(c).status_code == 409


def test_pages_require_login_and_html_flow(c):
    for path in ("/dashboard", "/targets/", "/scans", "/reports", "/settings"):
        r = c.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert c.get("/").status_code == 200 and c.get("/login").status_code == 200 and c.get("/about").status_code == 200
    c.post("/register", data={"email": "b@example.com", "username": "bob", "password": "Passw0rd123"})
    for path in ("/dashboard", "/targets/", "/targets/add", "/scans", "/reports", "/settings"):
        assert c.get(path).status_code == 200, path


def test_health(c):
    assert c.get("/health").get_json()["status"] == "ok"


# ----- targets / authorization / SSRF
def test_target_validation_and_ssrf_rejected(c):
    register(c)
    for bad in ("ftp://example.com", "http://127.0.0.1/", "http://169.254.169.254/", "not a url", "http://localhost:8000"):
        r = c.post("/api/v1/targets", json={"url": bad, "confirm_authorized": True})
        assert r.status_code == 400 and r.get_json()["error"]["code"] == "invalid_target", bad
    assert c.post("/api/v1/targets", json={"url": "http://shop.test/"}).status_code == 400  # missing confirmation


def test_scan_refused_until_target_authorized(c):
    register(c)
    t = make_target(c)
    r = c.post("/api/v1/scans", json={"target_id": t["id"]})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "not_authorized"
    assert not c.application.fake_adapter.calls


def test_verification_fails_without_token(c):
    register(c)
    t = make_target(c)
    r = c.post(f"/api/v1/targets/{t['id']}/verify")
    assert r.status_code == 422 and r.get_json()["error"]["code"] == "token_missing"


def test_verification_succeeds_with_well_known_file(app, c, monkeypatch):
    register(c)
    t = make_target(c)
    with app.app_context():
        tok = db.session.get(AuthorizedTarget, t["id"]).verification_token
    app.fake_adapter.routes["/.well-known/webshield-verification.txt"] = lambda r, q: (200, tok, {"Content-Type": "text/plain"})
    monkeypatch.setattr("app.services.ops._verify_client", lambda target: build_client_with(app.fake_adapter))
    r = c.post(f"/api/v1/targets/{t['id']}/verify")
    assert r.status_code == 200 and r.get_json()["target"]["verification_method"] == "well-known-file"


def build_client_with(adapter):
    from app.security.safe_http import SafeHTTPClient, ScanControl, ScanLimits
    from app.security.scope import Scope
    import requests
    s = requests.Session(); s.mount("http://", adapter); s.mount("https://", adapter); s.trust_env = False
    return SafeHTTPClient(Scope("http://shop.test/"), ScanControl(ScanLimits(min_interval=0, max_requests=10)), resolver=PUBLIC_RESOLVER, session=s)


# ----- end-to-end scan, reports, isolation
def test_full_scan_report_pdf_json_and_dashboard(c):
    register(c)
    t = make_target(c)
    assert authorize(c, t["id"]).status_code == 200
    r = c.post("/api/v1/scans", json={"target_id": t["id"], "profile": "standard", "config": {"min_interval": 0.1, "max_pages": 30}})
    assert r.status_code == 202
    sid = r.get_json()["scan"]["id"]
    scan = c.get(f"/api/v1/scans/{sid}").get_json()["scan"]
    assert scan["status"] == "completed" and scan["progress"] == 100 and scan["requests_made"] > 5
    findings = c.get(f"/api/v1/scans/{sid}/findings").get_json()["findings"]
    titles = [f["title"] for f in findings]
    assert "SQL Injection" in titles and any("Cross-Site Scripting" in t for t in titles)
    assert all(f["ml"] for f in findings)
    assert c.get(f"/api/v1/scans/{sid}/assets").get_json()["assets"]
    assert len(c.get(f"/api/v1/scans/{sid}/logs").get_json()["logs"]) >= 9
    assert c.get(f"/api/v1/scans/{sid}/risk").get_json()["classifications"]
    rep = c.post(f"/api/v1/scans/{sid}/report").get_json()["report"]
    pdf = c.get(rep["download"]["pdf"])
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    js = c.get(rep["download"]["json"]).get_json()
    assert js["scan"]["scan_uid"] == scan["scan_uid"] and js["findings"]
    assert "supersecret" not in json.dumps(js)
    for path in (f"/scans/{sid}", f"/scans/{sid}/assets", f"/scans/{sid}/findings", f"/scans/{sid}/risk", f"/scans/{sid}/logs", "/dashboard", "/scans", "/reports", f"/reports/{rep['id']}"):
        assert c.get(path).status_code == 200, path
    fid = findings[0]["id"]
    assert c.get(f"/findings/{fid}").status_code == 200
    dash = c.get("/dashboard").get_data(as_text=True)
    assert str(len(findings)) in dash  # dashboard numbers come from the database


def test_users_cannot_see_each_others_data(app):
    a, b = app.test_client(), app.test_client()
    register(a)
    register(b, email="b@example.com", name="bob")
    t = make_target(a)
    assert b.get(f"/api/v1/targets/{t['id']}").status_code == 404
    authorize(a, t["id"])
    sid = a.post("/api/v1/scans", json={"target_id": t["id"], "config": {"min_interval": 0.1}}).get_json()["scan"]["id"]
    assert b.get(f"/api/v1/scans/{sid}").status_code == 404
    assert b.get(f"/scans/{sid}/findings").status_code == 404
    assert b.post(f"/api/v1/scans/{sid}/cancel").status_code == 404


def test_cancel_before_start_makes_zero_requests(app, c):
    register(c)
    t = make_target(c)
    authorize(c, t["id"])
    from app.models import ScanConfiguration
    with app.app_context():
        scan = ScanJob(user_id=1, target_id=t["id"], config=ScanConfiguration(profile="standard", max_depth=2, max_pages=10, max_requests=100, timeout=5, min_interval=0.1, max_duration=60))
        db.session.add(scan); db.session.commit()
        sid = scan.id
    assert c.post(f"/api/v1/scans/{sid}/cancel").status_code == 200
    scan_runner._run(app, sid)
    with app.app_context():
        db.session.expire_all()
        assert db.session.get(ScanJob, sid).status == "cancelled" and app.fake_adapter.calls == []
    assert c.post(f"/api/v1/scans/{sid}/cancel").status_code == 409  # no longer active


def test_scan_limits_are_clamped_server_side(c):
    register(c)
    t = make_target(c)
    authorize(c, t["id"])
    r = c.post("/api/v1/scans", json={"target_id": t["id"], "config": {"max_requests": 10**9, "max_pages": 10**6, "min_interval": 0, "max_depth": 99}})
    cfg = r.get_json()["scan"]["config"]
    assert cfg["max_requests"] <= 1000 and cfg["max_pages"] <= 150 and cfg["min_interval"] >= 0.1 and cfg["max_depth"] <= 4


def test_seed_url_outside_scope_rejected(c):
    register(c)
    t = make_target(c)
    authorize(c, t["id"])
    r = c.post("/api/v1/scans", json={"target_id": t["id"], "config": {"seed_urls": ["http://evil.example.org/x"]}})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "seed_out_of_scope"


def test_api_error_format_and_rate_limit(app, c):
    register(c)
    r = c.post("/api/v1/scans", data="not json", content_type="text/plain")
    assert r.status_code == 400 and set(r.get_json()["error"]) == {"code", "message"}
    app.config["API_RATE_LIMIT"] = (3, 60)
    codes = [c.get("/api/v1/targets").status_code for _ in range(6)]
    assert 429 in codes


def test_security_headers_present(c):
    r = c.get("/")
    assert "Content-Security-Policy" in r.headers and r.headers["X-Frame-Options"] == "DENY"
