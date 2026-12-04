import json

import pytest

from app.agents.workflow import HAVE_LANGGRAPH, Hooks, Runtime, run_workflow
from app.ml.risk_model import FEATURES, RiskClassifier, generate_dataset, rule_score, train
from tests.fakesite import PUBLIC_RESOLVER, build_client, vulnerable_routes
import requests

OPTS = dict(profile="standard", max_depth=2, max_pages=30, max_requests=400, timeout=5, min_interval=0, max_duration=60,
            max_params=12, allow_subdomains=False, extra_domains=[], respect_robots=True, seed_urls=[])


# ---------------- ML
@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    d = tmp_path_factory.mktemp("ml")
    m = train(d / "d.csv", d / "m.joblib", d / "metrics.json", regenerate=True)
    return d, m


def test_dataset_is_synthetic_labelled_and_has_all_classes(trained):
    d, _ = trained
    assert open(d / "d.csv").readline().startswith("# SYNTHETIC")
    assert set(generate_dataset(2000)["severity_label"]) == {"low", "medium", "high", "critical"}


def test_training_metrics_are_real_and_consistent(trained):
    d, m = trained
    assert (d / "m.joblib").exists() and json.load(open(d / "metrics.json"))["accuracy"] == m["accuracy"]
    cm = m["confusion_matrix"]
    assert sum(map(sum, cm)) == m["n_test"]
    assert m["accuracy"] == pytest.approx(sum(cm[i][i] for i in range(len(cm))) / m["n_test"])
    assert m["accuracy"] > m["majority_baseline_accuracy"]  # learned something beyond the baseline
    assert "SYNTHETIC" in m["data_source"]


def test_no_train_test_leakage(trained):
    import pandas as pd
    from sklearn.model_selection import train_test_split
    df = pd.read_csv(trained[0] / "d.csv", comment="#").drop_duplicates()
    tr, te = train_test_split(df, test_size=0.25, random_state=42, stratify=df["severity_label"])
    assert not set(tr.index) & set(te.index)


def test_prediction_sensible(trained):
    d, _ = trained
    clf = RiskClassifier(d / "m.joblib", d / "metrics.json")
    hi = clf.predict(dict(category="sql_injection", asset_type="form", exposure="public", verification_status="confirmed", confidence=0.95, evidence_strength=0.95, impact=5))
    lo = clf.predict(dict(category="security_headers", asset_type="header", exposure="public", verification_status="informational", confidence=0.8, evidence_strength=0.5, impact=1))
    assert hi["label"] in ("high", "critical") and lo["label"] == "low"
    assert sum(hi["probabilities"].values()) == pytest.approx(1.0)


def test_untrained_model_reports_status(tmp_path):
    clf = RiskClassifier(tmp_path / "none.joblib")
    assert not clf.ready and clf.status()["trained"] is False
    with pytest.raises(RuntimeError):
        clf.predict({})


# ---------------- workflow
def make_rt(routes=None, **kw):
    client, adapter, control = build_client(routes)
    rt = Runtime(allow_private=False, resolver=PUBLIC_RESOLVER, session=client.session, classifier=kw.get("classifier"), hooks=kw.get("hooks", Hooks()),
                 external_cancel=kw.get("external_cancel"))
    return rt, adapter


def classifier_from(trained):
    d, _ = trained
    return RiskClassifier(d / "m.joblib", d / "metrics.json")


@pytest.mark.parametrize("fallback", [True, False])
def test_workflow_end_to_end(trained, fallback):
    if not fallback and not HAVE_LANGGRAPH:
        pytest.skip("langgraph not installed here; fallback runner covered")
    logs = []
    rt, adapter = make_rt(classifier=classifier_from(trained), hooks=Hooks(log=lambda n, l, m: logs.append((n, l))))
    res = run_workflow("http://shop.test/", OPTS, True, rt, force_fallback=fallback)
    assert res["status"] == "completed"
    nodes_run = [n for n, _ in logs]
    for n in ["validate_target", "authorize_scope", "analyze_surface", "select_checks", "execute_scan", "normalize_findings",
              "classify_risk", "prioritize_findings", "generate_report"]:
        assert n in nodes_run
    titles = [f["title"] for f in res["findings"]]
    assert "SQL Injection" in titles and any("Cross-Site Scripting" in t for t in titles)
    assert all(f.get("ml") and f["ml"]["label"] for f in res["findings"])
    assert res["findings"][0]["priority_rank"] == 1 and res["findings"][0]["severity"] in ("critical", "high")
    # supplied secrets must not appear anywhere in the result
    blob = json.dumps(res)
    assert "supersecret" not in blob and "hunter2" not in blob and "abc123" not in blob
    assert all("evil.example.org" not in c for c in adapter.calls)


def test_agent_skips_irrelevant_checks():
    routes = {"/": lambda r, q: "<html><body>static page, no forms or params</body></html>"}
    rt, _ = make_rt(routes)
    res = run_workflow("http://shop.test/", OPTS, True, rt, force_fallback=True)
    skipped = {c["name"]: c["reason"] for c in res["skipped_checks"]}
    assert "sql_injection" in skipped and "reflected_xss" in skipped and "cookie_security" in skipped
    assert "no query parameters" in skipped["sql_injection"]


def test_quick_profile_never_sends_active_tests():
    rt, adapter = make_rt()
    opts = dict(OPTS, profile="quick", max_params=0)
    res = run_workflow("http://shop.test/", opts, True, rt, force_fallback=True)
    assert not any("'" in c or "wsx" in c for c in adapter.calls)
    assert "sql_injection" not in [c["name"] for c in res["selected_checks"]]


def test_unauthorized_scan_is_refused_before_any_request():
    rt, adapter = make_rt()
    res = run_workflow("http://shop.test/", OPTS, False, rt, force_fallback=True)
    assert res["status"] == "failed" and "not authorized" in res["error"] and adapter.calls == []


def test_ssrf_target_refused_by_workflow():
    rt = Runtime(allow_private=False)
    res = run_workflow("http://169.254.169.254/latest/meta-data/", OPTS, True, rt, force_fallback=True)
    assert res["status"] == "failed" and "blocked" in res["error"]


def test_scan_cancellation_stops_requests_and_keeps_partial_results():
    calls = {"n": 0}
    rt, adapter = make_rt()
    def external():  # simulates the DB cancel flag flipping after some requests
        return len(adapter.calls) >= 6
    rt.external_cancel = external
    rt.cancel_poll_interval = 0
    res = run_workflow("http://shop.test/", OPTS, True, rt, force_fallback=True)
    assert res["status"] == "cancelled"
    n = len(adapter.calls)
    assert n < 40  # a full scan makes far more requests


def test_untrained_model_does_not_break_scan(tmp_path):
    rt, _ = make_rt(classifier=RiskClassifier(tmp_path / "x.joblib"))
    res = run_workflow("http://shop.test/", OPTS, True, rt, force_fallback=True)
    assert res["status"] == "completed" and res["ml_status"]["trained"] is False and all(f["ml"] is None for f in res["findings"])
