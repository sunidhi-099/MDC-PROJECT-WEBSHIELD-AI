import json

from app.agents.workflow import Hooks, Runtime, run_workflow
from app.reports.generator import build_report_dict, report_to_json, report_to_pdf
from tests.fakesite import PUBLIC_RESOLVER, build_client
from tests.test_ml_workflow import OPTS


def test_pdf_and_json_reports_from_real_workflow_result():
    client, _, _ = build_client()
    rt = Runtime(False, PUBLIC_RESOLVER, client.session, hooks=Hooks())
    result = run_workflow("http://shop.test/", OPTS, True, rt, force_fallback=True)
    scan = {"scan_uid": "SCAN-TEST", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:01:00Z", "target_url": "http://shop.test/",
            "authorization": "attested", "scope": "shop.test", "profile": "standard", "status": result["status"], "configuration": {"max_pages": 30}}
    rep = build_report_dict(scan, result)
    data = json.loads(report_to_json(rep))
    assert data["scan"]["scan_uid"] == "SCAN-TEST" and data["findings"] and data["limitations"] and data["conclusion"]
    pdf = report_to_pdf(rep)
    assert pdf.startswith(b"%PDF") and len(pdf) > 4000
    blob = json.dumps(data)
    assert "supersecret" not in blob and "hunter2" not in blob


def test_pdf_handles_empty_results():
    rep = build_report_dict({"scan_uid": "S"}, {"status": "failed", "error": "x", "findings": [], "severity_counts": {}})
    assert report_to_pdf(rep).startswith(b"%PDF")
