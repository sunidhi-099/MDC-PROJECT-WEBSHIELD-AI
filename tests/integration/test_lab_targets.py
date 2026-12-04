"""Integration tests against a REAL, intentionally vulnerable lab target that YOU run and own.

    docker run -d -p 3000:3000 bkimminich/juice-shop        # OWASP Juice Shop
    docker run -d -p 8081:80  vulnerables/web-dvwa           # DVWA
    export WEBSHIELD_LAB_URL=http://127.0.0.1:3000          # or http://127.0.0.1:8081
    pytest -m integration tests/integration

Skipped unless WEBSHIELD_LAB_URL is set. Never point this at a site you do not own.
"""
import os

import pytest

from app.agents.workflow import Runtime, run_workflow

LAB = os.environ.get("WEBSHIELD_LAB_URL")
pytestmark = [pytest.mark.integration, pytest.mark.skipif(not LAB, reason="set WEBSHIELD_LAB_URL to run lab integration tests")]

OPTS = dict(profile="standard", max_depth=2, max_pages=40, max_requests=300, timeout=10, min_interval=0.1, max_duration=180,
            max_params=10, allow_subdomains=False, extra_domains=[], respect_robots=True, seed_urls=[])


def test_lab_scan_completes_with_real_evidence():
    rt = Runtime(allow_private=True)  # lab mode: loopback allowed; metadata/link-local still blocked
    res = run_workflow(LAB, OPTS, authorized=True, rt=rt)
    assert res["status"] == "completed", res.get("error")
    assert res["requests_made"] > 0 and res["crawl_stats"]["pages_fetched"] >= 1
    assert res["findings"], "expected at least configuration findings on a lab target"
    assert all(f["evidence"] for f in res["findings"])


@pytest.mark.skipif("3000" not in (LAB or ""), reason="Juice Shop specific")
def test_juice_shop_sql_injection_via_seed_url():
    opts = dict(OPTS, seed_urls=[LAB.rstrip("/") + "/rest/products/search?q=apple"])
    res = run_workflow(LAB, opts, authorized=True, rt=Runtime(allow_private=True))
    assert any(f["category"] == "sql_injection" for f in res["findings"])
