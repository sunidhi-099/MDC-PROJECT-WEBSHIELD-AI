# WebShield AI

**An Agentic AI-Powered Web Application Vulnerability Scanner for Automated Security Assessment** (B.Tech CSE, Major Development Course)

Submit an *authorized* website → verify authorization → crawl the attack surface → an agentic workflow picks safe checks → evidence-based findings → ML risk classification → PDF/JSON report.

> **Defensive tool.** Active tests run only against targets you own or are explicitly authorized to test. No exploitation, brute force, DoS or data extraction.

## Quick start (local)

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                      # then edit SECRET_KEY
python scripts/init_db.py                                 # create tables
python scripts/train_model.py                             # train + evaluate the ML model
pytest                                                    # run all tests
python run.py                                             # http://127.0.0.1:5000
```

Lab targets (run your own, then add them as targets; `ALLOW_PRIVATE_TARGETS=true` in `.env`):

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop          # target URL http://127.0.0.1:3000
docker run -d -p 8081:80 vulnerables/web-dvwa             # target URL http://127.0.0.1:8081
export WEBSHIELD_LAB_URL=http://127.0.0.1:3000 && pytest -m integration tests/integration
```

Production (Render): see `documentation/06_deployment_guide.md`. Start command: `gunicorn wsgi:app -c gunicorn.conf.py`.

## What is inside

| Folder | Purpose |
|---|---|
| `app/security/` | URL validation, SSRF guard, scope lock, **SafeHTTPClient** (the only network path), redaction |
| `app/crawler/` | Scope-bound BFS crawler (pages, forms, params, robots.txt, JS-limitation reporting) |
| `app/scanner/` | SQLi, reflected XSS, headers, cookies, transport, directory listing, info-disclosure checks |
| `app/agents/` | 9-node LangGraph workflow (+ deterministic sequential fallback) |
| `app/ml/` | Synthetic dataset, Random-Forest risk model, evaluation |
| `app/reports/` | JSON + PDF (ReportLab) |
| `app/models, routes, services, templates, static` | Flask app, REST API (`/api/v1`), 16-page dark dashboard |
| `tests/` | pytest suite (+ `tests/integration` for Juice Shop/DVWA) |
| `documentation/` | Report chapters, viva Q&A, demo script, guides |

## Verification status (honest)

Verified by actually running them in the build environment (67 tests passed, 4 skipped):
SSRF/URL validation, DNS-rebinding revalidation, scope + redirect enforcement, rate/budget/cancel limits, crawler, SQLi/XSS/header/cookie/misconfig checks against a controlled fake vulnerable site, ML dataset→train→persist→load→predict, the 9-node workflow (sequential engine) incl. cancellation, PDF+JSON generation, template syntax.

**Not executed in the build environment** (packages could not be installed there - no network): the Flask web layer (`tests/test_web.py`, 20 tests covering registration/login, authorization enforcement, API, scan→report flow, user isolation, cancellation) and the real **LangGraph** engine. They are written and skip automatically if the packages are missing, so **run `pytest` on your machine after `pip install -r requirements.txt` and fix anything that fails** - expect to need small fixes. Not done: deployment to Render (you must do it), real-target runs against Juice Shop/DVWA, and pin verification for `langgraph`, `Flask-SQLAlchemy`, `Flask-Login`, `Flask-WTF`, `Flask-Migrate`, `SQLAlchemy`, `gunicorn`, `psycopg2-binary` (loosen a pin if pip rejects it).

## Known limitations
No JavaScript execution (SPAs only partly crawled; use seed URLs); XSS found by response parsing, not in a browser; POST forms not tested; ML trained on **synthetic** data (metrics measure agreement with a documented rule, not real-world accuracy); in-memory rate limiter and in-process job threads (run 1 Gunicorn worker); CDN-hosted Bootstrap/Chart.js without SRI hashes.
