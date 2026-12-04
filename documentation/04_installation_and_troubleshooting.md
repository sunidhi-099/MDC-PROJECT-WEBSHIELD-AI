# Installation guide

```bash
git clone <your-repo> && cd WebShield-AI
python -m venv .venv && source .venv/bin/activate         # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                       # Windows: copy .env.example .env
python -c "import secrets;print(secrets.token_hex(32))"    # paste into SECRET_KEY in .env
python scripts/init_db.py          # tables
python scripts/train_model.py      # ML model + trained_models/metrics.json
pytest                             # all tests
python run.py                      # open http://127.0.0.1:5000
```
Production-style run: `APP_ENV=production SECRET_KEY=... gunicorn wsgi:app -c gunicorn.conf.py`.
Lab targets: see README (Docker commands). Load `.env` automatically with `export $(grep -v '^#' .env | xargs)` or set variables in your shell/IDE.

# Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ModuleNotFoundError: flask_sqlalchemy` (etc.) | `pip install -r requirements.txt` inside the virtualenv. |
| pip says no matching version for a pin | Loosen that pin (e.g. `langgraph>=0.2`); only some pins were verified. |
| `RuntimeError: SECRET_KEY environment variable is required` | Production mode needs `SECRET_KEY`. |
| Adding `http://localhost:3000` fails: "blocked address" | Set `ALLOW_PRIVATE_TARGETS=true` (local dev only; forced off in production). |
| "Token not found" on verify | File must contain only the token at `/.well-known/webshield-verification.txt`, or the meta tag on `/`. Or use attestation (lab only). |
| Scan finishes with few pages / "client-side" limitation | Site is a JavaScript SPA; add seed URLs (API endpoints) in scan config. |
| Scan stuck at "queued" | Another scan is using the worker pool (`SCAN_WORKERS`) — wait or cancel. After a server restart stale scans are marked *failed* automatically. |
| "ML model not trained" banner | Run `python scripts/train_model.py`. |
| 400 "Security token missing or expired" | Reload the page (CSRF token expired). API clients must send `X-CSRFToken` from `GET /api/v1/csrf`. |
| `database is locked` (SQLite) | Use PostgreSQL for concurrent use, or fewer concurrent scans. |
| CSS/charts missing | The page loads Bootstrap/Chart.js from jsdelivr CDN; needs internet in the browser. |
| TLS certificate verification failed | The target has an invalid/self-signed cert; verification is never disabled. Fix the target's certificate or use HTTP for a lab. |
