# Deployment guide

## How outbound network access works (important)
The scanner runs **on the server** and sends HTTP requests *from the server* to the target.
* A cloud-hosted WebShield can reach any **public** website, but **not** `localhost` on your laptop — "localhost" for the server is the server itself.
* To demo a lab on the deployed app, host the lab publicly (e.g. Juice Shop in a Docker service on Render/Fly/a small VPS you own) and use its public URL.
* In production (`APP_ENV=production`) lab mode is forced off: loopback, private ranges, link-local and cloud-metadata addresses are rejected, and only ports 80/443/8080/8443 are allowed. This stops the scanner from being used to reach Render's internal network or your database.
* Run local lab targets with local WebShield (`ALLOW_PRIVATE_TARGETS=true`).

## Render (recommended)
1. Push the project to GitHub (never commit `.env`).
2. Render → *New → Blueprint* → pick the repo (it reads `render.yaml`: web service + free PostgreSQL, `SECRET_KEY` generated, health check `/health`).
3. Build runs `pip install -r requirements.txt && python scripts/train_model.py` (trains the model on every build, so no model file is committed).
4. Open the URL, register (**the first account becomes admin**), add your target.
5. Authorization: publish the token (file/meta tag) on a site you own. To demo against *your own lab* where you cannot add a file, set env `ALLOW_ATTESTATION=true` in Render (records a signed statement + IP in the audit log). Turn it back off afterwards.
Notes: Render's free web service sleeps when idle (first request is slow) and free PostgreSQL expires after 30 days — export reports before then. Reports are stored in the database, so the ephemeral disk is not a problem. Keep **one** Gunicorn worker (scan threads and the rate limiter are per process).

## AWS (outline)
* **Elastic Beanstalk (Python platform)** or **EC2**: install Python 3.12, `pip install -r requirements.txt`, set env vars (`APP_ENV=production`, `SECRET_KEY`, `DATABASE_URL` pointing to **RDS PostgreSQL**), run `python scripts/train_model.py` once, start `gunicorn wsgi:app -c gunicorn.conf.py` behind nginx/ALB with HTTPS (ACM certificate).
* Security group: allow 443 inbound; outbound HTTP/HTTPS only. Put the DB in a private subnet. **Block the instance metadata service from the app** (IMDSv2 required, hop limit 1) as defence in depth; the app already rejects 169.254.169.254.
* Use SSM Parameter Store / Secrets Manager for `SECRET_KEY` and the DB password. Health check path `/health`.

## Production settings checklist
`SECRET_KEY` set (app refuses to start without it) · `SESSION_COOKIE_SECURE`, HSTS, CSP, X-Frame-Options enabled automatically · `DEBUG` off · logs go to stdout (Render/CloudWatch) · audit lines (`scan=… node=…`, `AUDIT attestation …`) are in the application log · rate limits on auth and API · hard caps on pages/requests/duration.

## Persistent storage
Everything important (users, scans, findings, reports) is in the database. `trained_models/` is rebuilt at build time. Nothing else needs a persistent disk.
