"""Gunicorn settings. ONE worker + threads: scan jobs run in in-process threads and the in-memory
rate limiter is per-process. Scale vertically with threads, or move scans to a queue (RQ/Celery) to scale out."""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = 1
threads = int(os.environ.get("WEB_THREADS", "4"))
timeout = 120
graceful_timeout = 30
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
