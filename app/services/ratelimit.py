"""Tiny in-memory sliding-window rate limiter (per process).

Good enough for a single Gunicorn worker (our Render setup). For several
workers/instances swap the dict for Redis (documented in the deployment guide).
"""
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import current_app, jsonify, request
from flask_login import current_user

_hits = defaultdict(deque)
_lock = threading.Lock()


def hit(key: str, limit: int, window: int) -> bool:
    """Record a hit; return False if the caller exceeded `limit` per `window` seconds."""
    now = time.monotonic()
    with _lock:
        q = _hits[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


def reset():
    with _lock:
        _hits.clear()


def client_ip():
    return request.remote_addr or "unknown"


def limited(bucket: str, config_key: str, by_user=True):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            limit, window = current_app.config[config_key]
            ident = f"u{current_user.id}" if by_user and current_user.is_authenticated else client_ip()
            if not hit(f"{bucket}:{ident}", limit, window):
                resp = jsonify({"error": {"code": "rate_limited", "message": "Too many requests, slow down."}})
                resp.status_code = 429
                resp.headers["Retry-After"] = str(window)
                return resp
            return fn(*a, **kw)
        return inner
    return deco
