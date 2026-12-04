"""The ONLY way the crawler and scanners are allowed to talk to the network.

SafeHTTPClient wraps `requests` and enforces, on *every* request and redirect hop:
  * scope check (host/subdomain/port) - no external-domain traffic, ever
  * SSRF validation with DNS re-resolution (defence against DNS rebinding)
  * post-connect check of the actual peer IP (catches rebinding between
    validation and connect, when no HTTP proxy is in the middle)
  * request budget, wall-clock deadline, cooperative cancellation
  * rate limit (minimum interval between requests), timeouts, size cap
  * TLS certificate verification (always on)
Redirects are followed manually so that a redirect to another domain or to an
internal IP can never be used to escape the scope.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urljoin

import requests
from requests.utils import get_environ_proxies

from .netguard import URLValidationError, is_ip_allowed, validate_url
from .scope import Scope


class ScanCancelled(Exception):
    """The user cancelled the scan; no further requests may be made."""


class BudgetExceeded(Exception):
    """Request budget or time limit reached."""


class OutOfScope(Exception):
    """A request targeted a URL outside the authorized scope."""


class RequestBlocked(Exception):
    """SSRF / DNS validation rejected the request."""


@dataclass
class ScanLimits:
    max_requests: int = 300
    timeout: float = 8.0
    max_response_bytes: int = 1_000_000
    max_redirects: int = 5
    min_interval: float = 0.25  # seconds between requests (rate limit)
    max_duration: float = 300.0  # seconds


class ScanControl:
    """Shared by every component of one scan: budget, deadline, cancellation."""

    def __init__(self, limits: ScanLimits, external_cancel: Optional[Callable[[], bool]] = None, poll_interval: float = 1.0):
        self.limits = limits
        self.cancel_event = threading.Event()
        self.started = time.monotonic()
        self.requests_made = 0
        self._external = external_cancel  # e.g. polls the DB for cancel_requested
        self._last_poll = 0.0
        self.poll_interval = poll_interval
        self._lock = threading.Lock()

    def cancel(self):
        self.cancel_event.set()

    @property
    def cancelled(self) -> bool:
        if self.cancel_event.is_set():
            return True
        if self._external and time.monotonic() - self._last_poll >= self.poll_interval:
            self._last_poll = time.monotonic()
            try:
                if self._external():
                    self.cancel_event.set()
            except Exception:  # never let a monitoring failure crash the scan
                pass
        return self.cancel_event.is_set()

    def check(self):
        """Call before every network request."""
        if self.cancelled:
            raise ScanCancelled("scan cancelled")
        if time.monotonic() - self.started > self.limits.max_duration:
            raise BudgetExceeded("maximum scan duration reached")
        with self._lock:
            if self.requests_made >= self.limits.max_requests:
                raise BudgetExceeded("maximum request budget reached")
            self.requests_made += 1


@dataclass
class FetchResult:
    requested_url: str
    url: str
    status: int
    headers: dict
    set_cookies: list
    text: str
    content_type: str
    elapsed: float
    redirects: list = field(default_factory=list)
    redirect_blocked_to: Optional[str] = None
    truncated: bool = False


class SafeHTTPClient:
    def __init__(
        self,
        scope: Scope,
        control: ScanControl,
        allow_private: bool = False,
        resolver=None,
        session: Optional[requests.Session] = None,
        user_agent: str = "WebShield-AI/1.0 (authorized security assessment)",
        allowed_ports=None,
    ):
        self.scope = scope
        self.control = control
        self.limits = control.limits
        self.allow_private = allow_private
        self.resolver = resolver
        self.allowed_ports = allowed_ports
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": user_agent, "Accept": "text/html,application/json;q=0.9,*/*;q=0.5"})
        self._last_request = 0.0

    # -- internals -----------------------------------------------------
    def _throttle(self):
        wait = self.limits.min_interval - (time.monotonic() - self._last_request)
        if wait > 0:
            # Event.wait so that cancellation interrupts the sleep immediately
            self.control.cancel_event.wait(wait)
        self._last_request = time.monotonic()

    def _validate(self, url: str):
        if not self.scope.in_scope(url):
            raise OutOfScope(f"URL is outside the authorized scope: {url}")
        try:  # DNS is re-resolved on every request: rebinding protection
            return validate_url(url, self.allow_private, self.resolver, self.allowed_ports)
        except URLValidationError as exc:
            raise RequestBlocked(str(exc)) from exc

    def _peer_check(self, resp, url):
        """After connecting, verify the real peer IP is still allowed."""
        if get_environ_proxies(url) and self.session.trust_env:
            return  # peer would be the proxy, not the site
        try:
            peer = resp.raw._connection.sock.getpeername()[0]
        except Exception:
            return  # not available (e.g. mocked transport / connection pooled away)
        if not is_ip_allowed(peer, self.allow_private):
            resp.close()
            raise RequestBlocked(f"Connection landed on a blocked address ({peer}) - possible DNS rebinding")

    # -- public API ----------------------------------------------------
    def request(self, method: str, url: str, params=None, data=None, headers=None, follow_redirects=True) -> FetchResult:
        method = method.upper()
        if method not in ("GET", "HEAD", "POST"):
            raise ValueError("only GET/HEAD/POST are permitted")
        redirects = []
        current = url
        cur_params, cur_data = params, data
        for _hop in range(self.limits.max_redirects + 1):
            self.control.check()
            self._validate(current)
            self._throttle()
            started = time.monotonic()
            self.session.cookies.clear()  # stateless: never carry session cookies between probes
            try:
                resp = self.session.request(
                    method, current, params=cur_params, data=cur_data, headers=headers,
                    timeout=self.limits.timeout, allow_redirects=False, stream=True, verify=True,
                )
            except requests.exceptions.SSLError as exc:
                raise RequestBlocked(f"TLS certificate verification failed: {exc.__class__.__name__}") from exc
            self._peer_check(resp, current)
            body = bytearray()
            truncated = False
            try:
                for chunk in resp.iter_content(8192):
                    body.extend(chunk)
                    if len(body) > self.limits.max_response_bytes:
                        truncated = True
                        break
            finally:
                resp.close()
            final_url = resp.url or current
            if resp.is_redirect and follow_redirects and resp.headers.get("Location"):
                target = urljoin(final_url, resp.headers["Location"])
                redirects.append(target)
                if not self.scope.in_scope(target):
                    # redirect-based scope bypass attempt: stop, report, do not follow
                    return self._result(url, final_url, resp, body, started, redirects, truncated, blocked_to=target)
                if resp.status_code in (301, 302, 303):
                    method, cur_params, cur_data = ("GET" if method != "HEAD" else "HEAD"), None, None
                current = target
                continue
            return self._result(url, final_url, resp, body, started, redirects, truncated)
        raise RequestBlocked("too many redirects")

    def get(self, url, params=None, **kw) -> FetchResult:
        return self.request("GET", url, params=params, **kw)

    @staticmethod
    def _cookies(resp) -> list:
        try:
            return list(resp.raw.headers.getlist("Set-Cookie"))
        except Exception:
            sc = resp.headers.get("Set-Cookie")
            return [sc] if sc else []

    def _result(self, requested, final_url, resp, body, started, redirects, truncated, blocked_to=None):
        enc = resp.encoding or "utf-8"
        text = bytes(body).decode(enc, errors="replace")
        return FetchResult(
            requested_url=requested, url=final_url, status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            set_cookies=self._cookies(resp), text=text,
            content_type=resp.headers.get("Content-Type", "").split(";")[0].strip().lower(),
            elapsed=time.monotonic() - started, redirects=redirects,
            redirect_blocked_to=blocked_to, truncated=truncated,
        )
