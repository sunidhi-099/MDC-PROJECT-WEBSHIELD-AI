"""Scope enforcement: decides whether a URL belongs to the authorized target."""
from __future__ import annotations

from typing import Iterable
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def _port(url: str) -> int:
    p = urlsplit(url)
    return p.port or DEFAULT_PORTS.get(p.scheme, 0)


class Scope:
    """Strict host-based scope.

    * exact host match by default,
    * subdomains only when `allow_subdomains` is True (suffix match on a dot
      boundary, so evil-example.com never matches example.com),
    * `extra_domains` are additional explicitly authorized hosts,
    * the port must equal the target's port, or both must be a scheme default
      (so http://x -> https://x upgrades are fine, http://x:8080 -> :9090 is not).
    """

    def __init__(self, base_url: str, allow_subdomains: bool = False, extra_domains: Iterable[str] = ()):
        self.base_url = base_url
        self.base_host = _host(base_url)
        self.base_port = _port(base_url)
        self.allow_subdomains = allow_subdomains
        self.extra_domains = {d.lower().strip().rstrip(".") for d in extra_domains if d and d.strip()}

    def _host_ok(self, host: str) -> bool:
        if not host:
            return False
        allowed = {self.base_host} | self.extra_domains
        if host in allowed:
            return True
        if self.allow_subdomains:
            return any(host.endswith("." + a) for a in allowed)
        return False

    def _port_ok(self, url: str) -> bool:
        port = _port(url)
        if port == self.base_port:
            return True
        return port in DEFAULT_PORTS.values() and self.base_port in DEFAULT_PORTS.values()

    def in_scope(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        if parts.username or parts.password:
            return False
        return self._host_ok(_host(url)) and self._port_ok(url)

    def describe(self) -> dict:
        return {
            "base_host": self.base_host,
            "allow_subdomains": self.allow_subdomains,
            "extra_domains": sorted(self.extra_domains),
        }
