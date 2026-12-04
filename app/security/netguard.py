"""URL validation and SSRF protection.

Every URL the scanner touches (the user's target, every crawled link, every
redirect hop) goes through `validate_url`. The rules:

1. Only http/https. No credentials inside the URL (they would leak to logs).
2. The hostname is resolved by *us* and every returned IP must be a public
   (globally routable) address, unless lab mode explicitly allows private
   ranges. This blocks localhost, RFC1918, link-local, CGNAT, multicast and the
   cloud metadata endpoint (169.254.169.254).
3. Decimal / octal / hex IP tricks (http://2130706433/) are neutralised
   because the OS resolver normalises them and we validate the *result*.
4. The cloud metadata address and link-local ranges are blocked even in lab mode.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_PORTS = {"http": 80, "https": 443}

# Always blocked, even in lab mode (cloud metadata + link-local).
ALWAYS_BLOCKED_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::/32"),  # AWS IPv6 metadata
]
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata", "instance-data"}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".intranet", ".corp", ".home")

Resolver = Callable[[str], list]


class URLValidationError(ValueError):
    """Raised when a URL is malformed, unsupported or points somewhere unsafe."""


@dataclass
class ValidatedURL:
    url: str
    scheme: str
    host: str
    port: int
    ips: list = field(default_factory=list)


def default_resolver(host: str) -> list:
    """Resolve a hostname to all of its IP strings (A + AAAA)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLValidationError(f"DNS resolution failed for '{host}'") from exc
    return sorted({info[4][0].split("%")[0] for info in infos})


def _to_ip(ip_str: str):
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped  # ::ffff:127.0.0.1 must be judged as 127.0.0.1
    return ip


def is_ip_allowed(ip_str: str, allow_private: bool = False) -> bool:
    """True if the scanner may connect to this IP."""
    try:
        ip = _to_ip(ip_str)
    except ValueError:
        return False
    if any(ip in net for net in ALWAYS_BLOCKED_NETS):
        return False
    if ip.is_multicast or ip.is_unspecified:
        return False
    if allow_private:
        return True
    return ip.is_global  # excludes loopback, RFC1918, CGNAT, reserved, etc.


def normalize_url(url: str) -> str:
    """Lower-case scheme/host, drop fragment and default port."""
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower().rstrip(".")
    netloc = host
    if ":" in host:  # IPv6 literal
        netloc = f"[{host}]"
    if parts.port and parts.port != DEFAULT_PORTS.get(parts.scheme):
        netloc += f":{parts.port}"
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def validate_url(
    url: str,
    allow_private: bool = False,
    resolver: Optional[Resolver] = None,
    allowed_ports: Optional[Iterable[int]] = None,
    resolve: bool = True,
) -> ValidatedURL:
    """Validate `url` and return its normalised form plus resolved IPs.

    Raises URLValidationError on anything unsafe. `resolver` is injectable so
    tests can simulate DNS (including DNS rebinding) without a network.
    """
    if not isinstance(url, str) or not url.strip():
        raise URLValidationError("URL is empty")
    url = url.strip()
    if len(url) > 2048:
        raise URLValidationError("URL is too long")
    if any(ord(c) < 32 or c in " \\" for c in url):
        raise URLValidationError("URL contains illegal characters")
    try:
        parts = urlsplit(url)
        port = parts.port  # raises ValueError on bad port
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(f"Unsupported scheme '{scheme or '(none)'}': only http and https are allowed")
    if parts.username or parts.password:
        raise URLValidationError("URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise URLValidationError("URL has no hostname")
    port = port or DEFAULT_PORTS[scheme]
    if allowed_ports is not None and port not in set(allowed_ports):
        raise URLValidationError(f"Port {port} is not permitted")

    if not allow_private:
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
            raise URLValidationError(f"Host '{host}' is an internal name and is blocked")
    elif host in {"metadata.google.internal", "instance-data"}:
        raise URLValidationError("Cloud metadata hosts are always blocked")

    try:  # IDN -> punycode so scope comparison is consistent
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise URLValidationError("Invalid internationalised hostname") from exc

    ips: list = []
    if resolve:
        try:
            _to_ip(host)
            ips = [host]
        except ValueError:
            ips = (resolver or default_resolver)(host)
        if not ips:
            raise URLValidationError(f"Host '{host}' did not resolve")
        for ip in ips:  # ALL records must be safe: one bad A record is enough to attack
            if not is_ip_allowed(ip, allow_private):
                raise URLValidationError(
                    f"Host '{host}' resolves to a blocked address ({ip}). "
                    "Private, loopback, link-local and metadata addresses are not scannable."
                )
    return ValidatedURL(url=normalize_url(url), scheme=scheme, host=host, port=port, ips=ips)
