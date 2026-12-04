import pytest

from app.security.netguard import URLValidationError, is_ip_allowed, validate_url
from app.security.redact import redact_text, redact_url
from app.security.safe_http import OutOfScope, RequestBlocked, ScanCancelled, BudgetExceeded, ScanLimits
from app.security.scope import Scope
from tests.fakesite import PUBLIC_RESOLVER, build_client, make_response

PUB = PUBLIC_RESOLVER


@pytest.mark.parametrize("url", [
    "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "http://", "not a url", "",
    "http://user:pass@example.com/", "http://example.com:99999/", "gopher://example.com",
])
def test_invalid_urls_rejected(url):
    with pytest.raises(URLValidationError):
        validate_url(url, resolver=PUB)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254", "100.64.0.1",
                                "0.0.0.0", "::1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1", "fc00::1"])
def test_dangerous_ips_blocked(ip):
    assert not is_ip_allowed(ip)


def test_public_ip_allowed():
    assert is_ip_allowed("93.184.216.34")


@pytest.mark.parametrize("url", ["http://localhost/", "http://127.0.0.1:8000/", "http://169.254.169.254/latest/meta-data/",
                                 "http://metadata.google.internal/", "http://app.internal/", "http://[::1]/"])
def test_ssrf_blocked_in_deployed_mode(url):
    with pytest.raises(URLValidationError):
        validate_url(url, allow_private=False)  # real resolver: literals need no DNS


def test_decimal_ip_trick_blocked():
    with pytest.raises(URLValidationError):
        validate_url("http://2130706433/", allow_private=False)


def test_dns_to_private_blocked_and_any_bad_record_blocks():
    with pytest.raises(URLValidationError):
        validate_url("http://evil.test/", resolver=lambda h: ["10.0.0.1"])
    with pytest.raises(URLValidationError):
        validate_url("http://evil.test/", resolver=lambda h: ["93.184.216.34", "127.0.0.1"])


def test_lab_mode_allows_loopback_but_never_metadata():
    assert validate_url("http://127.0.0.1:3000/", allow_private=True).port == 3000
    with pytest.raises(URLValidationError):
        validate_url("http://169.254.169.254/", allow_private=True)


def test_port_allowlist():
    with pytest.raises(URLValidationError):
        validate_url("http://example.com:22/", resolver=PUB, allowed_ports=[80, 443])


def test_scope_rules():
    s = Scope("https://example.com/")
    assert s.in_scope("https://example.com/a?b=1")
    assert s.in_scope("http://example.com/")            # http<->https upgrade on same host
    assert not s.in_scope("https://sub.example.com/")  # subdomains off
    assert not s.in_scope("https://evil-example.com/")
    assert not s.in_scope("https://example.com.evil.org/")
    assert not s.in_scope("https://example.com:8443/")
    assert not s.in_scope("ftp://example.com/")
    s2 = Scope("https://example.com/", allow_subdomains=True)
    assert s2.in_scope("https://api.example.com/")
    assert not s2.in_scope("https://notexample.com/")
    assert Scope("https://a.com", extra_domains=["b.com"]).in_scope("https://b.com/")


def test_client_blocks_out_of_scope():
    client, adapter, _ = build_client()
    with pytest.raises(OutOfScope):
        client.get("http://evil.example.org/")
    assert adapter.calls == []  # no packet was sent


def test_redirect_to_external_domain_not_followed():
    client, adapter, _ = build_client()
    res = client.get("http://shop.test/loop")
    assert res.status == 302 and res.redirect_blocked_to == "http://evil.example.org/steal"
    assert all("evil.example.org" not in c for c in adapter.calls)


def test_in_scope_redirect_followed():
    routes = {"/a": lambda r, q: (301, "", {"Location": "/b", "Content-Type": "text/html"}), "/b": lambda r, q: "<html>ok</html>"}
    client, _, _ = build_client(routes)
    res = client.get("http://shop.test/a")
    assert res.status == 200 and res.url.endswith("/b") and len(res.redirects) == 1


def test_redirect_loop_stopped():
    routes = {"/a": lambda r, q: (302, "", {"Location": "/a", "Content-Type": "text/html"})}
    client, _, _ = build_client(routes)
    with pytest.raises(RequestBlocked):
        client.get("http://shop.test/a")


def test_dns_rebinding_revalidated_each_request():
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])  # first lookup public, second lookup private
    client, adapter, _ = build_client(resolver=lambda h: next(answers))
    client.get("http://shop.test/")
    with pytest.raises(RequestBlocked):
        client.get("http://shop.test/about")
    assert len(adapter.calls) == 1


def test_private_target_blocked_by_client_when_not_lab():
    client, _, _ = build_client(resolver=lambda h: ["10.1.2.3"])
    with pytest.raises(RequestBlocked):
        client.get("http://shop.test/")


def test_cancellation_stops_requests():
    client, adapter, control = build_client()
    client.get("http://shop.test/")
    control.cancel()
    with pytest.raises(ScanCancelled):
        client.get("http://shop.test/about")
    assert len(adapter.calls) == 1


def test_request_budget():
    client, adapter, _ = build_client(limits=ScanLimits(max_requests=2, min_interval=0))
    client.get("http://shop.test/")
    client.get("http://shop.test/about")
    with pytest.raises(BudgetExceeded):
        client.get("http://shop.test/item?id=1")


def test_redaction():
    assert "hunter2" not in redact_text("password=hunter2&x=1")
    assert "REDACTED" in redact_url("https://a.com/p?token=abc&q=1")
    assert "q=1" in redact_url("https://a.com/p?token=abc&q=1")
    assert "[REDACTED-EMAIL]" in redact_text("mail bob@example.com now")
