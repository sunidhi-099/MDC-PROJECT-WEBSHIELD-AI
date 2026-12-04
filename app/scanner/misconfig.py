"""Passive / read-only security-misconfiguration checks.

These use responses already collected by the crawler plus a few single GET
requests. Missing headers etc. are *observed facts*, so they are CONFIRMED;
heuristic findings (e.g. comments that look like secrets) are POTENTIAL.
"""
import re
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup, Comment

from app.scanner.base import CONFIRMED, INFORMATIONAL, POTENTIAL, BaseCheck, Finding
from app.security.redact import redact_text, redact_url
from app.security.safe_http import OutOfScope, RequestBlocked

OWASP_MISCONFIG = "A05:2021 Security Misconfiguration"


def _f(title, category, url, sev, conf, evidence, method, remediation, status=CONFIRMED, cwe=None, owasp=OWASP_MISCONFIG,
       strength=0.9, impact=2, asset="header", param=None):
    return Finding(title=title, category=category, target_url=url, severity=sev, confidence=conf, evidence=evidence,
                   detection_method=method, remediation=remediation, verification_status=status, cwe=cwe, owasp=owasp,
                   evidence_strength=strength, impact=impact, asset_type=asset, parameter=param)


class SecurityHeadersCheck(BaseCheck):
    name = "security_headers"
    category = "security_headers"
    description = "Missing or weak HTTP security headers and server banner disclosure"

    def run(self, ctx):
        out = []
        pages = [s for s in ctx.crawl.samples if "html" in s.content_type]
        if not pages:
            return out
        main = pages[0]
        h, url = main.headers, main.url
        https = urlsplit(url).scheme == "https"
        csp = h.get("content-security-policy", "")
        if not csp:
            out.append(_f("Missing Content-Security-Policy header", "security_headers", url, "medium", 0.95,
                          f"Response from {redact_url(url)} has no Content-Security-Policy header.", "Header inspection",
                          "Define a restrictive Content-Security-Policy (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'self').",
                          cwe="CWE-693", impact=3))
        elif re.search(r"unsafe-inline|unsafe-eval|(?:script-src|default-src)[^;]*\s\*", csp):
            out.append(_f("Weak Content-Security-Policy", "security_headers", url, "low", 0.85,
                          f"CSP present but contains permissive directives: {redact_text(csp, 200)}", "Header inspection",
                          "Remove 'unsafe-inline'/'unsafe-eval' and wildcard sources; use nonces or hashes for inline scripts.", cwe="CWE-693", impact=2, strength=0.8))
        if https and "strict-transport-security" not in h:
            out.append(_f("Missing HTTP Strict-Transport-Security (HSTS)", "security_headers", url, "medium", 0.95,
                          "HTTPS response has no Strict-Transport-Security header, so browsers may be downgraded to HTTP.", "Header inspection",
                          "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.", cwe="CWE-319", impact=3))
        elif https:
            m = re.search(r"max-age=(\d+)", h["strict-transport-security"])
            if m and int(m.group(1)) < 15552000:
                out.append(_f("Weak HSTS max-age", "security_headers", url, "low", 0.9,
                              f"HSTS max-age is {m.group(1)} seconds (< 180 days).", "Header inspection",
                              "Use max-age of at least 15552000 (180 days), ideally 31536000.", cwe="CWE-319", impact=2))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            out.append(_f("Missing clickjacking protection", "security_headers", url, "medium", 0.9,
                          "Neither X-Frame-Options nor CSP frame-ancestors is set; the page can be framed by other sites.", "Header inspection",
                          "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) or CSP 'frame-ancestors'.", cwe="CWE-1021", impact=2))
        if h.get("x-content-type-options", "").lower() != "nosniff":
            out.append(_f("Missing X-Content-Type-Options: nosniff", "security_headers", url, "low", 0.95,
                          "X-Content-Type-Options header is absent or not 'nosniff'.", "Header inspection",
                          "Send 'X-Content-Type-Options: nosniff'.", cwe="CWE-693", impact=1))
        if "referrer-policy" not in h:
            out.append(_f("Missing Referrer-Policy header", "security_headers", url, "low", 0.9,
                          "No Referrer-Policy header; full URLs may leak to third parties.", "Header inspection",
                          "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.", cwe="CWE-200", impact=1))
        if "permissions-policy" not in h:
            out.append(_f("Missing Permissions-Policy header", "security_headers", url, "info", 0.8,
                          "No Permissions-Policy header restricting browser features.", "Header inspection",
                          "Send a Permissions-Policy limiting camera, microphone, geolocation, etc.", status=INFORMATIONAL, impact=1, strength=0.6))
        acao = h.get("access-control-allow-origin", "")
        if acao == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
            out.append(_f("Insecure CORS configuration", "security_headers", url, "high", 0.9,
                          "Access-Control-Allow-Origin: * combined with Allow-Credentials: true.", "Header inspection",
                          "Never combine wildcard origins with credentials; reflect only an allow-list of trusted origins.", cwe="CWE-942", impact=4))
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            v = h.get(name, "")
            if v and re.search(r"\d+\.\d+", v):
                out.append(_f(f"Technology/version disclosure via '{name}' header", "information_disclosure", url, "low", 0.9,
                              f"{name}: {redact_text(v, 80)}", "Header inspection",
                              "Remove or genericise version banners (e.g. ServerTokens Prod, server_tokens off, remove X-Powered-By).",
                              cwe="CWE-200", owasp="A05:2021 Security Misconfiguration", impact=1))
        return out


class CookieSecurityCheck(BaseCheck):
    name = "cookie_security"
    category = "cookie_security"
    description = "Secure / HttpOnly / SameSite attributes on Set-Cookie headers"

    def relevant(self, surface):
        n = surface.get("cookies_seen", 0)
        return (n > 0, f"{n} cookie(s) observed" if n else "no cookies were set by crawled pages")

    def run(self, ctx):
        out, seen = [], set()
        for s in ctx.crawl.samples:
            for raw in s.set_cookies:
                name = raw.split("=", 1)[0].strip()
                if name in seen:
                    continue
                seen.add(name)  # attributes only - the cookie VALUE is never stored
                attrs = {a.strip().lower().split("=")[0] for a in raw.split(";")[1:]}
                samesite = next((a.split("=", 1)[1].strip().lower() for a in raw.split(";")[1:] if a.strip().lower().startswith("samesite=")), "")
                sess = bool(re.search(r"sess|sid|auth|token|jwt|login", name, re.I))
                https = urlsplit(s.url).scheme == "https"
                url = s.url
                if https and "secure" not in attrs:
                    out.append(_f(f"Cookie '{name}' missing Secure flag", "cookie_security", url, "medium" if sess else "low", 0.95,
                                  f"Set-Cookie for '{name}' on an HTTPS page lacks the Secure attribute (attributes: {sorted(attrs) or 'none'}).",
                                  "Set-Cookie inspection", "Add the Secure attribute so the cookie is never sent over plain HTTP.",
                                  cwe="CWE-614", owasp="A02:2021 Cryptographic Failures", asset="cookie", impact=3 if sess else 2))
                if "httponly" not in attrs:
                    out.append(_f(f"Cookie '{name}' missing HttpOnly flag", "cookie_security", url, "medium" if sess else "low", 0.95,
                                  f"Set-Cookie for '{name}' lacks HttpOnly, so JavaScript (and therefore XSS) can read it.", "Set-Cookie inspection",
                                  "Add HttpOnly to cookies that JavaScript does not need.", cwe="CWE-1004", asset="cookie", impact=3 if sess else 2))
                if not samesite:
                    out.append(_f(f"Cookie '{name}' missing SameSite attribute", "cookie_security", url, "low", 0.9,
                                  f"Set-Cookie for '{name}' has no SameSite attribute (CSRF defence in depth).", "Set-Cookie inspection",
                                  "Set SameSite=Lax (or Strict) unless cross-site use is required.", cwe="CWE-1275", asset="cookie", impact=1))
        return out


class TransportSecurityCheck(BaseCheck):
    name = "transport_security"
    category = "insecure_transport"
    description = "Plain-HTTP exposure, missing HTTPS redirect, mixed content"

    def run(self, ctx):
        out = []
        parts = urlsplit(ctx.base_url)
        if parts.scheme == "http":
            https_url = urlunsplit(("https", parts.hostname or "", "/", "", ""))
            try:
                r = ctx.client.get(https_url)
                ok = r.status < 500
            except (OutOfScope, RequestBlocked, Exception):
                ok = False
            if not ok:
                out.append(_f("Site is served over unencrypted HTTP only", "insecure_transport", ctx.base_url, "medium", 0.85,
                              "The target is reachable via http:// and an HTTPS connection to the same host could not be established "
                              "(or failed certificate validation). Traffic, including credentials, can be intercepted.", "Connection test",
                              "Deploy a valid TLS certificate (e.g. Let's Encrypt) and redirect all HTTP traffic to HTTPS.",
                              cwe="CWE-319", owasp="A02:2021 Cryptographic Failures", impact=3, asset="page"))
            else:
                first = ctx.crawl.samples[0] if ctx.crawl.samples else None
                if first and urlsplit(first.url).scheme == "http":
                    out.append(_f("HTTP does not redirect to HTTPS", "insecure_transport", ctx.base_url, "low", 0.85,
                                  "HTTPS is available but the http:// URL was served without redirecting to https://.", "Connection test",
                                  "Redirect all HTTP requests to HTTPS (301) and enable HSTS.", cwe="CWE-319", owasp="A02:2021 Cryptographic Failures", impact=2, asset="page"))
        for s in ctx.crawl.samples:
            if urlsplit(s.url).scheme != "https" or "html" not in s.content_type:
                continue
            soup = BeautifulSoup(s.text, "html.parser")
            active = [t.get("src") for t in soup.find_all(["script", "iframe"]) if (t.get("src") or "").lower().startswith("http://")]
            active += [t.get("href") for t in soup.find_all("link", rel=True) if (t.get("href") or "").lower().startswith("http://") and "stylesheet" in " ".join(t.get("rel"))]
            if active:
                out.append(_f("Mixed content: insecure active resources on HTTPS page", "insecure_transport", s.url, "medium", 0.9,
                              f"HTTPS page loads scripts/frames/styles over HTTP: {', '.join(redact_url(a) for a in active[:3])}", "HTML inspection",
                              "Load every sub-resource over HTTPS.", cwe="CWE-311", owasp="A02:2021 Cryptographic Failures", impact=3, asset="page"))
                break
        return out


LISTING_RE = re.compile(r"<title>\s*index of /|<h1>\s*index of /|directory listing for /|\[to parent directory\]|<a href=\"\?C=N;O=D\">", re.I)


class DirectoryListingCheck(BaseCheck):
    name = "directory_listing"
    category = "directory_listing"
    description = "Auto-generated directory index pages"

    def run(self, ctx):
        out, tested = [], set()
        for s in ctx.crawl.samples:  # already-fetched pages
            if LISTING_RE.search(s.text):
                tested.add(s.url)
                out.append(self._finding(s.url))
        parents = []
        for a in ctx.crawl.assets:
            if a["asset_type"] in ("page", "endpoint"):
                path = urlsplit(a["url"]).path
                segs = [x for x in path.split("/") if x]
                if len(segs) >= 2:
                    parent = urlsplit(a["url"])._replace(path="/" + "/".join(segs[:-1]) + "/", query="", fragment="").geturl()
                    if parent not in tested and parent not in parents:
                        parents.append(parent)
        for p in parents[:8]:  # a handful of single GETs on parent directories of discovered files
            try:
                r = ctx.client.get(p)
            except (OutOfScope, RequestBlocked):
                continue
            if r.status == 200 and LISTING_RE.search(r.text):
                out.append(self._finding(p))
        return out

    def _finding(self, url):
        return _f("Directory listing enabled", "directory_listing", url, "medium", 0.9,
                  f"{redact_url(url)} returns an auto-generated directory index (page title / markup typical of Apache, nginx or IIS listings).",
                  "Response pattern match", "Disable directory indexing (Apache: Options -Indexes; nginx: autoindex off) and keep non-public files out of the web root.",
                  cwe="CWE-548", owasp="A05:2021 Security Misconfiguration", impact=3, asset="static")


ERROR_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python stack trace"),
    (re.compile(r"\bat [\w.$]+\([\w]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"Server Error in '/' Application|Stack Trace:\s*\n?\s*\[?\w*Exception"), "ASP.NET error page"),
    (re.compile(r"(Fatal error|Warning|Notice): .{0,120} in /[\w/.-]+\.php on line \d+"), "PHP error with file path"),
    (re.compile(r"<b>Parse error</b>|Whoops, looks like something went wrong"), "Framework debug page"),
]
SECRETISH_COMMENT = re.compile(r"(password|passwd|api[_-]?key|secret|token|todo|fixme|debug|credentials?)\s*[:=]", re.I)
SENSITIVE_PATHS = [
    ("/.git/HEAD", re.compile(r"^ref: refs/heads/"), "Exposed Git repository metadata", "high"),
    ("/.env", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+"), "Exposed environment file (.env)", "critical"),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version \d"), "phpinfo() page exposed", "medium"),
    ("/server-status", re.compile(r"Apache Server Status for"), "Apache server-status exposed", "medium"),
]


class InformationDisclosureCheck(BaseCheck):
    name = "information_disclosure"
    category = "information_disclosure"
    description = "Stack traces, revealing comments, and well-known sensitive files"

    def run(self, ctx):
        out, seen = [], set()
        for s in ctx.crawl.samples:
            for pat, label in ERROR_PATTERNS:
                if pat.search(s.text) and (label, s.url) not in seen:
                    seen.add((label, s.url))
                    out.append(_f(f"Verbose error / {label} disclosed", "information_disclosure", s.url, "medium", 0.8,
                                  f"Page contains text matching a {label} signature (content redacted in this report).", "Response pattern match",
                                  "Disable debug mode and show generic error pages; log details server-side only.", cwe="CWE-209",
                                  owasp="A05:2021 Security Misconfiguration", impact=2, asset="page", strength=0.7))
            if "html" in s.content_type:
                for c in BeautifulSoup(s.text, "html.parser").find_all(string=lambda t: isinstance(t, Comment)):
                    if SECRETISH_COMMENT.search(c):
                        out.append(_f("HTML comment may reveal sensitive information", "information_disclosure", s.url, "low", 0.4,
                                      f"A developer comment contains a keyword typical of leaked credentials/debug notes: '{redact_text(str(c).strip(), 80)}'",
                                      "HTML comment inspection", "Strip comments from production HTML and never store credentials in client-side code.",
                                      status=POTENTIAL, cwe="CWE-615", impact=2, asset="page", strength=0.3))
                        break
        parts = urlsplit(ctx.base_url)
        for path, pat, title, sev in SENSITIVE_PATHS:  # exactly 4 single GETs, pattern-validated to avoid false positives
            url = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
            try:
                r = ctx.client.get(url)
            except (OutOfScope, RequestBlocked):
                continue
            if r.status == 200 and "html" not in r.content_type.replace("text/html", "") and pat.search(r.text[:2000]) or \
               (r.status == 200 and path == "/phpinfo.php" and pat.search(r.text[:5000])) or \
               (r.status == 200 and path == "/server-status" and pat.search(r.text[:5000])):
                out.append(_f(title, "sensitive_file_exposure", url, sev, 0.9,
                              f"GET {redact_url(url)} returned HTTP 200 with content matching the expected signature. File contents were NOT stored.",
                              "Well-known path probe + content signature", "Block access to dotfiles and diagnostic endpoints at the web server; rotate any exposed secrets.",
                              cwe="CWE-538", owasp="A05:2021 Security Misconfiguration", impact=5 if sev == "critical" else 4, asset="static", strength=0.9))
        return out
