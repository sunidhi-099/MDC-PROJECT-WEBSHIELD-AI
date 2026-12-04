"""Reflected XSS detection with harmless unique markers.

We never send <script> or event-handler payloads. We send a random lower-case
marker and *inert* structural probes, then parse the response HTML exactly like
a browser's parser would (BeautifulSoup) to see whether our probe became a real
DOM element/attribute:

  marker not reflected                      -> nothing to report
  marker reflected, '<' encoded (&lt;)      -> INFORMATIONAL (harmless reflection)
  <wsXXXx> parsed as an element             -> CONFIRMED unencoded HTML injection
  attribute 'wsXXXa' appeared on an element -> CONFIRMED attribute break-out
  marker inside <script> with raw quote     -> POTENTIAL (JS-string context)

'Confirmed' here means *the server lets attacker-controlled markup into the
DOM*, which is the precondition for XSS. We deliberately do not execute
JavaScript, so exploitation in a real browser is not demonstrated.
"""
import secrets

from bs4 import BeautifulSoup

from app.scanner.base import CONFIRMED, INFORMATIONAL, POTENTIAL, BaseCheck, Finding
from app.scanner.context import injection_points, send
from app.security.redact import redact_url
from app.security.safe_http import OutOfScope, RequestBlocked


class XSSCheck(BaseCheck):
    name = "reflected_xss"
    category = "xss"
    description = "Reflected cross-site scripting via inert, unique markers and DOM-parse analysis"
    active = True

    def relevant(self, surface):
        n = surface.get("injection_points", 0)
        return (n > 0, f"{n} input point(s) could reflect user input" if n else "no input points discovered")

    def run(self, ctx):
        findings = []
        for pt in injection_points(ctx):
            m = "wsx" + secrets.token_hex(5)  # lower-case hex: html.parser lower-cases tag/attr names
            where = f"{pt['method']} {redact_url(pt['url'])} parameter '{pt['param']}'"
            try:
                probe = send(ctx, pt, m)
                if m not in probe.text or "html" not in probe.content_type:
                    continue
                tag = send(ctx, pt, f"{m}<{m}x>")
                attr = send(ctx, pt, f'{m}" {m}a=1 x="')
                js = send(ctx, pt, f"{m}'\"")
            except (OutOfScope, RequestBlocked) as exc:
                ctx.log("warning", f"xss probe blocked: {exc}")
                continue
            f = None
            if BeautifulSoup(tag.text, "html.parser").find(f"{m}x") is not None:
                f = self._f(pt, CONFIRMED, "high", 0.85, 0.9, "Unencoded HTML injection",
                            f"{where}: the probe <{m}x> was returned unencoded and the HTML parser created a real element from it "
                            "(attacker-controlled markup reaches the DOM). No script was executed by the scanner.")
            else:
                soup = BeautifulSoup(attr.text, "html.parser")
                el = next((e for e in soup.find_all(True) if f"{m}a" in e.attrs), None)
                if el is not None:
                    f = self._f(pt, CONFIRMED, "high", 0.8, 0.85, "Attribute break-out",
                                f"{where}: a double quote closed the attribute and a new attribute ('{m}a') was added to a <{el.name}> element, "
                                "so event-handler attributes could be injected. No script was executed by the scanner.")
                elif self._in_script_unescaped(js.text, m):
                    f = self._f(pt, POTENTIAL, "medium", 0.55, 0.5, "JavaScript-context reflection",
                                f"{where}: the marker is reflected inside a <script> block followed by a raw quote character, which may allow "
                                "breaking out of a JavaScript string. Manual verification required.")
                elif "&lt;" in tag.text and m in tag.text:
                    f = Finding(
                        title="Input reflected (HTML-encoded)", category="xss", target_url=pt["url"], parameter=pt["param"], severity="info",
                        confidence=0.8, evidence=f"{where}: input is reflected in the page, but '<' is HTML-encoded, so injected markup is "
                        "rendered as text. This is the expected safe behaviour.", detection_method="Marker reflection + DOM parse",
                        remediation="No action needed. Keep contextual output encoding enabled and add a Content-Security-Policy as defence in depth.",
                        verification_status=INFORMATIONAL, cwe="CWE-79", owasp="A03:2021 Injection", evidence_strength=0.3, impact=1, asset_type=pt["asset_type"])
            if f:
                findings.append(f)
        return findings

    @staticmethod
    def _in_script_unescaped(html, marker):
        for s in BeautifulSoup(html, "html.parser").find_all("script"):
            t = s.string or ""
            i = t.find(marker)
            if i >= 0 and t[i + len(marker): i + len(marker) + 1] in ("'", '"'):
                return True
        return False

    def _f(self, pt, status, severity, conf, strength, method, evidence):
        return Finding(
            title="Reflected Cross-Site Scripting (unencoded input)" if status == CONFIRMED else "Possible Reflected XSS",
            category="xss", target_url=pt["url"], parameter=pt["param"], severity=severity, confidence=conf, evidence=evidence,
            detection_method=method, verification_status=status, cwe="CWE-79", owasp="A03:2021 Injection",
            evidence_strength=strength, impact=4, asset_type=pt["asset_type"],
            remediation="Apply context-aware output encoding (HTML body, attribute, JavaScript, URL) to all user-controlled data; use a "
                        "template engine with auto-escaping; validate input; add a restrictive Content-Security-Policy and set HttpOnly on session cookies.")
