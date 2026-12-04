"""SQL injection detection - non-destructive, evidence-based.

Method (never extracts data, never uses UNION/stacked/time-based payloads):
  1. baseline request with the original value
  2. append a single quote  ->  look for a *database-specific* error signature
     that was NOT in the baseline
  3. append two quotes (a balanced, harmless string) -> the error should vanish
  4. if the quote variant behaved oddly, a boolean pair (AND '1'='1 / AND '1'='2)

Classification (important for honesty - see docs):
  CONFIRMED  : DB error signature with ' but NOT with '' (differential, error-based)
  POTENTIAL  : DB error signature only (no differential), or a boolean-difference
               without an error, or a 5xx only with the single quote
  nothing    : a generic error page / 500 with *both* variants proves nothing
"""
import re

from app.scanner.base import CONFIRMED, POTENTIAL, BaseCheck, Finding
from app.scanner.context import injection_points, send, similarity
from app.security.redact import redact_text, redact_url
from app.security.safe_http import OutOfScope, RequestBlocked

DB_ERRORS = {
    "MySQL/MariaDB": [r"you have an error in your sql syntax", r"check the manual that corresponds to your (mysql|mariadb)", r"warning: mysqli?_", r"mysql_fetch"],
    "PostgreSQL": [r"pg_query\(\)", r"unterminated quoted string at or near", r"postgresql.{0,30}error", r"pgsql", r"syntax error at or near"],
    "SQLite": [r"sqlite_error", r"sqlite3\.operationalerror", r"sqlite3::", r"unrecognized token", r"near \"[^\"]{0,10}\": syntax error"],
    "Microsoft SQL Server": [r"unclosed quotation mark after the character string", r"microsoft ole db provider for sql server", r"system\.data\.sqlclient\.sqlexception", r"incorrect syntax near"],
    "Oracle": [r"ora-\d{5}", r"quoted string not properly terminated"],
}
_COMPILED = {db: [re.compile(p, re.I) for p in pats] for db, pats in DB_ERRORS.items()}


def find_db_error(text: str):
    """Return (dbms, matched_text) for the first database-specific signature."""
    for db, pats in _COMPILED.items():
        for p in pats:
            m = p.search(text)
            if m:
                return db, m.group(0)[:80]
    return None


class SQLInjectionCheck(BaseCheck):
    name = "sql_injection"
    category = "sql_injection"
    description = "Error-based and differential SQL injection detection with benign probes"
    active = True

    def relevant(self, surface):
        n = surface.get("injection_points", 0)
        return (n > 0, f"{n} injectable parameter(s) discovered" if n else "no query parameters or GET form inputs discovered")

    def run(self, ctx):
        findings = []
        for pt in injection_points(ctx):
            orig = pt["params"].get(pt["param"], "1") or "1"
            try:
                base = send(ctx, pt, orig)
                q1 = send(ctx, pt, orig + "'")
                q2 = send(ctx, pt, orig + "''")
            except (OutOfScope, RequestBlocked) as exc:
                ctx.log("warning", f"sqli probe blocked: {exc}")
                continue
            err1, err2, err0 = find_db_error(q1.text), find_db_error(q2.text), find_db_error(base.text)
            where = f"{pt['method']} {redact_url(pt['url'])} parameter '{pt['param']}'"
            if err1 and not err0 and not err2:
                findings.append(self._finding(
                    pt, CONFIRMED, 0.92, "critical", 0.95,
                    f"{where}: appending a single quote produced a {err1[0]} error message ('{redact_text(err1[1], 80)}'), "
                    f"while the baseline and the balanced two-quote request did not (HTTP {base.status}/{q1.status}/{q2.status}). "
                    "This differential is consistent with unsanitised input reaching a SQL query. No data was extracted.",
                    "Error-based differential (quote vs. balanced quotes)"))
            elif err1 and not err0:
                findings.append(self._finding(
                    pt, POTENTIAL, 0.7, "high", 0.7,
                    f"{where}: a single quote triggered a {err1[0]} error signature ('{redact_text(err1[1], 80)}') absent from the baseline, "
                    "but the balanced two-quote request also showed an error, so the differential could not be completed.",
                    "Error-based (signature only)"))
            else:
                odd = (q1.status >= 500 and base.status < 500) or similarity(base.text, q1.text) < 0.9
                if odd and not (q2.status >= 500) and similarity(base.text, q2.text) > 0.95:
                    bt = send(ctx, pt, orig + "' AND '1'='1")
                    bf = send(ctx, pt, orig + "' AND '1'='2")
                    if similarity(base.text, bt.text) > 0.97 and similarity(base.text, bf.text) < 0.9:
                        findings.append(self._finding(
                            pt, POTENTIAL, 0.5, "high", 0.5,
                            f"{where}: a single quote changed the response, the balanced quotes did not, and a true condition "
                            f"(AND '1'='1) matched the baseline while a false condition (AND '1'='2') differed. "
                            "Boolean behaviour is suggestive but not conclusive; manual verification is required.",
                            "Boolean differential"))
                    elif q1.status >= 500:
                        findings.append(self._finding(
                            pt, POTENTIAL, 0.35, "medium", 0.3,
                            f"{where}: a single quote caused HTTP {q1.status} while a balanced quote returned HTTP {q2.status}. "
                            "No database-specific error text was visible, so this may be generic input-handling failure rather than SQL injection.",
                            "Status differential (generic error only)"))
        return findings

    def _finding(self, pt, status, conf, severity, strength, evidence, method):
        return Finding(
            title="SQL Injection" if status == CONFIRMED else "Possible SQL Injection",
            category="sql_injection", target_url=pt["url"], parameter=pt["param"], severity=severity,
            confidence=conf, evidence=evidence, detection_method=method, verification_status=status,
            cwe="CWE-89", owasp="A03:2021 Injection", evidence_strength=strength, impact=5, asset_type=pt["asset_type"],
            remediation="Use parameterised queries / prepared statements or an ORM for every database access; never build SQL by string "
                        "concatenation. Validate input types server-side, apply least-privilege database accounts, and hide database error "
                        "messages from users.")

