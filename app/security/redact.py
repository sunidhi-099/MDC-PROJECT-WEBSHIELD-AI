"""Redaction helpers: keep secrets out of evidence, logs and reports."""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_KEYS = re.compile(
    r"(pass(word)?|pwd|secret|token|api[_-]?key|auth|session|sid|jwt|bearer|csrf|cookie|credential)", re.I
)
_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1\2 [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)((?:pass(?:word)?|pwd|secret|token|api[_-]?key|session(?:id)?)\s*[=:]\s*)[^\s&;\"'<>]+"), r"\1[REDACTED]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED-AWS-KEY]"),
]


def redact_text(text: str, limit: int = 1500) -> str:
    if not text:
        return ""
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text[:limit] + ("…[truncated]" if len(text) > limit else "")


def redact_url(url: str) -> str:
    """Mask values of sensitive-looking query parameters; drop fragments/userinfo."""
    try:
        p = urlsplit(url)
        q = [(k, "[REDACTED]" if SENSITIVE_KEYS.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
        host = p.hostname or ""
        if p.port:
            host += f":{p.port}"
        return urlunsplit((p.scheme, host, p.path, urlencode(q, safe="[]"), ""))
    except ValueError:
        return "[INVALID-URL]"
