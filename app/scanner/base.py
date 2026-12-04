"""Shared types for the vulnerability engine."""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

# Verification statuses (kept separate on purpose - see report "Limitations")
CONFIRMED = "confirmed"          # directly observed / differential evidence
POTENTIAL = "potential"          # suspicious but not proven
INFORMATIONAL = "informational"  # worth knowing, not a vulnerability by itself
NOT_VERIFIED = "not_verified"    # could not be validated
FALSE_POSITIVE = "false_positive"  # set by a human reviewer
STATUSES = [CONFIRMED, POTENTIAL, INFORMATIONAL, NOT_VERIFIED, FALSE_POSITIVE]

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    title: str
    category: str
    target_url: str
    severity: str
    confidence: float
    evidence: str
    detection_method: str
    remediation: str
    verification_status: str
    parameter: Optional[str] = None
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    # ML features (supplied by the check that knows the context)
    evidence_strength: float = 0.5   # 0..1 how direct the evidence is
    impact: int = 2                  # 1..5 potential impact if real
    asset_type: str = "page"         # page|form|api|header|cookie|static
    exposure: str = "public"         # public|authenticated
    finding_id: str = field(default_factory=lambda: "WS-" + uuid.uuid4().hex[:8].upper())
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


class BaseCheck:
    """A check inspects the discovered surface and returns findings.

    `relevant()` lets the agent skip checks that cannot apply (e.g. no
    parameters -> no injection checks), which is what 'select checks based on
    the attack surface' means in practice.
    """
    name = "base"
    category = "other"
    description = ""
    active = False  # True if the check sends modified (test) requests

    def relevant(self, surface: dict) -> tuple:
        return True, "always applicable"

    def run(self, ctx) -> list:
        raise NotImplementedError
