"""Normalized results of a check."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    VULNERABLE = "vulnerable"       # positive evidence, nothing exploited
    NOT_VULNERABLE = "not_vulnerable"
    POTENTIAL = "potential"         # weak signal / needs manual verification
    ERROR = "error"                 # network error, target unreachable
    SKIPPED = "skipped"             # preconditions not met


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class CheckResult:
    """Outcome of a single checker against a single target."""

    checker: str
    target: str
    status: Status
    severity: Severity = Severity.INFO
    # What was actually observed: facts, each one checkable in the report.
    evidence: list[str] = field(default_factory=list)
    # What the verdict still rests on and nobody has confirmed. Kept separate
    # from `evidence` because the difference is the whole point: one is what we
    # saw, the other is what someone still has to go and look at.
    to_verify: list[str] = field(default_factory=list)
    message: str = ""
    # Extra structured data: detected versions, headers, endpoints, etc.
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def positive(self) -> bool:
        return self.status in (Status.VULNERABLE, Status.POTENTIAL)

    def to_dict(self) -> dict[str, Any]:
        return {
            "checker": self.checker,
            "target": self.target,
            "status": self.status.value,
            "severity": self.severity.value,
            "message": self.message,
            "evidence": self.evidence,
            "to_verify": self.to_verify,
            "details": self.details,
        }
