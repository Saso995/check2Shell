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
class OpenItem:
    """A condition the verdict rests on, optionally with the command to settle it.

    The command is the point: "confirm on the host" is advice, while a line the
    reader can paste is a next step. It is always a *confirmation* step, never
    the exploit -- where settling a condition would mean exploiting the target,
    the command reads code or configuration instead, and where no safe command
    exists there is none.
    """

    text: str
    command: str | None = None

    @classmethod
    def of(cls, item: "OpenItem | tuple[str, str] | str") -> "OpenItem":
        """Accept a plain string, a (text, command) pair, or an OpenItem."""
        if isinstance(item, OpenItem):
            return item
        if isinstance(item, tuple):
            text, command = item
            return cls(text=text, command=command or None)
        return cls(text=str(item))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"text": self.text}
        if self.command:
            out["command"] = self.command
        return out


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
    to_verify: list[OpenItem] = field(default_factory=list)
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
            "to_verify": [i.to_dict() for i in self.to_verify],
            "details": self.details,
        }
