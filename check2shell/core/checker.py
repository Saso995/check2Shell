"""Base class for all checkers.

Contract: a checker observes, it does not modify and does not exploit. It must
limit itself to requests a legitimate user could make (banners, version strings,
harmless differential responses). Any payload that achieves execution, writes or
exfiltration does not belong in this framework.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from .result import CheckResult, OpenItem, Severity, Status


@dataclass
class Option:
    """A configurable checker option (Metasploit style)."""

    name: str
    description: str
    default: Any = None
    required: bool = False

    def __post_init__(self) -> None:
        self.name = self.name.upper()


class BaseChecker(ABC):
    # --- metadata, overridden by subclasses -------------------------------
    name: str = ""                     # unique id, e.g. "web/apache_path_traversal"
    description: str = ""
    severity: Severity = Severity.INFO
    references: list[str] = []          # CVEs, advisories, etc.
    authors: list[str] = []
    options: list[Option] = []          # in addition to the common ones

    #: options present in every checker
    COMMON_OPTIONS: list[Option] = [
        Option("TARGET", "Host, URL or IP to check", required=True),
        Option("TIMEOUT", "Network timeout in seconds", default=10.0),
        Option(
            "TRUST_SELF_REPORTED",
            "Treat a target's own claim of being patched as conclusive "
            "(default: no -- report it for review instead)",
            default=False,
        ),
    ]

    def __init__(self) -> None:
        self._values: dict[str, Any] = {}
        for opt in self.all_options():
            self._values[opt.name] = opt.default

    # --- option handling --------------------------------------------------
    @classmethod
    def all_options(cls) -> list[Option]:
        return [*cls.COMMON_OPTIONS, *cls.options]

    def set_option(self, key: str, value: Any) -> None:
        key = key.upper()
        if key not in self._values:
            raise KeyError(f"unknown option: {key}")
        self._values[key] = self._coerce(key, value)

    def _coerce(self, key: str, value: Any) -> Any:
        """Align the value's type with that of the option's default."""
        default = next(o.default for o in self.all_options() if o.name == key)
        if default is None or not isinstance(value, str):
            return value
        if isinstance(default, bool):
            return value.strip().lower() in ("1", "true", "yes", "on")
        for caster in (int, float):
            if isinstance(default, caster):
                return caster(value)
        return value

    def get(self, key: str, fallback: Any = None) -> Any:
        return self._values.get(key.upper(), fallback)

    @property
    def values(self) -> dict[str, Any]:
        return dict(self._values)

    def missing_options(self) -> list[str]:
        return [
            o.name
            for o in self.all_options()
            if o.required and self._values.get(o.name) in (None, "")
        ]

    # --- execution --------------------------------------------------------
    @abstractmethod
    def check(self) -> CheckResult:
        """Run the check. Must never exploit the vulnerability."""

    def run(self) -> CheckResult:
        """Wrapper that validates options and catches exceptions."""
        missing = self.missing_options()
        if missing:
            return self.result(
                Status.SKIPPED,
                message=f"missing required options: {', '.join(missing)}",
            )
        try:
            return self.check()
        except Exception as exc:  # one checker must not bring down the run
            return self.result(Status.ERROR, message=f"{type(exc).__name__}: {exc}")

    # --- helpers for building results -------------------------------------
    def result(
        self,
        status: Status,
        *,
        message: str = "",
        evidence: list[str] | None = None,
        to_verify: list[OpenItem | tuple[str, str] | str] | None = None,
        details: dict[str, Any] | None = None,
        severity: Severity | None = None,
    ) -> CheckResult:
        if severity is None:
            # Only a positive verdict carries the checker's severity: a network
            # error or a skip is not a finding to be classified.
            positive = status in (Status.VULNERABLE, Status.POTENTIAL)
            severity = self.severity if positive else Severity.INFO
        return CheckResult(
            checker=self.name,
            target=str(self.get("TARGET") or ""),
            status=status,
            severity=severity,
            message=message,
            evidence=evidence or [],
            to_verify=[OpenItem.of(i) for i in (to_verify or []) if i],
            details=details or {},
        )

    def vulnerable(self, message: str, **kw: Any) -> CheckResult:
        return self.result(Status.VULNERABLE, message=message, **kw)

    def potential(self, message: str, **kw: Any) -> CheckResult:
        return self.result(Status.POTENTIAL, message=message, **kw)

    def safe(self, message: str = "no evidence found", **kw: Any) -> CheckResult:
        return self.result(Status.NOT_VULNERABLE, message=message, **kw)

    def skipped(self, message: str, **kw: Any) -> CheckResult:
        return self.result(Status.SKIPPED, message=message, **kw)

    def unconfirmed_fix(
        self,
        message: str,
        *,
        claim: str,
        evidence: list[str] | None = None,
        details: dict[str, Any] | None = None,
    ) -> CheckResult:
        """A target says it is patched, and nothing independent corroborates it.

        This framework deliberately errs toward false positives: a banner, a
        bundled version string or an error-page footer is the target describing
        itself, and all of them can be stale, proxied, spoofed or overridden by
        a distro backport. So a self-reported fix is reported at `low` for
        review rather than closed as `not_vulnerable` -- a reviewer discarding
        a low finding costs a minute, a missed host costs the engagement.

        Set TRUST_SELF_REPORTED=true to take the claim at face value instead.
        """
        details = dict(details or {})
        details["fix_claim"] = claim
        if self.get("TRUST_SELF_REPORTED"):
            # Marked as accepted rather than uncorroborated, so a report does
            # not go on suggesting the switch that is already set.
            details["claim_accepted"] = True
            return self.safe(
                message,
                evidence=[*(evidence or []), f"claim taken at face value: {claim}"],
                details=details,
            )
        details["claim_corroborated"] = False
        return self.result(
            Status.POTENTIAL,
            message=f"{message} -- self-reported, not corroborated",
            evidence=evidence,
            to_verify=[
                OpenItem(
                    f"the claim that the target is patched ({claim}): it comes "
                    "from the target itself -- confirm on the host before "
                    "closing this",
                ),
            ],
            details=details,
            severity=Severity.LOW,
        )

    def suspected(
        self,
        message: str,
        *,
        unverifiable: list[OpenItem | tuple[str, str] | str],
        evidence: list[str] | None = None,
        details: dict[str, Any] | None = None,
        severity: Severity | None = None,
    ) -> CheckResult:
        """Outcome for checks based on version fingerprinting.

        A version falling inside the affected range does NOT equal
        exploitability: preconditions that are not observable remotely may be
        missing (a CPU with AVX-512, a code path that decodes untrusted input, a
        distro patch carrying the same version number). These outcomes stay
        `potential` and spell out what is left to verify, so the report never
        promotes a suspicion to a confirmation.
        """
        return self.result(
            Status.POTENTIAL,
            message=message,
            evidence=evidence,
            to_verify=unverifiable,
            details=dict(details or {}),
            severity=severity,
        )
