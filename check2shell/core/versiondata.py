"""Version thresholds, loaded from data instead of hardcoded in the checkers.

Detection logic is stable -- how to read an error-page footer, which axes a CVE
has. Version boundaries are not: they get corrected, backported and superseded.
Keeping them in `data/versions.json` means a stale threshold is a data fix, not
a code change, and it lets every table carry its own provenance:

    advisory    -- from the vendor advisory or upstream release notes
    empirical   -- derived from observing a vulnerable and a patched instance
    unconfirmed -- plausible, but not verified against any source

That last field is not decoration. A checker surfaces it in its evidence, so a
finding that rests on an unconfirmed number says as much in the report.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

#: shipped alongside the package; override with CHECK2SHELL_VERSIONS
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "versions.json"

CONFIDENCE_LEVELS = ("advisory", "empirical", "unconfirmed")


class VersionDataError(RuntimeError):
    """The version data is missing, malformed, or lacks a requested table."""


@dataclass(frozen=True)
class Table:
    """One threshold table plus where its numbers came from."""

    checker: str
    name: str
    values: Any
    confidence: str
    source: str
    updated: str

    @property
    def trustworthy(self) -> bool:
        return self.confidence == "advisory"

    def caveat(self) -> str | None:
        """A line for the report when the numbers should not be taken as gospel."""
        if self.trustworthy:
            return None
        return (
            f"the {self.name} thresholds are {self.confidence} "
            f"({self.source}) -- verdicts based on them need confirming"
        )

    # --- shape helpers ----------------------------------------------------
    def tuples(self) -> list[tuple[int, ...]]:
        """A list of version tuples."""
        return [tuple(v) for v in self.values]

    def branch_map(self) -> dict[tuple[int, ...], tuple[int, ...]]:
        """{"8.4": [8,4,27]} -> {(8,4): (8,4,27)}, the shape in_affected_branch wants."""
        return {
            tuple(int(p) for p in key.split(".")): tuple(value)
            for key, value in self.values.items()
        }


def _path() -> Path:
    import os

    override = os.environ.get("CHECK2SHELL_VERSIONS")
    return Path(override).expanduser() if override else DEFAULT_PATH


@lru_cache(maxsize=1)
def _document() -> dict[str, Any]:
    path = _path()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VersionDataError(f"cannot read version data at {path}: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise VersionDataError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise VersionDataError(f"{path} must contain a JSON object")
    return doc


def table(checker: str, name: str) -> Table:
    """Fetch one table, failing loudly rather than silently using a default."""
    doc = _document()
    entry = doc.get(checker)
    if entry is None:
        raise VersionDataError(
            f"no version data for checker {checker!r} in {_path()}"
        )
    raw = entry.get(name)
    if raw is None:
        raise VersionDataError(
            f"checker {checker!r} has no table {name!r} (has: "
            f"{', '.join(sorted(entry))})"
        )
    for field in ("values", "confidence", "source", "updated"):
        if field not in raw:
            raise VersionDataError(
                f"{checker}/{name} is missing the {field!r} field"
            )
    if raw["confidence"] not in CONFIDENCE_LEVELS:
        raise VersionDataError(
            f"{checker}/{name} has confidence {raw['confidence']!r}, "
            f"expected one of {', '.join(CONFIDENCE_LEVELS)}"
        )
    return Table(
        checker=checker, name=name, values=raw["values"],
        confidence=raw["confidence"], source=raw["source"], updated=raw["updated"],
    )


def tables_for(checker: str) -> dict[str, Table]:
    doc = _document()
    entry = doc.get(checker) or {}
    return {name: table(checker, name) for name in sorted(entry)}


def inventory() -> list[Table]:
    """Every table, for `--show-versions`."""
    out: list[Table] = []
    for checker in sorted(k for k in _document() if not k.startswith("_")):
        out.extend(tables_for(checker).values())
    return out


def reload() -> None:
    """Drop the cache so an edited file is picked up (used by the console)."""
    _document.cache_clear()
