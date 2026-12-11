"""Rendering of results: a table for the terminal, JSON for the report."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .result import CheckResult, Severity, Status

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

#: Colours for the two kinds of line under a finding. The distinction they carry
#: is the one that matters when reading a report: an `evidence` line is
#: something the tool observed and you can re-check, a `to check` line is a
#: condition the verdict rests on that nobody has confirmed. Green for settled,
#: yellow for open -- and the labels differ too, so --no-color loses nothing.
EVIDENCE_COLOR = "\033[32m"       # green: observed
TO_VERIFY_COLOR = "\033[33m"      # yellow: still open
COMMAND_COLOR = "\033[36m"        # cyan: a line you can paste
SEVERITY_COLOR = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}

#: line prefixes, kept ASCII so a piped log stays readable everywhere
EVIDENCE_MARK = "+"
TO_VERIFY_MARK = "?"
_STATUS_COLOR = {
    Status.VULNERABLE: "\033[1;31m",
    Status.POTENTIAL: "\033[1;33m",
    Status.NOT_VULNERABLE: "\033[1;32m",
    Status.ERROR: "\033[1;35m",
    Status.SKIPPED: "\033[1;90m",
}
_MARK = {
    Status.VULNERABLE: "[+]",
    Status.POTENTIAL: "[?]",
    Status.NOT_VULNERABLE: "[-]",
    Status.ERROR: "[!]",
    Status.SKIPPED: "[*]",
}
SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def colorize(text: str, status: Status, enabled: bool = True) -> str:
    if not enabled:
        return text
    return f"{_STATUS_COLOR.get(status, '')}{text}{RESET}"


def format_result(
    res: CheckResult,
    *,
    color: bool = True,
    verbose: bool = False,
    show_target: bool = False,
) -> str:
    """One finding, with observed facts and open questions kept apart.

    `evidence` lines are what the checker saw. `to check` lines are what the
    verdict still depends on and nobody has confirmed. They are coloured
    differently *and* labelled differently, so the distinction survives
    --no-color and a piped log.
    """
    label = f"{res.target} {res.checker}" if show_target else res.checker
    head = (
        f"{colorize(_MARK[res.status], res.status, color)} "
        f"{label} -> {res.status.value}"
    )
    if res.positive:
        sev = res.severity.value
        if color:
            sev = f"{SEVERITY_COLOR.get(res.severity, '')}{sev}{RESET}"
        head += f" ({sev})"
    if res.message:
        head += f": {res.message}"
    lines = [head]

    if res.evidence and (verbose or res.positive):
        for item in res.evidence:
            tag = f"{EVIDENCE_MARK} evidence:"
            if color:
                tag = f"{EVIDENCE_COLOR}{tag}{RESET}"
            lines.append(f"      {tag} {item}")

    # Always shown on a positive verdict: a finding whose open conditions are
    # hidden reads as more certain than it is.
    if res.to_verify and (verbose or res.positive):
        for item in res.to_verify:
            tag = f"{TO_VERIFY_MARK} to check:"
            if color:
                tag = f"{TO_VERIFY_COLOR}{tag}{RESET}"
            lines.append(f"      {tag} {item.text}")
            if item.command:
                # Indented under its condition and marked with a prompt, so it
                # reads as something to paste rather than as more prose.
                cmd = f"$ {item.command}"
                lines.append(f"        {COMMAND_COLOR}{cmd}{RESET}" if color
                             else f"        {cmd}")

    if verbose and res.details:
        for key, value in res.details.items():
            line = f"      {key} = {value}"
            lines.append(f"{DIM}{line}{RESET}" if color else line)
    return "\n".join(lines)


def summary(results: list[CheckResult]) -> str:
    counts: dict[str, int] = {}
    for r in results:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
    parts = [f"{k}={v}" for k, v in sorted(counts.items())]
    noun = "check" if len(results) == 1 else "checks"
    line = f"{len(results)} {noun} run | " + " ".join(parts)
    # How much of the result set is still an open question is worth one number.
    open_items = sum(len(r.to_verify) for r in results if r.positive)
    if open_items:
        noun = "condition" if open_items == 1 else "conditions"
        line += f" | {open_items} {noun} left to check"
        runnable = sum(1 for r in results if r.positive
                       for i in r.to_verify if i.command)
        if runnable:
            line += f" ({runnable} with a command)"
    return line


def to_json(results: list[CheckResult], *, indent: int = 2) -> str:
    """Machine-readable report, ordered by descending severity."""
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    ordered = sorted(
        results,
        key=lambda r: (not r.positive, rank.get(r.severity, 99), r.checker),
    )
    # The correlation token belongs in the deliverable: whoever reads the
    # report needs to know which string to grep for in their own logs.
    from .http import PROBE_HEADER, probe_token

    payload = {
        "tool": "Check2Shell",
        "author": "Salvatore Bova",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "probe_header": {PROBE_HEADER: probe_token()} if probe_token() else None,
        "total": len(results),
        "findings": [r.to_dict() for r in ordered],
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False)


def by_target(results: list[CheckResult], *, color: bool = True) -> str:
    """Per-host summary: useful when the run covers a whole subnet."""
    if not results:
        return "[*] no results"

    grouped: dict[str, list[CheckResult]] = {}
    for res in results:
        grouped.setdefault(res.target, []).append(res)

    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}

    def worst(items: list[CheckResult]) -> CheckResult | None:
        positives = [r for r in items if r.positive]
        if not positives:
            return None
        return min(positives, key=lambda r: rank.get(r.severity, 99))

    width = max(len(t) for t in grouped)
    lines = [f"  {'TARGET'.ljust(width)}  FINDINGS  WORST",
             f"  {'-' * width}  --------  -----"]

    # Hosts with the most severe finding go on top.
    def sort_key(item: tuple[str, list[CheckResult]]) -> tuple[int, str]:
        top = worst(item[1])
        return (rank.get(top.severity, 99) if top else 99, item[0])

    for target, items in sorted(grouped.items(), key=sort_key):
        top = worst(items)
        count = sum(1 for r in items if r.positive)
        if top is None:
            # "clean" may only be said if something was actually checked: a
            # skipped host, or one in error, has no verdict.
            errors = sum(1 for r in items if r.status is Status.ERROR)
            skipped = sum(1 for r in items if r.status is Status.SKIPPED)
            if skipped == len(items):
                note, mark = "not checked", Status.SKIPPED
            elif errors + skipped == len(items):
                note, mark = f"{errors} errors", Status.ERROR
            else:
                note, mark = "clean", Status.NOT_VULNERABLE
                if errors or skipped:
                    note += f" ({errors + skipped} inconclusive)"
            cell = colorize(note, mark, color)
        else:
            cell = colorize(f"{top.severity.value} ({top.checker})", top.status, color)
        lines.append(f"  {target.ljust(width)}  {str(count).center(8)}  {cell}")
    return "\n".join(lines) + "\n"


#: thresholds accepted by --fail-on, loosest first
FAIL_LEVELS = ("none", "low", "medium", "high", "critical", "vulnerable")


def should_fail(results: list[CheckResult], threshold: str) -> bool:
    """Whether a run should exit non-zero under the given --fail-on threshold.

    "vulnerable" means only a confirmed finding counts. Any severity name means
    a positive finding at that severity or above -- which, under this tool's
    bias toward false positives, is how a `potential` can still fail a build.
    """
    if threshold == "none":
        return False
    if threshold == "vulnerable":
        return any(r.status is Status.VULNERABLE for r in results)
    rank = {s.value: i for i, s in enumerate(SEVERITY_ORDER)}  # critical = 0
    limit = rank.get(threshold)
    if limit is None:
        raise ValueError(f"unknown --fail-on threshold: {threshold}")
    return any(r.positive and rank.get(r.severity.value, 99) <= limit
               for r in results)


def self_reported_note(results: list[CheckResult]) -> str | None:
    """A one-liner naming the switch, when the run produced such a verdict.

    The behaviour is deliberate -- a target's own claim of being patched is not
    evidence -- but it surprises a first-time reader, who then reaches for
    `--help` rather than the README. So the note appears exactly when it is
    relevant and stays quiet otherwise.
    """
    claimed = [r for r in results if r.details.get("claim_corroborated") is False]
    if not claimed:
        return None
    if len(claimed) == 1:
        head = "1 host is reported at 'low' only because it claims to be patched"
        tail = "close it"
    else:
        head = (f"{len(claimed)} hosts are reported at 'low' only because they "
                "claim to be patched")
        tail = "close them"
    return (
        f"[*] {head} and nothing corroborates it.\n"
        "    That is by design: the version came from the target itself. Use "
        f"--trust-self-reported, or 'setg TRUST_SELF_REPORTED true' in the "
        f"console, to {tail} instead."
    )
