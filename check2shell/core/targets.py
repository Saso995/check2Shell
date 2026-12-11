"""Expansion of target specifications into a concrete list.

Accepted formats:
  - single host or IP         example.com, 10.0.0.5
  - URL                       https://example.com:8443/app
  - CIDR                      10.0.0.0/28        (usable hosts only)
  - last-octet range          10.0.0.5-20
  - file                      @targets.txt       (one entry per line, # comments)
  - comma-separated list      a.example.com,b.example.com
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

_OCTET_RANGE = re.compile(r"^(?P<prefix>\d{1,3}(?:\.\d{1,3}){2})\.(?P<lo>\d{1,3})-(?P<hi>\d{1,3})$")
#: beyond this threshold we refuse instead of expanding silently
EXPANSION_LIMIT = 4096


class TargetError(ValueError):
    """Target specification that cannot be interpreted."""


def expand(spec: str, *, _depth: int = 0) -> list[str]:
    """Expand a single spec. Order is preserved, duplicates are not."""
    spec = spec.strip()
    if not spec or spec.startswith("#"):
        return []

    if "," in spec:
        return _dedupe(t for part in spec.split(",") for t in expand(part, _depth=_depth))

    if spec.startswith("@"):
        if _depth > 3:
            raise TargetError(f"file inclusion nested too deeply: {spec}")
        return _from_file(spec[1:], depth=_depth + 1)

    # URLs must not be parsed as hosts: they pass through as they are.
    if "://" in spec:
        return [spec]

    if match := _OCTET_RANGE.match(spec):
        return _from_octet_range(match)

    if "/" in spec:
        return _from_cidr(spec)

    return [spec]


def expand_all(specs: list[str]) -> list[str]:
    """Expand several specs, deduplicating the combined result."""
    out: list[str] = []
    for spec in specs:
        out.extend(expand(spec))
    return _dedupe(out)


# --- helpers --------------------------------------------------------------
def _dedupe(items) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _from_file(path: str, *, depth: int) -> list[str]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise TargetError(f"target file does not exist: {p}")
    out: list[str] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.extend(expand(line, _depth=depth))
    return _dedupe(out)


def _from_octet_range(match: re.Match[str]) -> list[str]:
    prefix = match.group("prefix")
    lo, hi = int(match.group("lo")), int(match.group("hi"))
    if lo > hi:
        raise TargetError(f"reversed range: {match.string}")
    if hi > 255:
        raise TargetError(f"octet out of range: {match.string}")
    _guard(hi - lo + 1, match.string)
    return [f"{prefix}.{i}" for i in range(lo, hi + 1)]


def _from_cidr(spec: str) -> list[str]:
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError as exc:
        raise TargetError(f"invalid CIDR: {spec} ({exc})") from exc
    # /32 and /31 have no "usable hosts" in the classic sense: include them.
    hosts = list(net.hosts()) or [net.network_address]
    _guard(len(hosts), spec)
    return [str(h) for h in hosts]


def _guard(count: int, spec: str) -> None:
    if count > EXPANSION_LIMIT:
        raise TargetError(
            f"{spec} expands to {count} targets (limit {EXPANSION_LIMIT}); "
            "narrow the spec or split it across several runs"
        )
