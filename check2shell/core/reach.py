"""Reachability pre-check: discard dead hosts quickly.

On a wide subnet most of the time is spent on repeated TCP timeouts, one per
checker. A single probe per host, with a short timeout, lets us skip every
checker for that host at the cost of one connection.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

#: ports probed when the target does not name one
DEFAULT_PROBE_PORTS = (443, 80, 22)
#: the probe must be far more aggressive than the checkers' timeout
DEFAULT_PROBE_TIMEOUT = 2.0


@dataclass
class Reachability:
    target: str
    reachable: bool
    open_port: int | None = None
    detail: str = ""


def split_target(target: str) -> tuple[str, int | None]:
    """Extract host and explicit port from a target (host, host:port or URL)."""
    if "://" in target:
        parts = urlsplit(target)
        host = parts.hostname or ""
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        return host, port

    # host:port, but not a bare IPv6 address (which contains several ':')
    if target.count(":") == 1:
        host, _, raw = target.partition(":")
        if raw.isdigit():
            return host, int(raw)
    return target.strip("[]"), None


def probe(
    target: str,
    *,
    ports: tuple[int, ...] = DEFAULT_PROBE_PORTS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> Reachability:
    """One TCP handshake per host: the first success is enough."""
    host, explicit = split_target(target)
    if not host:
        return Reachability(target, False, detail="could not extract host from target")

    # An explicit port is the only one that matters: it is the one that will be used.
    candidates = (explicit,) if explicit is not None else ports
    errors: list[str] = []
    for port in candidates:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return Reachability(target, True, open_port=port)
        except OSError as exc:
            errors.append(f"{port}: {exc.strerror or exc}")
    return Reachability(target, False, detail="; ".join(errors))


def probe_all(
    targets: list[str],
    *,
    ports: tuple[int, ...] = DEFAULT_PROBE_PORTS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    workers: int = 64,
) -> dict[str, Reachability]:
    """Probe all targets in parallel. Probes are short: the pool can be wide."""
    if not targets:
        return {}
    with ThreadPoolExecutor(
        max_workers=min(workers, len(targets)), thread_name_prefix="c2s-probe"
    ) as pool:
        results = pool.map(
            lambda t: probe(t, ports=ports, timeout=timeout), targets
        )
        return {r.target: r for r in results}


def ports_for(checkers: list[type]) -> tuple[int, ...]:
    """Ports to probe, derived from the checkers' PORT option defaults.

    That way a team adding a checker on 8080 gets the probe on 8080 without
    touching this module.
    """
    found: list[int] = []
    for cls in checkers:
        for opt in cls.all_options():
            if opt.name == "PORT" and isinstance(opt.default, int):
                if opt.default not in found:
                    found.append(opt.default)
    for port in DEFAULT_PROBE_PORTS:
        if port not in found:
            found.append(port)
    return tuple(found)
