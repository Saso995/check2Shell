"""Shared fingerprinting primitives used by version-based checkers.

None of these functions provoke the target: they read headers, meta tags and
behaviours that any ordinary client would observe anyway.
"""
from __future__ import annotations

import re
import socket
import ssl
from urllib.parse import urlsplit

#: headers that in practice give away the stack
TECH_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-runtime",
    "via",
)


# --- versions -------------------------------------------------------------
def parse_version(text: str) -> tuple[int, ...] | None:
    """Extract the first dotted numeric version from a string."""
    match = re.search(r"(\d+(?:\.\d+){0,3})", text)
    if not match:
        return None
    return tuple(int(p) for p in match.group(1).split("."))


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    size = max(len(a), len(b))
    return a + (0,) * (size - len(a)), b + (0,) * (size - len(b))


def version_lt(found: tuple[int, ...], bound: tuple[int, ...]) -> bool:
    """found < bound, comparing at equal length."""
    x, y = _pad(found, bound)
    return x < y


def in_affected_branch(
    found: tuple[int, ...], branches: dict[tuple[int, ...], tuple[int, ...]]
) -> tuple[bool, str]:
    """Check `found` against {branch: first fixed version}.

    The branch is the prefix (e.g. (8, 4)); affected if found < the fix for the
    same branch. Returns (affected, explanation) -- the explanation ends up in
    the report.
    """
    for branch, fixed in sorted(branches.items(), reverse=True):
        if found[: len(branch)] == branch:
            dotted = ".".join(map(str, found))
            fix_str = ".".join(map(str, fixed))
            if version_lt(found, fixed):
                return True, f"{dotted} < {fix_str} (branch {'.'.join(map(str, branch))})"
            return False, f"{dotted} >= {fix_str}, fixed branch"
    return False, f"{'.'.join(map(str, found))} is not in an affected branch"


# --- headers and body -----------------------------------------------------
def tech_hints(headers: dict[str, str]) -> dict[str, str]:
    """The subset of headers that speak about the stack."""
    return {k: v for k, v in headers.items() if k in TECH_HEADERS}


def find_meta_generator(body: str) -> str | None:
    """Content of <meta name=generator content=...>, if present."""
    match = re.search(
        r"<meta[^>]+name=[\"']?generator[\"']?[^>]+content=[\"']([^\"']+)",
        body,
        re.IGNORECASE,
    )
    return match.group(1).strip() if match else None


def script_sources(body: str, limit: int = 60) -> list[str]:
    """URLs of the page's <script src=...>, in order of appearance."""
    found = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
    out: list[str] = []
    for src in found:
        if src not in out:
            out.append(src)
        if len(out) >= limit:
            break
    return out


def base_url(target: str, *, default_scheme: str = "https") -> str:
    """Normalize a target into a base URL with no trailing slash."""
    target = target.strip()
    if "://" not in target:
        target = f"{default_scheme}://{target}"
    parts = urlsplit(target)
    netloc = parts.netloc or parts.path
    return f"{parts.scheme}://{netloc}".rstrip("/")


def host_port(target: str, *, default_port: int = 443) -> tuple[str, int]:
    """Host and port of a target, with a per-scheme default."""
    if "://" in target:
        parts = urlsplit(target)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return host, port
    if target.count(":") == 1:
        host, _, raw = target.partition(":")
        if raw.isdigit():
            return host, int(raw)
    return target.strip("[]"), default_port


# --- ALPN -----------------------------------------------------------------
def alpn_protocols(
    host: str, port: int = 443, *, timeout: float = 5.0,
    offer: tuple[str, ...] = ("h2", "http/1.1"),
) -> str | None:
    """Protocol negotiated over ALPN, or None if TLS does not establish.

    This tells us whether the server speaks HTTP/2 without sending any HTTP/2
    traffic at all.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(list(offer))
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.selected_alpn_protocol()
    except (ssl.SSLError, OSError):
        return None
