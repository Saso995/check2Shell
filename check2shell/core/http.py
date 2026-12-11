"""Minimal HTTP client built on the stdlib, with conservative defaults.

No mandatory external dependency: the checkers stay portable.
"""
from __future__ import annotations

import secrets
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn a redirect into a Response instead of following it.

    Fingerprinting the final hop can mean fingerprinting a different server:
    an origin that advertises a vulnerable banner may redirect to a patched
    front end, and following that silently reports the wrong host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

DEFAULT_UA = "Check2Shell/0.1 (detection-only)"

#: Correlation header carried by every HTTP request of a run.
#:
#: One token per run, not per request: the point is that the people who own the
#: target can grep their access logs for a single string and see exactly which
#: requests were this scan. On an authorized engagement that turns "was that
#: you?" into a one-command answer, and it costs one header.
#:
#: It applies to HTTP checks only. The socket-level checks -- SSH banners, TLS
#: handshakes, ALPN, the reachability probe -- carry no HTTP headers, so those
#: connections cannot be tagged.
PROBE_HEADER = "X-Check2Shell-Probe"
_probe_token: str | None = None
_probe_enabled = True


def new_probe_token() -> str:
    return f"c2s-{secrets.token_hex(4)}"


def set_probe_token(token: str | None) -> None:
    """Pin the run's token, or pass None to stop sending the header."""
    global _probe_token, _probe_enabled
    if token is None:
        _probe_enabled = False
        _probe_token = None
        return
    _probe_enabled = True
    _probe_token = token.strip() or new_probe_token()


def probe_token() -> str | None:
    """The run's token, minted on first use so a library caller gets one too."""
    global _probe_token
    if not _probe_enabled:
        return None
    if _probe_token is None:
        _probe_token = new_probe_token()
    return _probe_token

#: Process-wide HTTP(S) proxy, set once from the CLI or the console. A proxy is
#: a transport concern, not a per-checker one: routing a run through Burp should
#: not require touching 14 checkers, so `get()` picks this up unless a caller
#: passes `proxy=` explicitly.
#:
#: It applies to HTTP checks only. The socket-level checks (SSH banners, TLS
#: handshakes, the reachability probe, ALPN) speak raw TCP and cannot be routed
#: through an HTTP proxy; a SOCKS proxy would need a third-party module, which
#: this framework deliberately does not depend on.
_default_proxy: str | None = None


def set_default_proxy(url: str | None) -> None:
    """Route every subsequent HTTP check through `url` (None clears it)."""
    global _default_proxy
    _default_proxy = url.strip() if url and url.strip() else None


def default_proxy() -> str | None:
    return _default_proxy


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: str
    url: str

    def header(self, name: str, fallback: str = "") -> str:
        return self.headers.get(name.lower(), fallback)


def get(
    url: str,
    *,
    timeout: float = 10.0,
    headers: dict[str, str] | None = None,
    verify_tls: bool = False,
    method: str = "GET",
    max_bytes: int = 512_000,
    follow_redirects: bool = True,
    proxy: str | None = None,
    data: bytes | None = None,
) -> Response:
    """Single HTTP request. HTTP errors come back as a Response, not a raise.

    With follow_redirects=False a 3xx is returned as-is, so the caller sees the
    headers of the host it actually asked for.

    `proxy` overrides the process-wide default; pass "" to bypass it.

    `data` sends a request body. Checkers must keep it inert: a body exists in
    this framework to probe how a server *handles* an encoding, never to carry
    a payload.
    """
    hdrs = {"User-Agent": DEFAULT_UA}
    if token := probe_token():
        hdrs[PROBE_HEADER] = token
    # A caller's headers win, so a checker can still override either of these.
    hdrs.update(headers or {})
    req = urllib.request.Request(url, headers=hdrs, method=method, data=data)

    ctx = ssl.create_default_context()
    if not verify_tls:  # test targets often have self-signed certificates
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    via = _default_proxy if proxy is None else (proxy or None)
    handlers: list[object] = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(_NoRedirect)
    if via:
        handlers.append(urllib.request.ProxyHandler({"http": via, "https": via}))
    else:
        # An empty mapping disables urllib's http_proxy environment pickup, so
        # a run only ever goes through a proxy the operator asked for.
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            return Response(
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=raw.decode("utf-8", errors="replace"),
                url=resp.url,
            )
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_bytes) if exc.fp else b""
        return Response(
            status=exc.code,
            headers={k.lower(): v for k, v in (exc.headers or {}).items()},
            body=raw.decode("utf-8", errors="replace"),
            url=url,
        )
