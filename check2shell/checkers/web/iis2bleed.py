"""IIS2Bleed (CVE-2026-145705) -- IIS with HTTP/2 and ViewState.

Detection: ALPN tells us whether the server negotiates HTTP/2 (without sending
any HTTP/2 traffic), plus IIS headers and the presence of the __VIEWSTATE field.
NO Range request crafted to trigger the out-of-bounds read is ever sent.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import alpn_protocols, base_url, host_port, tech_hints
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity

_VIEWSTATE = re.compile(
    r"name=[\"']__VIEWSTATE[\"']|__VIEWSTATEGENERATOR|__EVENTVALIDATION"
)


class IIS2Bleed(BaseChecker):
    name = "web/iis2bleed"
    description = "IIS with HTTP/2 and ViewState: the IIS2Bleed chain towards RCE"
    severity = Severity.HIGH
    references = ["CVE-2026-145705"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("PORT", "TLS port for the ALPN negotiation", default=443),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
    ]

    def check(self) -> CheckResult:
        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls)
        evidence: list[str] = []
        details: dict[str, object] = {
            "base": base, "tech_headers": tech_hints(page.headers)
        }

        server = page.header("server")
        is_iis = "microsoft-iis" in server.lower()
        if is_iis:
            evidence.append(f"Server header: {server}")
        details["iis"] = is_iis

        # HTTP/2 via ALPN: one TLS negotiation, no HTTP/2 request.
        host, port = host_port(self.get("TARGET"), default_port=int(self.get("PORT")))
        negotiated = alpn_protocols(host, port, timeout=timeout)
        details["alpn"] = negotiated
        http2 = negotiated == "h2"
        if negotiated:
            evidence.append(f"ALPN negotiates: {negotiated}")
        else:
            evidence.append(f"no ALPN negotiation on {host}:{port}")

        # ViewState indicates ASP.NET Web Forms, the second link of the chain.
        viewstate = bool(_VIEWSTATE.search(page.body))
        if viewstate:
            evidence.append("__VIEWSTATE field present in the page")
        details["viewstate"] = viewstate

        if not is_iis:
            return self.safe("the server does not identify as IIS", details=details,
                             evidence=evidence)

        unverifiable = [
            OpenItem(
                "the presence of an 8.3 short name for web.config (the default "
                "on the system volume, but not observable remotely)",
                "dir /x C:\\inetpub\\wwwroot\\web.config",
            ),
            "the HTTP.sys version and its patch level",
            "that the machineKey is static rather than auto-generated per application",
        ]

        # The full chain requires HTTP/2 (or HTTP/3) *and* ViewState.
        if http2 and viewstate:
            return self.suspected(
                "IIS with HTTP/2 and ViewState: both observable links of the "
                "chain are present",
                evidence=evidence, details=details, unverifiable=unverifiable,
            )
        if http2:
            return self.suspected(
                "IIS with HTTP/2 but no ViewState on the analysed page: "
                "information disclosure possible, the chain to RCE is not confirmed",
                evidence=evidence, details=details, severity=Severity.MEDIUM,
                unverifiable=[*unverifiable,
                              "the presence of ViewState on other pages of the app"],
            )
        return self.suspected(
            "IIS detected but HTTP/2 was not negotiated on the analysed port",
            evidence=evidence, details=details, severity=Severity.LOW,
            unverifiable=[*unverifiable, "HTTP/3 support (not probed by this check)"],
        )
