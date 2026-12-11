"""NemesIIS (CVE-2026-142748) -- ASP.NET 4.x on IIS with an unpatched System.Web.

The flaw is in `VBCodeGenerator.GenerateLinePragmaStart` of **System.Web 4.x**:
the pre-normalization virtual path is written into the generated VB file with no
escaping. Two facts drive this checker:

  * What decides *patched or not* is the **System.Web build**, not the CLR
    version. `X-AspNet-Version` almost always returns the CLR (`4.0.30319`),
    which cannot discriminate -- but a detailed ASP.NET error page carries the
    build in its footer:

        Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4465.0

    Fixed builds are 4.8.4813.0, 4.8.9366.0 and 4.7.4152.0 (2026-12-08 updates).

  * What decides whether the traversal *reaches* the compile stage is the
    application's `targetFramework`: legacy path normalization is on only when
    it is `< 4.6.2` or unset. Targeting `>= 4.6.2` turns it off and the chain
    fails with 404 -- so `>= 4.6.2` is a **mitigation**, not an affected range.
    That setting lives in web.config and is not observable remotely.

These are two separate axes and the checker keeps them separate. NO payload that
triggers dynamic compilation is ever sent: no `...` traversal, no WinSxS path,
no U+201D / U+2028 gadgets. Only ordinary GETs.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, parse_version, tech_hints, version_lt
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

#: The vulnerable code path lives in System.Web 4.x. A CLR 2.0 application pool
#: (.NET 2.0/3.5) does not run it: precondition "ASP.NET 4.x enabled" fails.
CLR2 = (2, 0)

#: paths that confirm classic ASP.NET (Web Forms / ASHX handlers)
ASPX_PATHS = ("/default.aspx", "/index.aspx", "/Default.aspx", "/trace.axd")
#: a .aspx that will not exist: when detailed errors are on, the ASP.NET error
#: page it returns carries the version footer. An ordinary GET for a missing
#: page -- nothing is compiled or injected.
PROBE_ASPX = "/check2shell-probe.aspx"

#: the version footer of a detailed ASP.NET error page
_FOOTER_ASPNET = re.compile(r"ASP\.NET\s+Version:\s*([\d.]+)", re.IGNORECASE)
_FOOTER_CLR = re.compile(
    r"Microsoft\s+\.NET\s+Framework\s+Version:\s*([\d.]+)", re.IGNORECASE
)


def _is_system_web_build(version: tuple[int, ...]) -> bool:
    """Tell a System.Web build (4.8.4465.0) from a CLR version (4.0.30319)."""
    return (
        len(version) >= 3
        and version[:2] in {(4, 8), (4, 7), (4, 6), (4, 5)}
        and version[2] >= 1000
    )


def _series(version: tuple[int, ...]) -> tuple[int, int, int]:
    return version[0], version[1], version[2] // 1000


class NemesIIS(BaseChecker):
    name = "web/nemesiis"
    description = "ASP.NET 4.x on IIS with an unpatched System.Web build (NemesIIS)"
    severity = Severity.CRITICAL
    references = [
        "CVE-2026-142748",
        "fixed in System.Web 4.8.4813.0 / 4.8.9366.0 / 4.7.4152.0 (2026-12-08)",
    ]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("PROBE_ASPX", "Try the well-known .aspx paths", default=True),
    ]

    #: preconditions that cannot be observed from outside, in the order the
    #: upstream advisory lists them
    UNVERIFIABLE = [
        OpenItem(
            "the application's targetFramework: the traversal only reaches the "
            "compile stage when it is < 4.6.2 or unset; >= 4.6.2 mitigates "
            "(web.config, not remotely observable)",
            "findstr /I \"targetFramework compilation\" "
            "C:\\inetpub\\wwwroot\\web.config",
        ),
        OpenItem(
            "whether <compilation debug=\"true\"/> is set: it does not protect "
            "the host, but it turns the execution into an HTTP 500 "
            "compilation error",
            "findstr /I \"debug=\" C:\\inetpub\\wwwroot\\web.config",
        ),
        "that *classic* ASP.NET 4.x is enabled (not just ASP.NET Core behind "
        "the IIS reverse proxy)",
    ]

    def check(self) -> CheckResult:
        # The 2026-12-08 updates ship one fix per servicing branch, so the
        # comparison is per series: 4.8.4465.0 belongs to 4.8.4xxx and must be
        # compared with 4.8.4813.0, never with 4.8.9366.0.
        fixed_table = table(self.name, "fixed_system_web")
        fixed_builds = fixed_table.branch_map()
        caveat = fixed_table.caveat()

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls)
        evidence: list[str] = []
        details: dict[str, object] = {
            "base": base, "tech_headers": tech_hints(page.headers)
        }
        bodies = [(self.get("PATH"), page.body)]

        server = page.header("server")
        is_iis = "microsoft-iis" in server.lower()
        if is_iis:
            evidence.append(f"Server header: {server}")
        details["iis"] = is_iis

        header_version = page.header("x-aspnet-version")
        powered = page.header("x-powered-by")
        aspnet = bool(header_version) or "asp.net" in powered.lower()
        if header_version:
            evidence.append(f"X-AspNet-Version header: {header_version}")
        elif aspnet:
            evidence.append(f"X-Powered-By header: {powered}")
        if mvc := page.header("x-aspnetmvc-version"):
            evidence.append(f"X-AspNetMvc-Version header: {mvc}")

        # .aspx paths: these confirm the classic pipeline, not just "it's Windows".
        aspx: list[str] = []
        if self.get("PROBE_ASPX"):
            for path in (*ASPX_PATHS, PROBE_ASPX):
                resp = get(base + path, timeout=timeout, verify_tls=tls)
                bodies.append((path, resp.body))
                if path is not PROBE_ASPX and resp.status in (200, 302, 401, 403, 500):
                    aspx.append(f"{path} ({resp.status})")
                # The ASP.NET error page is recognizable even on a 404.
                if "ASP.NET" in resp.body or "aspxerrorpath" in resp.body:
                    aspnet = True
                    if not any("ASP.NET error page" in e for e in evidence):
                        evidence.append(f"ASP.NET error page on {path}")
        if aspx:
            evidence.append(f".aspx handlers reachable: {', '.join(aspx)}")
        details["aspx"] = aspx
        details["aspnet"] = aspnet

        if not is_iis and not aspnet:
            return self.safe("no sign of IIS or ASP.NET", details=details)

        # --- axis 1: the System.Web build -------------------------------------
        unjudged_build: str | None = None
        build, origin = self._system_web_build(header_version, bodies)
        if build is not None:
            dotted = ".".join(map(str, build))
            details["system_web_build"] = dotted
            details["build_source"] = origin
            evidence.append(f"System.Web build {dotted} (from {origin})")

            fixed = fixed_builds.get(_series(build))
            if fixed is None:
                series = ".".join(map(str, _series(build)))
                evidence.append(
                    f"servicing branch {series}xxx is not in the fixed-build "
                    "table: cannot judge the patch level"
                )
                details["build_assessment"] = "unknown servicing branch"
                unjudged_build = dotted
            else:
                fix_str = ".".join(map(str, fixed))
                if version_lt(build, fixed):
                    details["build_assessment"] = f"{dotted} < {fix_str}, unpatched"
                    return self.suspected(
                        f"System.Web {dotted} predates the fix ({fix_str}): the "
                        "December 2026 update is not installed",
                        evidence=[*evidence, f"{dotted} < {fix_str}"],
                        details=details,
                        unverifiable=[*([caveat] if caveat else []),
                                      *self.UNVERIFIABLE],
                    )
                details["build_assessment"] = f"{dotted} >= {fix_str}, patched"
                return self.unconfirmed_fix(
                    f"System.Web {dotted} >= {fix_str}",
                    claim=f"error-page footer reports build {dotted}, at or "
                          f"above the fixed {fix_str}",
                    evidence=[*evidence, f"{dotted} >= {fix_str}"],
                    details=details,
                )

        # --- axis 2: is ASP.NET 4.x even in play? -----------------------------
        clr = self._clr_version(header_version, bodies)
        if clr is not None:
            details["clr_version"] = ".".join(map(str, clr))
            if clr[:2] == CLR2:
                # The flaw is in System.Web 4.x; a CLR 2.0 pool does not run it.
                return self.safe(
                    f"CLR {details['clr_version']}: this endpoint runs ASP.NET "
                    "2.0/3.5, which does not carry the vulnerable System.Web 4.x "
                    "code path",
                    evidence=[*evidence,
                              "other applications on the same server may still "
                              "run 4.x: check them separately"],
                    details=details,
                )
            elif unjudged_build is None:
                # Only worth saying when the build itself could not be read.
                evidence.append(
                    f"CLR {details['clr_version']}: covers the whole 4.x branch, "
                    "the System.Web build cannot be derived from it"
                )

        if unjudged_build is not None:
            first = (
                f"whether System.Web {unjudged_build} carries the fix: its "
                "servicing branch is not in the table "
                "(4.8.4813.0 / 4.8.9366.0 / 4.7.4152.0) -- check the advisory "
                "for that branch"
            )
        else:
            first = (
                "the System.Web build: not exposed here (X-AspNet-Version "
                "carries the CLR). Read 'ASP.NET Version' from a detailed "
                "error page to compare with "
                "4.8.4813.0 / 4.8.9366.0 / 4.7.4152.0"
            )
        unverifiable = [first, *([caveat] if caveat else []), *self.UNVERIFIABLE]

        if aspnet and is_iis:
            return self.suspected(
                "ASP.NET on IIS: the dynamic compilation surface is present, "
                "patch level unknown",
                evidence=evidence, details=details, unverifiable=unverifiable,
            )
        return self.suspected(
            "IIS detected but classic ASP.NET not confirmed",
            evidence=evidence, details=details, severity=Severity.LOW,
            unverifiable=unverifiable,
        )

    # --- helpers ----------------------------------------------------------
    def _system_web_build(
        self, header_version: str, bodies: list[tuple[str, str]]
    ) -> tuple[tuple[int, ...] | None, str]:
        """The System.Web build, from an error-page footer or from the header.

        The footer is authoritative; the header is only used when it carries
        something that is clearly a build rather than the CLR version.
        """
        for path, body in bodies:
            if match := _FOOTER_ASPNET.search(body):
                parsed = parse_version(match.group(1))
                if parsed and _is_system_web_build(parsed):
                    return parsed, f"error-page footer on {path}"
        if header_version:
            parsed = parse_version(header_version)
            if parsed and _is_system_web_build(parsed):
                return parsed, "X-AspNet-Version header"
        return None, ""

    def _clr_version(
        self, header_version: str, bodies: list[tuple[str, str]]
    ) -> tuple[int, ...] | None:
        for _, body in bodies:
            if match := _FOOTER_CLR.search(body):
                if parsed := parse_version(match.group(1)):
                    return parsed
        if header_version:
            if parsed := parse_version(header_version):
                if not _is_system_web_build(parsed):
                    return parsed
        return None
