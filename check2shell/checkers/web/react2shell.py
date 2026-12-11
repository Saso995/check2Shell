"""React2Shell (CVE-2025-55182) -- React Server Components fingerprint.

Detection works on two levels. First the surface: RSC usage (Next.js App Router
or the react-server-dom-* packages) from headers, the /_next/ endpoints and
markup markers. Then the actual build, which is what tells a patched instance
from a vulnerable one -- the Next.js runtime emits both numbers into the client
bundles:

    window.next={version:"15.4.0",appDir:!0}
    reconcilerVersion:"19.2.0-canary-197d6a04-20250424"

`appDir:!0` confirms the App Router rather than inferring it, and the pinned
React canary build stands in for the react-server-dom-* version, which is itself
not observable remotely. So a fixed deployment comes back `not_vulnerable`
instead of an eternal suspicion.

The **Next.js version decides the verdict**, compared per branch against the
patched releases (15.0.5 / 15.1.9 / 15.2.6 / 15.3.6 / 15.4.8 / 15.5.7 / 16.0.7).

The pinned React canary build is reported as evidence but is deliberately NOT
used for the verdict: the advisory is dated 2025-12-03, yet a patched Next.js
15.4.8 pins a canary built 2025-07-10. A canary date therefore cannot separate
patched from unpatched, and an earlier version of this checker that leaned on it
was reading a coincidence.

NO deserialization payload is ever sent. The bundles are fetched the way a
browser fetches them.
"""
from __future__ import annotations

import re

from dataclasses import dataclass

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import (
    base_url,
    parse_version,
    script_sources,
    tech_hints,
    version_lt,
)
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table


# --- version thresholds ---------------------------------------------------
# Next.js pins an exact React canary build, and both numbers are emitted into
# the client bundles, so the deployed build CAN be read remotely -- the
# react-server-dom-* package version cannot, but the React build it was pinned
# with stands in for it.
#
# CONFIRM THESE AGAINST THE ADVISORY before relying on them. The two anchors
# below are empirical, observed on a vulnerable and a patched instance of the
# same app; the true first-fixed build sits somewhere between them, so anything
# inside that band is reported as an explicit uncertainty band rather than
# guessed either way.
# The numbers themselves live in data/versions.json, each carrying its own
# provenance; see core/versiondata.py.

#: endpoints that confirm Next.js without touching the Server Functions
NEXT_PATHS = ("/_next/static/", "/_next/image", "/_next/webpack-hmr")

#: RSC markers in the markup or in the bundle
RSC_MARKERS = (
    "self.__next_f",            # RSC stream inlined by the Next.js App Router
    "__RSC_MANIFEST",
    "react-server-dom-webpack",
    "react-server-dom-turbopack",
    "react-server-dom-parcel",
    "createServerReference",
    "$ACTION_ID_",              # Server Action reference in the bundle
)

#: `window.next={version:"15.4.0",appDir:!0}` -- emitted by the Next.js runtime
_NEXT_RUNTIME = re.compile(
    r"window\.next\s*=\s*\{[^}]{0,200}?version\s*:\s*[\"']([0-9][^\"']{0,24})[\"']"
    r"([^}]{0,200})",
)
#: `appDir:!0` inside that same object confirms the App Router (i.e. RSC)
_APPDIR = re.compile(r"appDir\s*:\s*!0")
#: `reconcilerVersion:"19.2.0-canary-<hash>-<date>"` and the sibling `version:`
#: assignments in the react-dom bundle
_REACT_BUILD = re.compile(
    r"[\"'](1[89]\.\d+\.\d+(?:-(?:canary|experimental|beta|rc)[-.][0-9a-f]+-(\d{8}))?)[\"']"
)


@dataclass
class BuildInfo:
    """What could be read out of the client bundles."""

    next_version: str | None = None
    app_dir: bool = False
    react_build: str | None = None
    react_date: int | None = None
    source: str = ""


class React2Shell(BaseChecker):
    name = "web/react2shell"
    description = "React Server Components / Next.js App Router exposed (React2Shell)"
    severity = Severity.CRITICAL
    references = [
        "CVE-2025-55182",
        # Rejected as a duplicate of 55182, but it is the identifier much of
        # the reporting used, so `search 66478` has to find this checker.
        "CVE-2025-66478 (duplicate of CVE-2025-55182)",
        "react-server-dom-webpack/parcel/turbopack 19.0.0, 19.1.0, 19.1.1, 19.2.0",
    ]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("BUNDLE_SCAN", "Download the JS bundles to look for RSC markers",
               default=True),
        Option("MAX_BUNDLES", "How many bundles to analyse at most", default=8),
    ]

    def check(self) -> CheckResult:
        next_table = table(self.name, "next_fixed")
        self._next_fixed = next_table.branch_map()
        self._newest_branch = max(self._next_fixed)
        self._affected_pkgs = table(self.name, "affected_packages").values
        self._table_caveats = [c for c in (next_table.caveat(),) if c]

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls)
        evidence: list[str] = []
        details: dict[str, object] = {
            "base": base,
            "status": page.status,
            "tech_headers": tech_hints(page.headers),
        }

        # 1. headers naming the framework
        for header in ("x-powered-by", "server", "x-nextjs-cache", "x-nextjs-prerender"):
            value = page.header(header)
            if value and ("next" in value.lower() or header.startswith("x-nextjs")):
                evidence.append(f"header {header}: {value}")

        # 2. RSC markers in the page markup
        markers = [m for m in RSC_MARKERS if m in page.body]
        if markers:
            evidence.append(f"RSC markers in the markup: {', '.join(markers)}")

        # 3. /_next/ endpoints (confirms the framework, not the Server Function)
        next_paths = self._probe_next(base, timeout, tls)
        if next_paths:
            evidence.append(f"Next.js endpoints reachable: {', '.join(next_paths)}")
        details["next_endpoints"] = next_paths

        # 4. JS bundles: RSC markers, Next.js version, React build
        build = BuildInfo()
        if self.get("BUNDLE_SCAN"):
            bundle_markers, build = self._scan_bundles(base, page.body, timeout, tls)
            if bundle_markers:
                evidence.append(f"RSC markers in the bundle: {', '.join(bundle_markers)}")
                markers.extend(m for m in bundle_markers if m not in markers)

        if build.next_version:
            evidence.append(f"Next.js {build.next_version} (from window.next "
                            f"in {build.source})")
            details["next_version"] = build.next_version
        if build.app_dir:
            evidence.append("appDir:!0 in the Next.js runtime: App Router in use")
        details["app_router"] = build.app_dir
        if build.react_build:
            evidence.append(f"React build pinned: {build.react_build}")
            details["react_build"] = build.react_build
            if build.react_date:
                details["react_canary_date"] = build.react_date

        details["rsc_markers"] = markers
        rsc = bool(markers) or build.app_dir
        framework = bool(next_paths) or bool(build.next_version) or any(
            "next" in e for e in evidence
        )

        if not rsc and not framework:
            return self.safe("no sign of React Server Components")

        # --- version verdict, when the build was readable -----------------
        verdict = self._assess(build)
        if verdict is not None:
            status, note = verdict
            details["version_assessment"] = note
            evidence.append(note)
            if status == "fixed":
                return self.unconfirmed_fix(
                    f"the deployed build looks fixed: {note}",
                    claim=note, evidence=evidence, details=details,
                )
            if status == "vulnerable":
                return self.suspected(
                    f"the deployed build falls in the affected range: {note}",
                    evidence=evidence, details=details,
                    unverifiable=[
                        OpenItem(
                            "the exact react-server-dom-* version (affected "
                            f"are {', '.join(self._affected_pkgs)}): the "
                            "pinned React build stands in for it -- the "
                            "lockfile is authoritative",
                            "grep -A2 'react-server-dom' "
                            "package-lock.json pnpm-lock.yaml yarn.lock "
                            "2>/dev/null | grep -E 'version|resolution'",
                        ),
                        "the presence of a Server Function endpoint reachable "
                        "from outside",
                        *self._table_caveats,
                    ],
                )
            # status == "newer_branch": the table may simply be out of date
            return self.suspected(
                f"RSC in use and the version table may be stale: {note}",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=[
                    "whether this Next.js branch carries the fix: check the "
                    "advisory and update the version table",
                    "the presence of a Server Function endpoint reachable "
                    "from outside",
                    *self._table_caveats,
                ],
            )

        unverifiable = [
            "the exact react-server-dom-* version (not exposed remotely: "
            f"affected are {', '.join(self._affected_pkgs)}) -- check the lockfile",
            "the presence of a Server Function endpoint reachable from outside",
            *self._table_caveats,
        ]

        if rsc:
            return self.suspected(
                "React Server Components in use, but no version could be read "
                "from the bundles",
                evidence=evidence, details=details, unverifiable=unverifiable,
            )
        # Next.js only, with no RSC markers: this may be the Pages Router.
        return self.suspected(
            "Next.js detected but with no RSC markers (possibly Pages Router)",
            evidence=evidence, details=details, severity=Severity.MEDIUM,
            unverifiable=[*unverifiable, "use of the App Router / RSC"],
        )

    # --- version assessment ----------------------------------------------
    def _assess(self, build: BuildInfo) -> tuple[str, str] | None:
        """Decide from the Next.js version. Returns (status, note) or None.

        Status is "vulnerable", "fixed" or "newer_branch". The React canary
        build is not consulted: see the module docstring for why a canary date
        cannot tell a patched release from an unpatched one.
        """
        if not build.next_version:
            return None
        parsed = parse_version(build.next_version)
        if parsed is None or len(parsed) < 2:
            return None

        branch = parsed[:2]
        fixed = self._next_fixed.get(branch)
        dotted = ".".join(map(str, parsed))
        if fixed is None:
            if branch > self._newest_branch:
                return "newer_branch", (
                    f"Next.js {dotted} is on a branch newer than the version "
                    f"table (newest known: "
                    f"{'.'.join(map(str, self._newest_branch))}) -- the table "
                    "may be stale"
                )
            # Stable 14.x and earlier are not affected; only >= 14.3.0-canary.77
            # was, and a canary does not present itself as a plain 14.x.
            return "fixed", (
                f"Next.js {dotted} is below the affected range (stable 14.x and "
                "earlier are not affected)"
            )

        fix_str = ".".join(map(str, fixed))
        if version_lt(parsed, fixed):
            return "vulnerable", f"Next.js {dotted} < {fix_str}"
        return "fixed", f"Next.js {dotted} >= {fix_str}"

    # --- helpers ----------------------------------------------------------
    def _probe_next(self, base: str, timeout: float, tls: bool) -> list[str]:
        """A Next.js 404 only sometimes differs from a generic one, so we settle
        for a non-404 response, which indicates the routing is live."""
        found = []
        for path in NEXT_PATHS:
            resp = get(base + path, timeout=timeout, verify_tls=tls)
            if resp.status != 404:
                found.append(f"{path} ({resp.status})")
        return found

    def _scan_bundles(
        self, base: str, body: str, timeout: float, tls: bool
    ) -> tuple[list[str], BuildInfo]:
        """Read RSC markers, the Next.js version and the pinned React build.

        The version lives in whichever chunk carries the Next.js runtime, which
        is not always among the first scripts, so we keep going until both
        numbers are found or the budget runs out.
        """
        markers: list[str] = []
        build = BuildInfo()
        srcs = [s for s in script_sources(body) if s.endswith(".js") or "/_next/" in s]
        for src in srcs[: int(self.get("MAX_BUNDLES"))]:
            url = src if src.startswith("http") else base + ("" if src.startswith("/") else "/") + src
            resp = get(url, timeout=timeout, verify_tls=tls, max_bytes=4_000_000)
            if resp.status != 200:
                continue
            markers.extend(m for m in RSC_MARKERS if m in resp.body and m not in markers)

            if build.next_version is None:
                if match := _NEXT_RUNTIME.search(resp.body):
                    build.next_version = match.group(1)
                    build.app_dir = bool(_APPDIR.search(match.group(2)))
                    build.source = src.rsplit("/", 1)[-1]

            if build.react_build is None:
                # Prefer a build that carries a canary date: that is the one
                # that identifies the pinned package.
                for match in _REACT_BUILD.finditer(resp.body):
                    if match.group(2):
                        build.react_build = match.group(1)
                        build.react_date = int(match.group(2))
                        break
                    if build.react_build is None:
                        build.react_build = match.group(1)

            if build.next_version and build.react_date:
                break  # nothing more to learn from the remaining chunks
        return markers, build
