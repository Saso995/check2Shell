"""PHP2Shell (CVE-2026-109618 / CVE-2026-109619) -- PHP version fingerprint.

Detection: the PHP version is inferred from headers and well-known artefacts,
and we try to tell which SAPI is in use. NO multipart request crafted to exhaust
memory is ever sent.

Three things that a naive banner comparison gets wrong, and that this checker
handles explicitly:

  * a pre-release suffix means the build *precedes* that patch release, so
    `8.4.27-dev` and `8.5.12RC1` must not be read as the fixed 8.4.27 / 8.5.12;
  * several PHP version strings can be advertised at once (`X-Powered-By` and
    `Server` disagreeing, a reverse proxy in front of an older origin), so every
    candidate is collected and the most alarming one decides the verdict;
  * a banner with no patch component (`PHP/8.4`) does not say which patch is
    installed, so it cannot be compared with a fixed release.

Redirects are not followed: an origin advertising a vulnerable banner may
redirect to a patched front end, and following that reports the wrong host.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, in_affected_branch, parse_version, tech_hints
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

#: paths that often reveal the version without being intrusive
VERSION_PATHS = ("/", "/index.php", "/info.php", "/phpinfo.php")

#: `PHP/8.4.20`, `PHP 8.4.20-1ubuntu`, keeping any pre-release suffix
_PHP_HEADER = re.compile(r"\bPHP[ /]\s*(\d+(?:\.\d+){0,3}[^\s,;)]*)", re.IGNORECASE)
_PHPINFO_BODY = re.compile(r"PHP Version\s*</?td>?\s*<td[^>]*>\s*(\d+\.\d+\.\d+[^<\s]*)",
                           re.IGNORECASE)
#: a suffix marking a build that comes *before* the release it names
_PRERELEASE = re.compile(r"(?:^|[-+~.])(?:dev|alpha|beta|rc)", re.IGNORECASE)

#: hints about the runtime/SAPI from header behaviour
#: every SAPI serving web requests is in scope per the advisory: PHP-FPM,
#: Apache mod_php, php-cgi, LiteSpeed and FrankenPHP, with mod_php highest risk
SAPI_HINTS = {
    "php-fpm": ("fpm", "fastcgi"),
    "mod_php": ("mod_php", "apache"),
    "php-cgi": ("cgi",),
    "litespeed": ("litespeed", "lsphp"),
    "frankenphp": ("frankenphp", "caddy"),
}

#: verdict ranking: the lowest rank found decides. A reassuring banner never
#: outranks an alarming one.
RANK = {
    "eol": 0,
    "affected": 1,
    "prerelease": 2,
    "no_patch_level": 3,
    "unparsed": 4,
    "newer_branch": 5,
    "fixed": 6,
}


class PHP2Shell(BaseChecker):
    name = "web/php2shell"
    description = "PHP version affected by memory corruption (PHP2Shell)"
    severity = Severity.CRITICAL
    references = ["CVE-2026-109618", "CVE-2026-109619"]
    authors = ["Salvatore Bova"]
    options = [
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("DEEP", "Also try the well-known paths that expose the version",
               default=True),
        Option("FOLLOW_REDIRECTS", "Follow 3xx before fingerprinting", default=False),
    ]

    #: caveats that hold whatever the banner says
    BANNER_CAVEATS = [
        OpenItem(
            "a distro patch that fixes the issue without changing the version "
            "number (e.g. a Debian/RHEL backport): the package changelog says "
            "whether the fix was backported",
            "php -v; (dpkg -l php* 2>/dev/null || rpm -qa 'php*')",
        ),
        OpenItem(
            "that the banner reflects the build actually serving requests "
            "(a proxy, a cache or `expose_php=Off` can make it lie)",
            "php -i | grep -E '^(PHP Version|Server API)'",
        ),
    ]

    def _caveats(self) -> list[str]:
        """The banner caveats, plus the version table's own provenance."""
        caveat = self._fixed_table.caveat()
        return [*([caveat] if caveat else []), *self.BANNER_CAVEATS]

    def check(self) -> CheckResult:
        # Thresholds live in data/versions.json: a correction is a data edit,
        # and the table's provenance travels into the report.
        self._fixed_table = table(self.name, "fixed")
        self._fixed = self._fixed_table.branch_map()
        self._eol = table(self.name, "eol_branches").tuples()
        self._newest_branch = max(self._fixed)

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")
        follow = self.get("FOLLOW_REDIRECTS")

        evidence: list[str] = []
        details: dict[str, object] = {"base": base}
        #: every PHP version string seen, with where it came from
        candidates: list[tuple[str, str]] = []
        home = None

        for path in (VERSION_PATHS if self.get("DEEP") else ("/",)):
            resp = get(base + path, timeout=timeout, verify_tls=tls,
                       follow_redirects=follow)
            if path == "/":
                home = resp
                details["tech_headers"] = tech_hints(resp.headers)
                if 300 <= resp.status < 400 and not follow:
                    location = resp.header("location")
                    evidence.append(
                        f"/ answers {resp.status} -> {location}: fingerprinting "
                        "the host asked for, not the redirect target"
                    )
                    details["redirect"] = location

            # Every header that could carry a version, not just the first hit.
            for header in ("x-powered-by", "server"):
                for match in _PHP_HEADER.finditer(resp.header(header)):
                    candidates.append((match.group(1), f"header {header} on {path}"))
            # phpinfo() left reachable
            if "PHP Version" in resp.body:
                for match in _PHPINFO_BODY.finditer(resp.body):
                    candidates.append((match.group(1), f"phpinfo() output on {path}"))

        # signs of PHP without a version number
        if home is None:  # DEEP consumed the loop without passing through "/"
            home = get(base + "/", timeout=timeout, verify_tls=tls,
                       follow_redirects=follow)
        blob = " ".join([*home.headers.keys(), *home.headers.values()]).lower()
        hints: list[str] = []
        php_present = bool(candidates)
        if "phpsessid" in blob or "php" in home.header("x-powered-by").lower():
            php_present = True
            hints.append("PHPSESSID cookie or X-Powered-By mentioning PHP")
        sapi = [name for name, needles in SAPI_HINTS.items()
                if any(n in blob for n in needles)]
        if sapi:
            hints.append(f"likely runtime: {', '.join(sapi)}")
            details["likely_sapi"] = sapi

        if not php_present:
            return self.safe("no sign of PHP on the server side",
                             details=details, evidence=hints)

        if not candidates:
            return self.suspected(
                "PHP detected but no version is advertised",
                evidence=[*evidence, *hints], details=details, severity=Severity.LOW,
                unverifiable=[
                    "the exact PHP version (uninformative headers) -- "
                    "confirm with system access",
                ],
            )

        # --- classify every candidate, the most alarming one decides ------
        seen: dict[str, tuple[str, str, str]] = {}
        for raw, source in candidates:
            if raw not in seen:
                status, note = self._classify(raw)
                seen[raw] = (status, note, source)
        ranked = sorted(seen.items(), key=lambda kv: RANK[kv[1][0]])
        details["versions_seen"] = {
            raw: {"status": st, "note": note, "source": src}
            for raw, (st, note, src) in ranked
        }

        for raw, (status, note, source) in ranked:
            evidence.append(f"{raw} from {source}: {note}")
        evidence.extend(hints)

        worst_raw, (worst_status, worst_note, _) = ranked[0]
        details["php_version"] = worst_raw
        details["version_assessment"] = worst_note
        if len(ranked) > 1:
            evidence.append(
                f"{len(ranked)} different versions advertised: the verdict "
                f"follows the most alarming one ({worst_raw})"
            )

        return self._verdict(worst_status, worst_raw, worst_note, evidence, details)

    # --- classification ---------------------------------------------------
    def _classify(self, raw: str) -> tuple[str, str]:
        """Map one advertised version string to a status and an explanation."""
        version = parse_version(raw)
        if version is None:
            return "unparsed", "version string could not be parsed"

        prerelease = bool(_PRERELEASE.search(raw[len(".".join(map(str, version))):]))
        dotted = ".".join(map(str, version))

        if any(version[: len(b)] == b for b in self._eol):
            return "eol", "end-of-life branch: no patch available"

        if len(version) < 3:
            return "no_patch_level", (
                f"{dotted} advertises no patch component, so it cannot be "
                "compared with a fixed release"
            )

        branch = version[:2]
        if branch not in self._fixed:
            if branch > self._newest_branch:
                return "newer_branch", (
                    f"{dotted} is on a branch newer than the version table "
                    f"(newest known: {'.'.join(map(str, self._newest_branch))}) "
                    "-- the table may be stale"
                )
            return "unparsed", f"{dotted} is not in a branch this checker knows"

        affected, why = in_affected_branch(version, self._fixed)
        if affected:
            return "affected", why
        if prerelease:
            # 8.4.27-dev / 8.5.12RC1 are builds that come *before* the release
            # they name, so the final fix cannot be assumed present.
            return "prerelease", (
                f"{raw} is a pre-release of {dotted}: it precedes that release, "
                "so it cannot be assumed to carry the fix"
            )
        return "fixed", why

    # --- verdict ----------------------------------------------------------
    def _verdict(
        self, status: str, raw: str, note: str,
        evidence: list[str], details: dict[str, object],
    ) -> CheckResult:
        if status == "eol":
            return self.suspected(
                f"PHP {raw} is on an end-of-life branch: no patch available",
                evidence=[*evidence, "EOL branch: receives no security fixes"],
                details=details,
                unverifiable=[
                    "any distro backport carried at the same version number",
                ],
            )
        if status == "affected":
            return self.suspected(
                f"PHP {raw} falls in the affected range ({note})",
                evidence=evidence, details=details,
                unverifiable=[
                    *self._caveats(),
                    "reachability of an endpoint that accepts multipart "
                    "uploads: the flaw sits in ext/session and is reached "
                    "through session.upload_progress, so blocking multipart at "
                    "the frontend is the only partial mitigation",
                ],
            )
        if status == "prerelease":
            return self.suspected(
                f"PHP {raw} is a pre-release of the fixing patch",
                evidence=evidence, details=details,
                unverifiable=[
                    "whether this pre-release build already contains the fix: "
                    "the suffix places it before the release -- confirm with "
                    "`php -v` on the host",
                    *self._caveats(),
                ],
            )
        if status == "no_patch_level":
            return self.suspected(
                f"PHP {raw}: the patch level is not advertised",
                evidence=evidence, details=details, severity=Severity.MEDIUM,
                unverifiable=[
                    f"the patch component: {raw} could be anywhere in its branch, "
                    f"on either side of "
                    f"{'.'.join(map(str, self._fixed[parse_version(raw)[:2]]))}",
                    *self._caveats(),
                ],
            )
        if status in ("unparsed", "newer_branch"):
            return self.suspected(
                f"PHP {raw}: {note}",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=[
                    "whether this branch is affected: check the advisory and "
                    "update FIXED in this checker",
                    *self._caveats(),
                ],
            )
        # The banner meets a fixed release -- but it is the target's own banner.
        return self.unconfirmed_fix(
            f"PHP {raw}: {note}",
            claim=f"advertised version {raw} meets an upstream fixed release",
            evidence=evidence, details=details,
        )
