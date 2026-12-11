"""vBulletin2Shell (CVE-2026-137330) -- vBulletin version and vulnerable endpoint.

Detection: the version from the frontend meta tag / artefacts, plus the
existence of /ajax/render/contententry_editor queried read-only. NO serialized
object is ever sent -- no `editPost`, no `conversation[attachments][...]
[settings]`, no `[ATTACH=CONFIG]` BBCode.

Two things the advisory settles that a naive branch comparison gets wrong:

  * **older releases are affected too.** The fix exists only as a patch level on
    6.2.2/6.2.3/6.2.4, so anything below that is affected with no patch path --
    it must not fall through as "not in an affected branch".
  * the meta generator gives the version but **never the patch level**, which is
    the only thing separating fixed from affected in the 6.2.x set.

The endpoint probe sends `X-Requested-With: XMLHttpRequest`, because the ajax
router does not dispatch without it and the route would look absent. That header
is a routing hint every jQuery frontend sends; it carries nothing.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import (
    base_url,
    find_meta_generator,
    in_affected_branch,
    parse_version,
    version_lt,
)
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

# Thresholds live in data/versions.json. Patch levels do not take part in the
# numeric comparison, which is why 6.2.2/6.2.3/6.2.4 stay suspected at the same
# number.

VULN_ENDPOINT = "/ajax/render/contententry_editor"
#: artefacts that confirm vBulletin regardless of version
VB_MARKERS = ("vbulletin", "vb_meta_bburl", "/core/css.php", "vbulletin_global",
              "SIMPLEVERSION", "vb-conversation")

_VB_VERSION = re.compile(r"vbulletin[^0-9]{0,20}(\d+\.\d+\.\d+)", re.IGNORECASE)
_SIMPLE_VERSION = re.compile(r"SIMPLEVERSION\s*[=:]\s*[\"']?(\d+)", re.IGNORECASE)


class VBulletin2Shell(BaseChecker):
    name = "web/vbulletin2shell"
    description = "vBulletin with PHP object injection on contententry_editor"
    severity = Severity.CRITICAL
    references = ["CVE-2026-137330", "vBulletin < 6.2.2 PL1 / 6.2.3 PL1 / 6.2.4 PL1"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Forum page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
    ]

    def check(self) -> CheckResult:
        fixed_table = table(self.name, "fixed")
        fixed = fixed_table.branch_map()
        needs_pl = set(table(self.name, "needs_patch_level").tuples())
        older_floor = tuple(table(self.name, "older_than_vulnerable").values)
        newest_branch = max(fixed)
        caveat = fixed_table.caveat()

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls)
        blob = page.body
        evidence: list[str] = []
        details: dict[str, object] = {"base": base, "status": page.status}

        markers = [m for m in VB_MARKERS if m.lower() in blob.lower()]
        generator = find_meta_generator(blob)
        if generator and "vbulletin" in generator.lower():
            markers.append("meta generator")
            evidence.append(f"meta generator: {generator}")
        if markers:
            evidence.append(f"vBulletin artefacts: {', '.join(sorted(set(markers)))}")
        details["markers"] = sorted(set(markers))

        version = None
        for source, text in (("meta generator", generator or ""), ("markup", blob)):
            if match := _VB_VERSION.search(text):
                version = parse_version(match.group(1))
                evidence.append(f"version from {source}: {match.group(1)}")
                break
        if build := _SIMPLE_VERSION.search(blob):
            details["simpleversion"] = build.group(1)
            evidence.append(f"SIMPLEVERSION: {build.group(1)}")

        # Vulnerable endpoint: existence only, read-only. The XHR header is
        # what makes the ajax router dispatch at all.
        endpoint = get(base + VULN_ENDPOINT, timeout=timeout, verify_tls=tls,
                       headers={"X-Requested-With": "XMLHttpRequest"})
        # The endpoint wants a POST: 405/400/403 mean "it exists".
        exists = endpoint.status in (200, 400, 401, 403, 405, 422, 500)
        details["endpoint"] = {"path": VULN_ENDPOINT, "status": endpoint.status,
                               "exists": exists}
        if exists:
            evidence.append(f"{VULN_ENDPOINT} responds {endpoint.status} "
                            "(endpoint present, queried read-only)")

        if not markers and not exists:
            return self.safe("no sign of vBulletin", details=details)

        unverifiable = [
            OpenItem(
                "the exact patch level (PL1 fixes the issue without changing "
                "the major version: 6.2.2/6.2.3/6.2.4 PL1 are not affected) -- "
                "the AdminCP footer and the core config both carry it",
                "grep -rn 'PATCH_LEVEL\\|SIMPLEVERSION' "
                "includes/class_core.php core/",
            ),
            *([caveat] if caveat else []),
        ]

        if version:
            dotted = ".".join(map(str, version))
            details["vbulletin_version"] = dotted
            if tuple(version) in needs_pl:
                details["version_assessment"] = (
                    f"{dotted} is fixed only by PL1; the patch level is not "
                    "advertised"
                )
                return self.suspected(
                    f"vBulletin {dotted}: affected if the patch level is < PL1",
                    evidence=evidence, details=details, unverifiable=unverifiable,
                )

            # Below the floor there is no patch level to reach: the advisory
            # covers these as affected outright.
            if version_lt(version, older_floor):
                floor = ".".join(map(str, older_floor))
                details["version_assessment"] = (
                    f"{dotted} < {floor}, an older release with no patch path"
                )
                return self.suspected(
                    f"vBulletin {dotted} predates {floor}: older releases are "
                    "affected and no patch level exists for them",
                    evidence=[*evidence,
                              f"{dotted} is below the oldest patchable release "
                              f"({floor})"],
                    details=details,
                    unverifiable=[
                        "whether the host carries an out-of-band or vendor "
                        "backport fix for this release",
                        *([caveat] if caveat else []),
                    ],
                )

            affected, why = in_affected_branch(version, fixed)
            details["version_assessment"] = why
            if affected:
                return self.suspected(
                    f"vBulletin {dotted} in the affected range ({why})",
                    evidence=evidence, details=details, unverifiable=unverifiable,
                )
            if version[:2] > newest_branch:
                details["version_assessment"] = (
                    f"{dotted} is on a branch newer than the version table "
                    f"(newest known: {'.'.join(map(str, newest_branch))})"
                )
                return self.suspected(
                    f"vBulletin {dotted} is on a branch newer than the version "
                    "table -- the table may be stale",
                    evidence=evidence, details=details, severity=Severity.LOW,
                    unverifiable=[
                        "whether this branch is affected: check the advisory "
                        "and update the version table",
                        *unverifiable,
                    ],
                )
            return self.unconfirmed_fix(
                f"vBulletin {dotted}: {why}",
                claim=f"the frontend advertises {dotted}",
                evidence=evidence, details=details,
            )

        return self.suspected(
            "vBulletin detected but the version is not exposed"
            + (f"; {VULN_ENDPOINT} is present" if exists else ""),
            evidence=evidence, details=details,
            severity=Severity.HIGH if exists else Severity.MEDIUM,
            unverifiable=[*unverifiable,
                          "the exact vBulletin version (not exposed in the frontend)"],
        )
