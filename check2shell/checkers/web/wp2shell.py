"""wp2shell (CVE-2026-63030 + CVE-2026-60137) -- WordPress REST batch chain.

Two flaws make the chain. CVE-2026-60137 is a SQL injection in WP_Query's
`author__not_in`, which on its own needs an authenticated user. CVE-2026-63030
is a route-confusion flaw in the REST batch processor (`/wp-json/batch/v1`) that
desynchronises parameter validation -- and that is what turns the injection into
a pre-auth path. The route confusion exists only on 6.9 and 7.0, so a 6.8 site
has the injection without the unauthenticated route to it.

Detection rests on two observations, both of which an ordinary client makes:

  * **the WordPress version**, from the generator meta tag, the `?ver=` query on
    a core asset, the feed generator, or the REST index;
  * **whether the batch endpoint is routed**, by asking it with a method it does
    not accept. WordPress answers `rest_no_route` (404) when a route does not
    exist and `rest_invalid_method` (405) when it exists but the verb is wrong,
    so a plain GET separates the two without sending anything the endpoint acts
    on. Both spellings are probed: `/wp-json/batch/v1` and
    `/?rest_route=/batch/v1`.

Version in range plus a routed batch endpoint is enough for a high-priority
finding.

What this deliberately does **not** do, and what that costs: the public checkers
confirm the flaw by posting a crafted batch body -- a malformed sub-request to
trigger the desynchronisation, then two more whose error codes tell patched from
vulnerable (`block_cannot_read` against `rest_term_invalid`). That is a sound,
non-destructive oracle and it answers a question this checker cannot: whether
the endpoint actually desynchronises. But it is the flaw being exercised rather
than observed, so it stays outside this framework, and the gap is reported as an
open condition instead of papered over. **No `author__not_in` parameter, no
batch body, no desync probe.**
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, find_meta_generator, parse_version, tech_hints
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

#: the batch endpoint, in both spellings the PoC uses
BATCH_PATHS = ("/wp-json/batch/v1", "/?rest_route=/batch/v1")
#: pages and assets that tend to carry the version
VERSION_PATHS = ("/", "/feed/", "/wp-json/", "/readme.html")
#: core assets whose ?ver= mirrors the WordPress version
ASSET_HINTS = ("/wp-includes/js/wp-embed.min.js", "/wp-includes/css/dashicons.min.css")

#: artefacts that identify WordPress regardless of version
WP_MARKERS = ("/wp-content/", "/wp-includes/", "wp-json", "wp-emoji-release",
              "wordpress", "wp-block-library")

_GENERATOR_VER = re.compile(r"wordpress[^0-9]{0,12}(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
#: <generator>https://wordpress.org/?v=6.9.4</generator> in a feed
_FEED_VER = re.compile(r"wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_ASSET_VER = re.compile(r"[?&]ver=(\d+\.\d+(?:\.\d+)?)")
#: the REST error codes that tell a missing route from a wrong verb
_NO_ROUTE = "rest_no_route"
_WRONG_METHOD = "rest_invalid_method"

#: The confirmation request the public checkers use: a malformed sub-request to
#: provoke the desynchronisation, then one whose error code separates patched
#: from vulnerable (`block_cannot_read` against `rest_term_invalid`). It writes
#: nothing -- the DELETE targets category 0, which cannot exist. This framework
#: prints it as a next step and never sends it.
_CONFIRM_BODY = (
    '{"requests":['
    '{"method":"POST","path":"/wp/v2/categories"},'
    '{"method":"DELETE","path":"/wp/v2/categories/0"},'
    '{"method":"POST","path":"/wp/v2/block-renderer/core%2Fparagraph"}'
    ']}'
)


def _confirm_curl(base: str) -> str:
    return (
        f"curl -sS -X POST '{base}/wp-json/batch/v1' "
        "-H 'Content-Type: application/json' "
        f"-d '{_CONFIRM_BODY}' "
        "| grep -oE 'block_cannot_read|rest_term_invalid'"
        "   # block_cannot_read = desynchronises"
    )


class WP2Shell(BaseChecker):
    name = "web/wp2shell"
    description = "WordPress REST batch route confusion + WP_Query SQLi (wp2shell)"
    severity = Severity.CRITICAL
    references = [
        "CVE-2026-63030", "CVE-2026-60137",
        "route confusion on 6.9.0-6.9.4 / 7.0.0-7.0.1, fixed in 6.9.5 / 7.0.2",
    ]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("PROBE_BATCH", "Ask the batch endpoint whether it is routed",
               default=True),
    ]

    def check(self) -> CheckResult:
        fixed_table = table(self.name, "fixed")
        fixed = fixed_table.branch_map()
        chain_branches = {tuple(b) for b in table(self.name, "chain_branches").values}
        sqli_table = table(self.name, "sqli_only_fixed")
        sqli_fixed = sqli_table.branch_map()
        newest_branch = max({*fixed, *sqli_fixed})
        caveats = [c for c in (fixed_table.caveat(),) if c]

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        evidence: list[str] = []
        details: dict[str, object] = {"base": base}

        # --- is this WordPress, and which version? ------------------------
        version, source, markers = self._fingerprint(base, timeout, tls, evidence)
        details["wp_markers"] = markers
        if version:
            details["wp_version"] = ".".join(map(str, version))
            details["version_source"] = source

        if not markers and version is None:
            return self.safe("no sign of WordPress", details=details)

        # --- is the batch endpoint routed? --------------------------------
        routed: list[str] = []
        absent: list[str] = []
        if self.get("PROBE_BATCH"):
            for path in BATCH_PATHS:
                state, note = self._probe_batch(base + path, timeout, tls)
                evidence.append(note)
                (routed if state is True else absent if state is False else []).append(path)
        details["batch_routed"] = routed
        details["batch_absent"] = absent

        # --- verdict -------------------------------------------------------
        if version is None:
            return self.suspected(
                "WordPress detected but the version is not exposed"
                + (f"; the batch endpoint is routed ({', '.join(routed)})"
                   if routed else ""),
                evidence=evidence, details=details,
                severity=Severity.HIGH if routed else Severity.MEDIUM,
                unverifiable=[
                    OpenItem(
                        "the WordPress version (affected 6.9.0-6.9.4 and "
                        "7.0.0-7.0.1): not exposed here, so read it on the host",
                        "grep '^\\$wp_version' wp-includes/version.php",
                    ),
                    *caveats,
                ],
            )

        dotted = ".".join(map(str, version))
        branch = version[:2]

        # the branch that carries the full unauthenticated chain
        if branch in chain_branches:
            fix = fixed.get(branch)
            if fix and not self._below(version, fix):
                return self.unconfirmed_fix(
                    f"WordPress {dotted} >= {'.'.join(map(str, fix))}",
                    claim=f"the site advertises WordPress {dotted}",
                    evidence=evidence, details=details,
                )
            fix_str = ".".join(map(str, fix)) if fix else "the fixed release"
            details["version_assessment"] = f"{dotted} < {fix_str}, chain branch"
            if routed:
                return self.suspected(
                    f"WordPress {dotted} < {fix_str} with the batch endpoint "
                    "routed: the full unauthenticated chain is in reach",
                    evidence=evidence, details=details,
                    unverifiable=[
                        OpenItem(
                            "that the endpoint actually desynchronises: this "
                            "probe proves only that the route is registered. "
                            "The request below settles it and writes nothing "
                            "(category 0 cannot exist); this framework prints "
                            "it rather than sending it",
                            _confirm_curl(base),
                        ),
                        OpenItem(
                            "that a reachable query path passes author__not_in: "
                            "read the code rather than probing it -- confirming "
                            "it means sending the injection",
                            "grep -rn \"author__not_in\" wp-content/ "
                            "--include='*.php'",
                        ),
                        *caveats,
                    ],
                )
            return self.suspected(
                f"WordPress {dotted} < {fix_str}, but the batch endpoint did "
                "not answer as routed",
                evidence=evidence, details=details, severity=Severity.HIGH,
                unverifiable=[
                    OpenItem(
                        "whether the batch endpoint is reachable by another "
                        "route, or blocked by a WAF rather than absent -- the "
                        "REST index lists the namespaces that are registered",
                        f"curl -sS '{base}/wp-json/' "
                        "| grep -o '\"batch/v1\"'",
                    ),
                    *caveats,
                ],
            )

        # the branch with the injection but no unauthenticated route to it
        if branch in sqli_fixed:
            fix = sqli_fixed[branch]
            fix_str = ".".join(map(str, fix))
            if not self._below(version, fix):
                return self.unconfirmed_fix(
                    f"WordPress {dotted} >= {fix_str}",
                    claim=f"the site advertises WordPress {dotted}",
                    evidence=evidence, details=details,
                )
            details["version_assessment"] = f"{dotted} < {fix_str}, disputed branch"
            return self.suspected(
                f"WordPress {dotted}: this branch is disputed -- the primary "
                "sources do not list it, and the route confusion does not reach it",
                evidence=[*evidence,
                          "without the route confusion the injection needs an "
                          "authenticated user, so this is not a pre-auth chain"],
                details=details, severity=Severity.MEDIUM,
                unverifiable=[
                    sqli_table.caveat() or "",
                    OpenItem(
                        "whether a plugin or theme exposes author__not_in on a "
                        "reachable query",
                        "grep -rn \"author__not_in\" wp-content/ "
                        "--include='*.php'",
                    ),
                ],
            )

        if branch > newest_branch:
            return self.suspected(
                f"WordPress {dotted} is on a branch newer than the version "
                "table -- the table may be stale",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=[
                    "whether this branch is affected: check the advisory and "
                    "update the version table",
                    *caveats,
                ],
            )
        return self.unconfirmed_fix(
            f"WordPress {dotted} is below the affected range",
            claim=f"the site advertises WordPress {dotted}",
            evidence=evidence, details=details,
        )

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _below(found: tuple[int, ...], bound: tuple[int, ...]) -> bool:
        size = max(len(found), len(bound))
        return (found + (0,) * (size - len(found))) < (bound + (0,) * (size - len(bound)))

    def _fingerprint(
        self, base: str, timeout: float, tls: bool, evidence: list[str]
    ) -> tuple[tuple[int, ...] | None, str, list[str]]:
        """Version and WordPress markers, from whichever source answers first."""
        markers: list[str] = []
        version: tuple[int, ...] | None = None
        source = ""
        bodies: list[tuple[str, str]] = []

        for path in VERSION_PATHS:
            resp = get(base + path, timeout=timeout, verify_tls=tls)
            if path == self.get("PATH") or path == "/":
                evidence.extend(
                    f"header {k}: {v}" for k, v in tech_hints(resp.headers).items()
                )
            if resp.status != 200:
                continue
            bodies.append((path, resp.body))
            lowered = resp.body.lower()
            markers.extend(m for m in WP_MARKERS if m in lowered and m not in markers)

        for path, body in bodies:
            if version is not None:
                break
            generator = find_meta_generator(body)
            if generator and (match := _GENERATOR_VER.search(generator)):
                version, source = parse_version(match.group(1)), f"meta generator on {path}"
            elif match := _FEED_VER.search(body):
                version, source = parse_version(match.group(1)), f"feed generator on {path}"
            elif "namespaces" in body and "batch/v1" in body:
                markers.append("REST index lists batch/v1")

        # the ?ver= on a core asset, which mirrors the core version
        if version is None:
            for path, body in bodies:
                for hint in ASSET_HINTS:
                    idx = body.find(hint)
                    if idx == -1:
                        continue
                    if match := _ASSET_VER.search(body[idx:idx + 200]):
                        version = parse_version(match.group(1))
                        source = f"?ver= on {hint}"
                        break
                if version:
                    break

        if version:
            evidence.append(f"WordPress {'.'.join(map(str, version))} from {source}")
        if markers:
            evidence.append(f"WordPress artefacts: {', '.join(sorted(set(markers)))}")
        return version, source, sorted(set(markers))

    def _probe_batch(
        self, url: str, timeout: float, tls: bool
    ) -> tuple[bool | None, str]:
        """Ask the batch endpoint with a verb it does not accept.

        The endpoint only takes POST, so a GET cannot be acted on. WordPress
        distinguishes the two cases for us in the REST error code: a missing
        route answers `rest_no_route`, a routed one `rest_invalid_method`.
        """
        resp = get(url, timeout=timeout, verify_tls=tls)
        short = url.split("://", 1)[-1].split("/", 1)[-1]
        body = resp.body[:400]
        if _WRONG_METHOD in body or resp.status == 405:
            return True, (f"/{short} answers {resp.status} {_WRONG_METHOD}: the "
                          "route exists and refused the verb")
        if _NO_ROUTE in body:
            return False, f"/{short} answers {_NO_ROUTE}: the route is not registered"
        if resp.status == 207:
            return True, f"/{short} answers 207: the batch processor responded"
        if resp.status in (401, 403):
            return None, (f"/{short} answers {resp.status}: blocked by a filter, "
                          "so routing cannot be read from here")
        if resp.status == 404:
            return False, f"/{short} answers 404 with no REST error code"
        return None, f"/{short} answers {resp.status}: inconclusive"
