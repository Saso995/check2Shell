"""Spring Cloud Function SpEL injection (CVE-2022-22963).

Spring Cloud Function routes a request to a function named by the
`spring.cloud.function.routing-expression` header, and up to 3.1.6 / 3.2.2 that
header was evaluated as a SpEL expression -- so a crafted header reaches
arbitrary code execution through `/functionRouter`.

Detection stays on the observable side:

  * does `/functionRouter` (or a configured equivalent) exist at all? A GET is
    enough: the endpoint expects a POST, so a 405/400/500 already proves the
    route is mapped, while a 404 means Spring Cloud Function is not exposed
    there.
  * is this Spring Cloud Function, and at which version? Read from Actuator
    (`/actuator/info`, `/actuator/env`, `/actuator/mappings`) when it is open,
    and from error-page artefacts otherwise.

The `spring.cloud.function.routing-expression` header is NEVER sent, with any
value. Sending it -- even something inert -- feeds the routing expression
evaluator that is the vulnerability, and it is the signature every WAF and
every blue team looks for.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, parse_version, tech_hints, version_lt
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

#: the default routing endpoint, plus the spellings people configure
ROUTER_PATHS = ("/functionRouter", "/functionrouter")
#: Actuator endpoints that can name the version or the mapped routes
ACTUATOR_PATHS = ("/actuator/info", "/actuator/env", "/actuator/mappings",
                  "/actuator/beans", "/actuator")

#: artefacts that point at Spring Cloud Function specifically
SCF_MARKERS = (
    "spring-cloud-function",
    "spring.cloud.function",
    "functionrouter",
    "routing-expression",
    "functioncatalog",
    "org.springframework.cloud.function",
)
#: generic Spring, which only tells us we are in the right neighbourhood
SPRING_MARKERS = ("whitelabel error page", "org.springframework",
                  "x-application-context", "jsessionid")

_SCF_VERSION = re.compile(
    r"spring[-_ ]?cloud[-_ ]?function[^0-9]{0,40}(\d+\.\d+\.\d+)", re.IGNORECASE
)


class SpringCloudFunction(BaseChecker):
    name = "web/spring_cloud_function"
    description = "Spring Cloud Function SpEL injection via functionRouter"
    severity = Severity.CRITICAL
    references = [
        "CVE-2022-22963",
        "Spring Cloud Function <= 3.1.6 / 3.2.2, fixed in 3.1.7 / 3.2.3",
    ]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("ROUTER_PATH", "Routing endpoint to probe (blank: the defaults)",
               default=""),
        Option("PROBE_ACTUATOR", "Query the Actuator endpoints (read-only)",
               default=True),
    ]

    def check(self) -> CheckResult:
        fixed_table = table(self.name, "fixed")
        fixed = fixed_table.branch_map()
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

        blob = " ".join([
            *(f"{k}: {v}" for k, v in page.headers.items()), page.body[:6000]
        ]).lower()
        spring = [m for m in SPRING_MARKERS if m in blob]
        if spring:
            evidence.append(f"Spring artefacts: {', '.join(spring)}")
        details["spring_markers"] = spring

        # --- is the routing endpoint mapped? ------------------------------
        configured = str(self.get("ROUTER_PATH")).strip()
        router_paths = (configured,) if configured else ROUTER_PATHS
        router: list[str] = []
        for path in router_paths:
            resp = get(base + path, timeout=timeout, verify_tls=tls)
            bodies.append((path, resp.body))
            # The endpoint wants a POST, so anything but a 404 means it is
            # mapped. A GET carries no routing expression.
            if resp.status != 404:
                router.append(f"{path} ({resp.status})")
        if router:
            evidence.append(
                f"routing endpoint mapped: {', '.join(router)} "
                "(probed with a plain GET, no routing expression)"
            )
        details["router_endpoints"] = router

        # --- Actuator: version and mapped routes --------------------------
        actuator: list[str] = []
        if self.get("PROBE_ACTUATOR"):
            for path in ACTUATOR_PATHS:
                resp = get(base + path, timeout=timeout, verify_tls=tls)
                if resp.status in (200, 401, 403):
                    actuator.append(f"{path} ({resp.status})")
                if resp.status == 200:
                    bodies.append((path, resp.body))
            if actuator:
                evidence.append(f"Actuator reachable: {', '.join(actuator)}")
        details["actuator"] = actuator

        # --- Spring Cloud Function markers and version --------------------
        scf: list[str] = []
        version = None
        for path, body in bodies:
            lowered = body.lower()
            for marker in SCF_MARKERS:
                if marker in lowered and marker not in scf:
                    scf.append(marker)
            if version is None and (match := _SCF_VERSION.search(body)):
                version = parse_version(match.group(1))
                evidence.append(
                    f"Spring Cloud Function version from {path}: {match.group(1)}"
                )
        if scf:
            evidence.append(f"Spring Cloud Function artefacts: {', '.join(scf)}")
        details["scf_markers"] = scf

        present = bool(router) or bool(scf)
        if not present and not spring:
            return self.safe("no sign of Spring or Spring Cloud Function",
                             details=details)
        if not present:
            return self.safe(
                "Spring detected, but no sign of Spring Cloud Function "
                "(no routing endpoint mapped, no artefacts)",
                evidence=evidence, details=details,
            )

        unverifiable = [
            "that the routing endpoint actually evaluates the header: proving "
            "it needs the SpEL payload, which this checker does not send",
            *([caveat] if caveat else []),
        ]

        # --- verdict -------------------------------------------------------
        if version:
            dotted = ".".join(map(str, version))
            details["scf_version"] = dotted
            branch = version[:2]
            fix = fixed.get(branch)
            if fix is None:
                return self.suspected(
                    f"Spring Cloud Function {dotted} is on a branch outside the "
                    "version table",
                    evidence=evidence, details=details, severity=Severity.LOW,
                    unverifiable=[
                        "whether this branch is affected: check the advisory "
                        "and update the version table",
                        *unverifiable,
                    ],
                )
            fix_str = ".".join(map(str, fix))
            if version_lt(version, fix):
                details["version_assessment"] = f"{dotted} < {fix_str}, affected"
                return self.suspected(
                    f"Spring Cloud Function {dotted} predates the fix ({fix_str})",
                    evidence=[*evidence, f"{dotted} < {fix_str}"],
                    details=details, unverifiable=unverifiable,
                )
            details["version_assessment"] = f"{dotted} >= {fix_str}, fixed"
            return self.unconfirmed_fix(
                f"Spring Cloud Function {dotted} >= {fix_str}",
                claim=f"the application reports Spring Cloud Function {dotted}",
                evidence=evidence, details=details,
            )

        if router:
            return self.suspected(
                "Spring Cloud Function routing endpoint is exposed, version "
                "not readable",
                evidence=evidence, details=details,
                unverifiable=[
                    OpenItem(
                        "the Spring Cloud Function version (affected <= 3.1.6 "
                        "/ 3.2.2) -- read it from Actuator or the dependency "
                        "list",
                        # Read-only on purpose: `mvnw dependency:tree` would
                        # populate ~/.m2 and run a build tool on the host.
                        "grep -rn spring-cloud-function pom.xml build.gradle* "
                        "2>/dev/null; "
                        # -maxdepth keeps this from walking a whole production
                        # filesystem; read-only either way, but not for free.
                        "find / -maxdepth 6 -name "
                        "'spring-cloud-function-context-*.jar' 2>/dev/null "
                        "| head",
                    ),
                    *unverifiable,
                ],
            )
        return self.suspected(
            "Spring Cloud Function artefacts present but no routing endpoint "
            "found on the probed paths",
            evidence=evidence, details=details, severity=Severity.MEDIUM,
            unverifiable=[
                "the routing endpoint path, if it was configured away from "
                "/functionRouter (set ROUTER_PATH)",
                "the Spring Cloud Function version",
                *unverifiable,
            ],
        )
