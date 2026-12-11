"""Spring4Shell (CVE-2022-22965) -- Spring MVC/WebFlux on WAR + JDK 9+.

Exploitability depends on the *combination* of version and deployment shape, not
on the version number alone: it needs a WAR on Tomcat with JDK 9+. A Spring Boot
app packaged as an executable JAR with embedded Tomcat carries a much lower risk
on the classic path. The checker gathers the three observable pieces and says
which ones are missing.

NO `class.module.classLoader...` parameter is ever sent: that is the exploit
payload, not a check.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, parse_version, tech_hints, version_lt
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

#: below this bound we are on a branch that is no longer maintained
LEGACY_BELOW = (5, 2)
# Fixed versions and the JDK floor live in data/versions.json.

#: artefacts that indicate Spring
SPRING_MARKERS = (
    "whitelabel error page",       # Spring Boot's default error page
    "org.springframework",
    "springframework",
    "jsessionid",
    "x-application-context",       # Spring Boot header (actuator)
)
#: Spring Boot Actuator endpoints: these often expose versions and build info
ACTUATOR_PATHS = ("/actuator", "/actuator/info", "/actuator/env", "/actuator/health",
                  "/manage/info", "/env", "/info")
#: paths suggesting a WAR on Tomcat (context path) or bare Tomcat
TOMCAT_MARKERS = ("apache-coyote", "apache tomcat", "/manager/html", "tomcat")

#: The *Framework* version is the only one comparable with the CVE ranges. The
#: Spring Boot version must NOT be used in its place: Boot 2.6.3 ships Framework
#: 5.3.15, which IS affected, so concluding "2.6.3 is not in the 5.2/5.3
#: branches" would be a false negative. The two stay separate.
_SPRING_VERSION = re.compile(
    r"spring[-_ ]?framework[^0-9]{0,20}(\d+\.\d+\.\d+)", re.IGNORECASE
)
_BOOT_VERSION = re.compile(
    r"spring[-_ ]?boot[^0-9]{0,40}(\d+\.\d+\.\d+)", re.IGNORECASE
)
_JDK_VERSION = re.compile(r"(?:jdk|java|jre)[^0-9]{0,8}(\d+(?:\.\d+){0,2})", re.IGNORECASE)


class Spring4Shell(BaseChecker):
    name = "web/spring4shell"
    description = "Spring MVC/WebFlux on a WAR with JDK 9+ (Spring4Shell)"
    severity = Severity.CRITICAL
    references = ["CVE-2022-22965", "Spring Framework 5.3.0-5.3.17, 5.2.0-5.2.19"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("PROBE_ACTUATOR", "Query the Actuator endpoints (read-only)",
               default=True),
    ]

    def check(self) -> CheckResult:
        fixed_table = table(self.name, "fixed")
        fixed_versions = fixed_table.branch_map()
        min_jdk = int(table(self.name, "min_jdk").values)
        caveat = fixed_table.caveat()

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls)
        evidence: list[str] = []
        details: dict[str, object] = {
            "base": base, "tech_headers": tech_hints(page.headers)
        }

        blob = " ".join([
            *(f"{k}: {v}" for k, v in page.headers.items()), page.body[:6000]
        ]).lower()

        markers = [m for m in SPRING_MARKERS if m in blob]
        if markers:
            evidence.append(f"Spring artefacts: {', '.join(markers)}")
        details["spring_markers"] = markers

        tomcat = [m for m in TOMCAT_MARKERS if m in blob]
        if tomcat:
            evidence.append(f"signs of Tomcat: {', '.join(tomcat)}")
        details["tomcat_markers"] = tomcat

        # Actuator: the most reliable source of the version, and it is read
        # without touching the data binding at all.
        spring_version = None
        boot_version = None
        jdk_version = None
        actuator: list[str] = []
        if self.get("PROBE_ACTUATOR"):
            spring_version, boot_version, jdk_version, actuator = self._probe_actuator(
                base, timeout, tls
            )
            if actuator:
                evidence.append(f"Actuator endpoints reachable: {', '.join(actuator)}")
                markers.append("actuator")
        details["actuator"] = actuator

        if spring_version is None:
            if match := _SPRING_VERSION.search(blob):
                spring_version = parse_version(match.group(1))
                evidence.append(f"Spring Framework version from markup: {match.group(1)}")
        if boot_version is None:
            if match := _BOOT_VERSION.search(blob):
                boot_version = match.group(1)
        if jdk_version is None:
            if match := _JDK_VERSION.search(blob):
                jdk_version = parse_version(match.group(1))
                evidence.append(f"JDK version from markup: {match.group(1)}")

        # The deployment shape: a context path suggests a WAR.
        war = self._looks_like_war(base, page, timeout, tls)
        details["likely_deployment"] = war
        evidence.append(f"likely deployment shape: {war}")

        if not markers and not tomcat:
            return self.safe("no sign of Spring or Tomcat", details=details)

        # --- assessment of the three conditions ---------------------------
        unverifiable: list[str] = [caveat] if caveat else []

        if spring_version:
            dotted = ".".join(map(str, spring_version))
            details["spring_version"] = dotted
            evidence.append(f"Spring Framework {dotted}")
            branch = spring_version[:2]
            if branch in fixed_versions:
                if not version_lt(spring_version, fixed_versions[branch]):
                    return self.unconfirmed_fix(
                        f"Spring {dotted} >= "
                        f"{'.'.join(map(str, fixed_versions[branch]))}",
                        claim=f"the application reports Spring Framework {dotted}",
                        evidence=evidence, details=details,
                    )
                evidence.append(
                    f"{dotted} < {'.'.join(map(str, fixed_versions[branch]))}: "
                    "affected branch"
                )
            elif version_lt(spring_version, LEGACY_BELOW):
                evidence.append(f"{dotted} is on an earlier, unmaintained branch")
            else:
                return self.safe(
                    f"Spring {dotted} is outside the affected branches",
                    evidence=evidence, details=details,
                )
        else:
            note = ("the Spring Framework version (affected are 5.3.0-5.3.17 and "
                    "5.2.0-5.2.19) -- readable from Actuator or the build manifest")
            if boot_version:
                # Boot does not compare against the CVE ranges: it must be translated.
                details["spring_boot_version"] = boot_version
                evidence.append(
                    f"Spring Boot {boot_version} (this is NOT the Framework "
                    "version: derive it from that release's BOM)"
                )
                note += (f" -- Boot {boot_version} detected, trace back to the "
                         "Framework it ships")
            unverifiable.append(note)

        if jdk_version:
            details["jdk_version"] = ".".join(map(str, jdk_version))
            major = jdk_version[0] if jdk_version[0] != 1 else jdk_version[1]
            details["jdk_major"] = major
            if major < min_jdk:
                return self.safe(
                    f"JDK {major}: the exploit path requires JDK {min_jdk}+ "
                    "(the Module class does not exist on JDK 8)",
                    evidence=evidence, details=details,
                )
            evidence.append(f"JDK {major}: >= {min_jdk}, precondition met")
        else:
            unverifiable.append(
                "the JDK version: on JDK 8 the classic path does not apply "
                "(it needs the Module class, introduced in JDK 9)"
            )

        if war == "boot-jar":
            return self.suspected(
                "Spring Boot as an executable JAR with embedded Tomcat: reduced "
                "risk on the classic path, not zero",
                evidence=evidence, details=details, severity=Severity.MEDIUM,
                unverifiable=[*unverifiable,
                              OpenItem(
                                  "the presence of a controller with POJO data "
                                  "binding reachable from outside",
                                  "grep -rnE "
                                  "'@(Request|Get|Post)Mapping' src/main/java "
                                  "| head",
                              )],
            )
        if war == "war-on-tomcat":
            return self.suspected(
                "Spring on a WAR in Tomcat: the deployment shape required by the "
                "classic path is present",
                evidence=evidence, details=details,
                unverifiable=[*unverifiable,
                              OpenItem(
                                  "the presence of a controller with POJO data "
                                  "binding reachable from outside",
                                  "grep -rnE "
                                  "'@(Request|Get|Post)Mapping' src/main/java "
                                  "| head",
                              )],
            )
        return self.suspected(
            "Spring detected, deployment shape undetermined",
            evidence=evidence, details=details, severity=Severity.MEDIUM,
            unverifiable=[*unverifiable,
                          "the deployment shape (WAR on Tomcat vs executable JAR)",
                          "the presence of a controller with POJO data binding"],
        )

    # --- helpers ----------------------------------------------------------
    def _probe_actuator(
        self, base: str, timeout: float, tls: bool
    ) -> tuple[tuple[int, ...] | None, str | None, tuple[int, ...] | None, list[str]]:
        """Read the Framework, Boot and JDK versions from the Actuator endpoints."""
        spring = jdk = None
        boot: str | None = None
        found: list[str] = []
        for path in ACTUATOR_PATHS:
            resp = get(base + path, timeout=timeout, verify_tls=tls)
            if resp.status not in (200, 401, 403):
                continue
            found.append(f"{path} ({resp.status})")
            if resp.status != 200:
                continue  # protected: it exists but is not readable
            if spring is None:
                if match := _SPRING_VERSION.search(resp.body):
                    spring = parse_version(match.group(1))
            if boot is None:
                if match := _BOOT_VERSION.search(resp.body):
                    boot = match.group(1)
            if jdk is None:
                # /actuator/env exposes java.version among the system properties
                match = re.search(r'"java\.version"[^}]{0,80}?"value"\s*:\s*"([\d._]+)"',
                                  resp.body)
                if match:
                    jdk = parse_version(match.group(1).replace("_", "."))
                elif m2 := _JDK_VERSION.search(resp.body):
                    jdk = parse_version(m2.group(1))
        return spring, boot, jdk, found

    def _looks_like_war(self, base: str, page, timeout: float, tls: bool) -> str:
        """Tell a WAR on Tomcat from an executable Boot JAR, by circumstantial signs.

        A WAR lives under a context path and Tomcat serves the root with its own
        page; a Boot JAR answers on the root with the Whitelabel Error Page.
        """
        body = page.body.lower()
        if "whitelabel error page" in body or page.header("x-application-context"):
            return "boot-jar"
        server = page.header("server").lower()
        if "apache-coyote" in server or "tomcat" in body:
            # Tomcat serving the root directly: typical of a deployed WAR (or of
            # bare Tomcat with a webapp in ROOT).
            return "war-on-tomcat"
        if page.status in (302, 301) and "/" in page.header("location", ""):
            return "undetermined"
        return "undetermined"
