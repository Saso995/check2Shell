"""Text4Shell (CVE-2022-42889) -- Apache Commons Text 1.5-1.9.

The mere presence of the library is not enough: user-controlled input must reach
`StringSubstitutor.replace()` / `replaceIn()`, and reaching RCE needs a JSR-223
engine on the classpath (Nashorn has been removed from modern JDKs, but JEXL or
third-party engines still work). None of that is observable remotely, so the
checker has three modes:

  * MODE=remote -- Java stack fingerprint only: a low-confidence outcome.
  * MODE=local  -- looks for commons-text-*.jar under SCAN_PATH and reads its
    version from the filename or the MANIFEST, also reporting any scripting
    engines sitting next to it.
  * MODE=logs   -- looks for *attempt* patterns in the logs (${script:, ${dns:,
    ${url:, ${file:): it does not say you are vulnerable, it says someone tried.

In no mode is `${script:javascript:...}` or anything like it ever sent.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import Path

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, parse_version, tech_hints
from ...core.http import get
from ...core.result import CheckResult, Severity
from ...core.versiondata import table

# The affected range lives in data/versions.json.

#: dangerous interpolation prefixes, used to look for *attempts* in the logs
ATTACK_PREFIXES = ("${script:", "${dns:", "${url:", "${file:")

#: JSR-223 engines that make code execution reachable
SCRIPT_ENGINES = ("nashorn", "jexl", "groovy", "rhino", "js-engine", "graal")

#: signs of a Java stack, for remote mode
JAVA_MARKERS = ("jsessionid", "apache-coyote", "tomcat", "jetty", "spring",
                "struts", "wildfly", "jboss", "undertow")

_JAR_NAME = re.compile(r"commons-text-(\d+\.\d+(?:\.\d+)?)\.jar", re.IGNORECASE)
_MANIFEST_VERSION = re.compile(r"Implementation-Version:\s*([\d.]+)")


class Text4Shell(BaseChecker):
    name = "misc/text4shell"
    description = "Apache Commons Text 1.5-1.9 interpolating external input"
    severity = Severity.HIGH
    references = ["CVE-2022-42889", "Apache Commons Text 1.5-1.9"]
    authors = ["Salvatore Bova"]
    options = [
        Option("MODE", "remote, local (classpath scan) or logs", default="remote"),
        Option("PATH", "Page to analyse in remote mode", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("SCAN_PATH", "Directories to scan in MODE=local",
               default="/opt:/usr/share/java:/var/lib"),
        Option("LOG_PATH", "Log file or directory to analyse in MODE=logs",
               default="/var/log"),
        Option("MAX_FILES", "Cap on files analysed per mode", default=20000),
    ]

    def check(self) -> CheckResult:
        rng = table(self.name, "affected_range")
        self._affected_from = tuple(rng.values["from"])
        self._fixed_at = tuple(rng.values["fixed_at"])
        self._table_caveat = rng.caveat()

        mode = str(self.get("MODE")).lower()
        if mode == "local":
            return self._check_local()
        if mode == "logs":
            return self._check_logs()
        if mode != "remote":
            return self.skipped(f"invalid MODE: {mode} (use remote, local or logs)")
        return self._check_remote()

    # --- remote -----------------------------------------------------------
    def _check_remote(self) -> CheckResult:
        base = base_url(self.get("TARGET"))
        page = get(base + self.get("PATH"), timeout=self.get("TIMEOUT"),
                   verify_tls=self.get("VERIFY_TLS"))
        blob = " ".join([
            *(f"{k}: {v}" for k, v in page.headers.items()), page.body[:4000]
        ]).lower()
        markers = [m for m in JAVA_MARKERS if m in blob]
        details = {"mode": "remote", "java_markers": markers,
                   "tech_headers": tech_hints(page.headers)}

        if not markers:
            return self.safe("no sign of a Java stack", details=details)
        return self.suspected(
            "Java stack detected; the presence of Commons Text is not observable "
            "remotely",
            evidence=[f"signs of a Java stack: {', '.join(markers)}"],
            details=details, severity=Severity.LOW,
            unverifiable=[
                f"the presence and version of commons-text (affected "
                f"{'.'.join(map(str, self._affected_from))}-"
                f"{'.'.join(map(str, self._fixed_at))} exclusive) -- "
                "use 'MODE local' on the host or read the dependency list",
                "that user input reaches StringSubstitutor.replace()/replaceIn() "
                "-- this must be settled by reading the code",
                "the presence of a JSR-223 engine on the classpath",
            ],
        )

    # --- local: classpath -------------------------------------------------
    def _check_local(self) -> CheckResult:
        roots = [Path(p) for p in str(self.get("SCAN_PATH")).split(":") if p]
        existing = [r for r in roots if r.exists()]
        details: dict[str, object] = {"mode": "local",
                                      "roots": [str(r) for r in existing]}
        if not existing:
            return self.skipped(
                f"none of the roots exist: {self.get('SCAN_PATH')}",
                details=details,
            )

        jars: list[dict[str, object]] = []
        engines: list[str] = []
        scanned = 0
        limit = int(self.get("MAX_FILES"))
        for root in existing:
            for path in root.rglob("*.jar"):
                scanned += 1
                if scanned > limit:
                    break
                lower = path.name.lower()
                if match := _JAR_NAME.search(lower):
                    jars.append(self._inspect_jar(path, match.group(1)))
                elif any(e in lower for e in SCRIPT_ENGINES):
                    engines.append(str(path))
        details["jars_scanned"] = scanned
        details["commons_text"] = jars
        details["scripting_engines"] = engines

        if not jars:
            return self.safe(
                f"no commons-text-*.jar under {', '.join(map(str, existing))} "
                f"({scanned} jars examined)",
                details=details,
            )

        evidence = [
            f"{j['path']}: version {j['version']}"
            + (" (from the MANIFEST)" if j["from_manifest"] else " (from the filename)")
            for j in jars
        ]
        if engines:
            evidence.append(f"scripting engines present: {', '.join(engines[:5])}")

        affected = [j for j in jars if self._is_affected(j["version"])]
        if not affected:
            return self.safe(
                "the commons-text versions found are outside the affected "
                f"{'.'.join(map(str, self._affected_from))}-"
                f"{'.'.join(map(str, self._fixed_at))} range",
                evidence=evidence, details=details,
            )

        versions = ", ".join(str(j["version"]) for j in affected)
        unverifiable = [
            "that user input reaches StringSubstitutor.replace()/replaceIn() -- "
            "the mere presence of the jar is not exploitability",
            *([self._table_caveat] if self._table_caveat else []),
        ]
        if not engines:
            unverifiable.append(
                "the presence of a JSR-223 engine on the classpath: none found "
                "next to the jars, and without one ${script:} does not reach RCE"
            )
        return self.suspected(
            f"commons-text {versions} in the affected range",
            evidence=evidence, details=details,
            severity=Severity.HIGH if engines else Severity.MEDIUM,
            unverifiable=unverifiable,
        )

    def _inspect_jar(self, path: Path, name_version: str) -> dict[str, object]:
        """Prefer the MANIFEST version: the filename can lie."""
        version, from_manifest = name_version, False
        try:
            with zipfile.ZipFile(path) as zf:
                manifest = zf.read("META-INF/MANIFEST.MF").decode(errors="replace")
            if match := _MANIFEST_VERSION.search(manifest):
                version, from_manifest = match.group(1), True
        except (OSError, KeyError, zipfile.BadZipFile):
            pass
        return {"path": str(path), "version": version, "from_manifest": from_manifest}

    def _is_affected(self, version: str) -> bool:
        parsed = parse_version(version)
        if parsed is None:
            return False
        padded = parsed + (0,) * (3 - len(parsed))
        return self._affected_from <= padded[:2] and padded < self._fixed_at

    # --- logs: attempts ---------------------------------------------------
    def _check_logs(self) -> CheckResult:
        root = Path(str(self.get("LOG_PATH")))
        details: dict[str, object] = {"mode": "logs", "root": str(root)}
        if not root.exists():
            return self.skipped(f"log path does not exist: {root}", details=details)

        files = [root] if root.is_file() else [
            p for p in root.rglob("*") if p.is_file() and not p.name.endswith(".gz")
        ]
        hits: list[str] = []
        scanned = 0
        limit = int(self.get("MAX_FILES"))
        for path in files:
            if scanned >= limit:
                break
            scanned += 1
            try:
                with path.open("r", errors="replace") as fh:
                    for number, line in enumerate(fh, 1):
                        prefixes = [p for p in ATTACK_PREFIXES if p in line]
                        if prefixes:
                            hits.append(f"{path}:{number}: {', '.join(prefixes)} in "
                                        f"{line.strip()[:160]}")
                        if len(hits) >= 50:
                            break
            except (OSError, UnicodeError):
                continue
            if len(hits) >= 50:
                break

        details["files_scanned"] = scanned
        details["occurrences"] = len(hits)
        if not hits:
            return self.safe(
                f"no interpolation pattern in the logs ({scanned} files analysed)",
                details=details,
            )
        # An attempt in the logs says nothing about the outcome: it is an
        # indicator, not a verdict on the vulnerability.
        return self.suspected(
            f"{len(hits)} log lines contain interpolation patterns "
            f"({', '.join(ATTACK_PREFIXES)})",
            evidence=hits[:10], details=details,
            unverifiable=[
                "whether the attempts had any effect: the log records the "
                "request, not the outcome -- correlate with outbound traffic",
                "the presence and version of commons-text (use MODE=local)",
            ],
        )
