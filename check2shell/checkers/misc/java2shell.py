"""Java2Shell / Java4Shell (CVE-2026-114938) -- AVX-512 VBMI accelerated Base64.

The three preconditions (JDK 17.0.6+, a CPU with AVX-512 VBMI, Base64 decoding
of external input) are almost all invisible remotely. This checker works on two
levels:

  * MODE=remote -- fingerprints the Java stack and, when exposed, the version;
    it always reports a suspicion with the missing preconditions listed.
  * MODE=local  -- to be run *on the host* (agent mode): reads the installed
    JDK version, the CPU flags and the JVM's effective `UseAVX` level,
    settling the first two preconditions and the advertised mitigation.

    `-XX:UseAVX=2` is the vendor mitigation: it restricts HotSpot to AVX2, and
    the vulnerable Base64 intrinsic can only be selected at AVX-512 level
    (UseAVX=3). The JDK default reflects the host CPU, so the flag that really
    matters is an explicit override on the *running* JVMs -- a machine with
    AVX-512 whose services all start with `-XX:UseAVX=2` is mitigated, and that
    is only visible in their command lines.

In neither mode is malicious Base64 ever sent.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, parse_version, tech_hints, version_lt
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

# Version thresholds live in data/versions.json.
#: the CPU flag the vulnerable path requires
CPU_FLAG = "avx512_vbmi"

#: headers and artefacts that give away a Java stack
JAVA_MARKERS = (
    "jsessionid", "apache-coyote", "tomcat", "jetty", "wildfly", "jboss",
    "glassfish", "weblogic", "spring", "undertow", "servlet",
)
_JAVA_VERSION = re.compile(r"(?:jdk|java|openjdk)[^0-9]{0,8}(\d+(?:\.\d+){0,3})",
                           re.IGNORECASE)
#: -XX:UseAVX=N, wherever it was set
_USEAVX_ARG = re.compile(r"-XX:UseAVX=(\d+)")


class Java2Shell(BaseChecker):
    name = "misc/java2shell"
    description = "AVX-512 accelerated Base64 decoding on an affected JDK (Java4Shell)"
    # Remotely you only get a weak hint: the severity reflects that.
    severity = Severity.MEDIUM
    references = ["CVE-2026-114938"]
    authors = ["Salvatore Bova"]
    options = [
        Option("MODE", "remote (HTTP fingerprint) or local (agent on the host)",
               default="remote"),
        Option("PATH", "Page to analyse in remote mode", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("JAVA_BIN", "java executable to query in local mode",
               default="java"),
        Option("SCAN_PROCESSES",
               "In local mode, inspect running JVMs for a -XX:UseAVX override",
               default=True),
    ]

    def check(self) -> CheckResult:
        affected = table(self.name, "affected")
        self._min_affected = tuple(affected.values["min_version"])
        self._branches = tuple(affected.values["branches"])
        self._avx512_level = int(
            table(self.name, "mitigation").values["useavx_avx512_level"]
        )
        self._table_caveat = affected.caveat()

        mode = str(self.get("MODE")).lower()
        if mode == "local":
            return self._check_local()
        if mode != "remote":
            return self.skipped(f"invalid MODE: {mode} (use remote or local)")
        return self._check_remote()

    # --- remote -----------------------------------------------------------
    def _check_remote(self) -> CheckResult:
        base = base_url(self.get("TARGET"))
        page = get(base + self.get("PATH"), timeout=self.get("TIMEOUT"),
                   verify_tls=self.get("VERIFY_TLS"))

        evidence: list[str] = []
        details: dict[str, object] = {
            "mode": "remote", "tech_headers": tech_hints(page.headers)
        }

        blob = " ".join([
            *(f"{k}: {v}" for k, v in page.headers.items()), page.body[:4000]
        ]).lower()
        markers = [m for m in JAVA_MARKERS if m in blob]
        if markers:
            evidence.append(f"signs of a Java stack: {', '.join(markers)}")
        details["java_markers"] = markers

        version = None
        for header in ("x-powered-by", "server"):
            if match := _JAVA_VERSION.search(page.header(header)):
                version = parse_version(match.group(1))
                evidence.append(f"version from the {header} header: {page.header(header)}")
                break
        if version:
            details["java_version"] = ".".join(map(str, version))

        if not markers and not version:
            return self.safe("no sign of a Java stack", details=details)

        unverifiable = [
            OpenItem(
                f"CPU support for {CPU_FLAG} (AVX-512 VBMI): NOT determinable "
                "remotely -- needs 'MODE local' on the host, or inventory data",
                f"grep -o {CPU_FLAG} /proc/cpuinfo | head -1; "
                "java -XX:+PrintFlagsFinal -version | grep ' UseAVX '",
            ),
            "that the application decodes Base64 coming from external input "
            "(Basic Auth, JWT, uploads) on the accelerated path",
            *([self._table_caveat] if self._table_caveat else []),
        ]
        if version is None:
            branches = "/".join(str(b) for b in self._branches)
            unverifiable.insert(0, OpenItem(
                f"the JDK version (affected branches {branches} from "
                f"{'.'.join(map(str, self._min_affected))})",
                "java -version 2>&1 | head -1",
            ))
            return self.suspected(
                "Java stack detected; none of the three preconditions can be "
                "confirmed remotely",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=unverifiable,
            )

        in_range = version[0] in self._branches and not version_lt(
            version, self._min_affected)
        details["affected_branch"] = in_range
        if not in_range:
            return self.unconfirmed_fix(
                f"JDK {details['java_version']} is outside the affected branches",
                claim=f"a response header reports JDK {details['java_version']}",
                evidence=evidence, details=details,
            )
        return self.suspected(
            f"JDK {details['java_version']} is in an affected branch",
            evidence=evidence, details=details, unverifiable=unverifiable,
        )

    # --- local (agent) ----------------------------------------------------
    def _check_local(self) -> CheckResult:
        evidence: list[str] = []
        details: dict[str, object] = {"mode": "local"}

        version, raw = self._local_java_version()
        if version is None:
            return self.skipped(
                f"no JDK could be queried ({self.get('JAVA_BIN')}): {raw}",
                details=details,
            )
        details["java_version"] = ".".join(map(str, version))
        evidence.append(f"java -version: {raw}")

        flags = self._cpu_flags()
        has_flag = CPU_FLAG in flags
        details["avx512_vbmi"] = has_flag
        evidence.append(
            f"CPU flag {CPU_FLAG}: {'present' if has_flag else 'absent'}"
        )

        jdk_affected = version[0] in self._branches and not version_lt(
            version, self._min_affected)
        details["affected_branch"] = jdk_affected

        # Two preconditions out of three are now settled: if either is false, done.
        if not jdk_affected:
            return self.safe(
                f"JDK {details['java_version']}: outside the affected "
                "branches/versions",
                evidence=evidence, details=details,
            )
        if not has_flag:
            return self.safe(
                f"the CPU does not expose {CPU_FLAG}: the accelerated path is "
                "not active",
                evidence=evidence, details=details,
            )
        # --- the mitigation: can HotSpot reach AVX-512 at all? -------------
        level, origin = self._jvm_useavx()
        if level is not None:
            details["jvm_useavx"] = level
            details["jvm_useavx_origin"] = origin
            evidence.append(
                f"JDK default UseAVX={level} ({origin}); the vulnerable "
                f"intrinsic needs >= {self._avx512_level}"
            )
            if level < self._avx512_level:
                return self.safe(
                    f"HotSpot runs at UseAVX={level}, below the AVX-512 level "
                    f"{self._avx512_level}: the Base64 intrinsic cannot be "
                    "selected",
                    evidence=evidence, details=details,
                )

        scanned = bool(self.get("SCAN_PROCESSES"))
        procs = self._java_processes() if scanned else []
        # Only record the key when a scan actually happened: an empty list would
        # otherwise read as "scanned, found nothing".
        details["java_processes"] = procs if scanned else "not scanned"
        if procs:
            exposed = [p for p in procs
                       if p["useavx"] is None or p["useavx"] >= self._avx512_level]
            for p in procs:
                shown = p["useavx"] if p["useavx"] is not None else "unset"
                evidence.append(
                    f"pid {p['pid']}: UseAVX={shown} ({p['source']}) "
                    f"-- {p['cmdline']}"
                )
            if not exposed:
                return self.safe(
                    f"every running JVM ({len(procs)}) starts below UseAVX "
                    f"{self._avx512_level}: the mitigation is in place",
                    evidence=evidence, details=details,
                )
            return self.suspected(
                f"{len(exposed)} of {len(procs)} running JVMs can reach AVX-512 "
                f"(UseAVX unset or >= {self._avx512_level})",
                evidence=evidence, details=details, severity=Severity.HIGH,
                unverifiable=[
                    "that those applications decode Base64 from external input "
                    "on the accelerated path (settle it by reading the code)",
                    *([self._table_caveat] if self._table_caveat else []),
                ],
            )

        return self.suspected(
            f"JDK {details['java_version']} on a CPU with {CPU_FLAG} and no "
            "UseAVX mitigation: every precondition this host controls is met",
            evidence=evidence, details=details, severity=Severity.HIGH,
            unverifiable=[
                "that the application decodes Base64 from external input on the "
                "accelerated path (this must be settled by reading the code)",
                "whether the service JVMs start with -XX:UseAVX=2: "
                + ("no running JVM was found to inspect"
                   if scanned else "process scanning is disabled"),
                *([self._table_caveat] if self._table_caveat else []),
            ],
        )

    # --- JVM introspection ------------------------------------------------
    def _jvm_useavx(self) -> tuple[int | None, str]:
        """Effective UseAVX of a fresh JVM, and where the value came from.

        `default` means HotSpot picked it from the CPU; `command line` means
        something set it explicitly.
        """
        binary = str(self.get("JAVA_BIN"))
        try:
            proc = subprocess.run(
                [binary, "-XX:+PrintFlagsFinal", "-version"],
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return None, "could not query the JVM"
        for line in (proc.stdout or "").splitlines():
            if " UseAVX " not in line:
                continue
            match = re.search(r"UseAVX\s*=\s*(\d+)", line)
            if not match:
                continue
            origin = "default"
            if "{command line}" in line:
                origin = "command line"
            elif "{ergonomic}" in line:
                origin = "ergonomic"
            return int(match.group(1)), origin
        return None, "UseAVX not reported by this JVM"

    def _java_processes(self) -> list[dict[str, object]]:
        """Running JVMs and any -XX:UseAVX they were started with.

        An override can arrive on the command line or through
        JAVA_TOOL_OPTIONS / JDK_JAVA_OPTIONS / _JAVA_OPTIONS, so all of them are
        inspected. Processes we cannot read are skipped rather than guessed at.
        """
        out: list[dict[str, object]] = []
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return out
        for entry in sorted(proc_root.iterdir()):
            if not entry.name.isdigit():
                continue
            try:
                argv = (entry / "cmdline").read_bytes().decode(
                    errors="replace").split("\x00")
            except OSError:
                continue  # gone, or not ours to read
            if not argv or not argv[0]:
                continue
            if "java" not in Path(argv[0]).name:
                continue

            level, source = None, "no override"
            for arg in argv:
                if match := _USEAVX_ARG.search(arg):
                    level, source = int(match.group(1)), "command line"
            if level is None:
                try:
                    environ = (entry / "environ").read_bytes().decode(
                        errors="replace").split("\x00")
                except OSError:
                    environ = []
                for item in environ:
                    name, _, value = item.partition("=")
                    if name in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS",
                                "_JAVA_OPTIONS"):
                        if match := _USEAVX_ARG.search(value):
                            level, source = int(match.group(1)), name
            out.append({
                "pid": int(entry.name),
                "useavx": level,
                "source": source,
                "cmdline": " ".join(a for a in argv if a)[:120],
            })
        return out

    def _local_java_version(self) -> tuple[tuple[int, ...] | None, str]:
        binary = str(self.get("JAVA_BIN"))
        if shutil.which(binary) is None and not Path(binary).is_file():
            return None, "executable not found"
        try:
            proc = subprocess.run(
                [binary, "-version"], capture_output=True, text=True, timeout=20,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"{type(exc).__name__}: {exc}"
        # `java -version` writes to stderr in the historical versions.
        raw = (proc.stderr or proc.stdout or "").strip().splitlines()
        line = raw[0] if raw else ""
        match = re.search(r"\"(\d+(?:\.\d+){0,3})", line) or _JAVA_VERSION.search(line)
        if not match:
            return None, line or "output could not be interpreted"
        return parse_version(match.group(1)), line

    def _cpu_flags(self) -> set[str]:
        """Local CPU flags. Empty on platforms without /proc/cpuinfo."""
        path = Path("/proc/cpuinfo")
        if not path.is_file():
            return set()
        for line in path.read_text(errors="replace").splitlines():
            if line.lower().startswith("flags"):
                return set(line.split(":", 1)[1].split())
        return set()
