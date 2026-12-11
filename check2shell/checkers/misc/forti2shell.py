"""Forti2Shell (CVE-2026-121529) -- FortiClient on the endpoint.

This vulnerability hits the **client**, not a listening service, and it requires
the user to visit a malicious page. There is therefore nothing to query
remotely: the checker works on the host (agent mode), reads the installed
FortiClient version and compares it with the affected ranges.

The most this check can ever assert is "an affected client version is present":
the outcome does not depend on us but on a user being lured into visiting a
page, which the framework does not and must not attempt.
"""
from __future__ import annotations

import plistlib
import re
import sys
from pathlib import Path

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import parse_version
from ...core.result import CheckResult, Severity
from ...core.versiondata import table

# Affected ranges live in data/versions.json.

#: known installation paths on macOS
MAC_PLISTS = (
    "/Applications/FortiClient.app/Contents/Info.plist",
    "/Library/Application Support/Fortinet/FortiClient/Info.plist",
)
#: known paths on Windows (when the filesystem is mounted, or we run on Windows)
WINDOWS_DIRS = (
    r"C:\Program Files\Fortinet\FortiClient",
    r"C:\Program Files (x86)\Fortinet\FortiClient",
)
WINDOWS_REG_KEYS = (
    r"SOFTWARE\Fortinet\FortiClient",
    r"SOFTWARE\WOW6432Node\Fortinet\FortiClient",
)

_VERSION_IN_TEXT = re.compile(r"(\d+\.\d+\.\d+)")


class Forti2Shell(BaseChecker):
    name = "misc/forti2shell"
    description = "FortiClient at an affected version on the endpoint (Forti2Shell)"
    severity = Severity.HIGH
    references = [
        "CVE-2026-121529",
        "FortiClientMac 7.4.0-7.4.7, FortiClientWindows 7.4.0-7.4.7 and 7.2.0-7.2.14",
    ]
    authors = ["Salvatore Bova"]
    options = [
        # TARGET stays required for consistency, but locally it is only a label
        # for the report: no request is ever sent.
        Option("MODE", "local (the only one supported: the vuln is client-side)",
               default="local"),
        Option("ROOT", "Filesystem prefix to inspect (e.g. a mounted disk)",
               default=""),
    ]

    def check(self) -> CheckResult:
        ranges = table(self.name, "affected")
        self._affected = {
            platform: [(tuple(lo), tuple(hi)) for lo, hi in bands]
            for platform, bands in ranges.values.items()
        }
        self._table_caveat = ranges.caveat()

        mode = str(self.get("MODE")).lower()
        if mode != "local":
            return self.skipped(
                "this vulnerability is client-side and requires user "
                "interaction: it is not remotely detectable, use MODE=local "
                "on the endpoint",
                details={"mode": mode},
            )

        root = str(self.get("ROOT"))
        findings: list[dict[str, object]] = []
        findings.extend(self._scan_macos(root))
        findings.extend(self._scan_windows(root))

        details: dict[str, object] = {
            "mode": "local",
            "host_platform": sys.platform,
            "root": root or "/",
            "installations": findings,
        }

        if not findings:
            return self.safe(
                "no FortiClient installation found on the known paths",
                details=details,
            )

        evidence = [
            f"{f['platform']}: version {f['version']} from {f['source']}"
            for f in findings
        ]
        affected = [f for f in findings if f["affected"]]
        if not affected:
            return self.safe(
                "the FortiClient versions found are outside the affected ranges",
                evidence=evidence, details=details,
            )

        versions = ", ".join(f"{f['platform']} {f['version']}" for f in affected)
        return self.suspected(
            f"FortiClient at an affected version is present: {versions}",
            evidence=evidence, details=details,
            unverifiable=[
                "whether a user gets lured into visiting a malicious page: "
                "exploitation requires interaction and the framework does not "
                "solicit it -- the version being present is NOT a compromise",
                "any mitigations applied through EMS policy or GPO",
                *([self._table_caveat] if self._table_caveat else []),
            ],
        )

    # --- macOS ------------------------------------------------------------
    def _scan_macos(self, root: str) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for plist in MAC_PLISTS:
            path = Path(root + plist) if root else Path(plist)
            if not path.is_file():
                continue
            try:
                with path.open("rb") as fh:
                    data = plistlib.load(fh)
            except (OSError, plistlib.InvalidFileException):
                continue
            raw = str(data.get("CFBundleShortVersionString")
                      or data.get("CFBundleVersion") or "")
            version = parse_version(raw)
            if version:
                out.append(self._entry("macos", version, raw, str(path)))
        return out

    # --- Windows ----------------------------------------------------------
    def _scan_windows(self, root: str) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []

        # 1. the registry, only when we actually run on Windows
        if sys.platform == "win32":
            out.extend(self._scan_windows_registry())

        # 2. the filesystem: also useful from an analysis host with the disk mounted
        for directory in WINDOWS_DIRS:
            candidate = directory
            if root:
                # "C:\Program Files\..." -> "<root>/Program Files/..."
                candidate = root + directory[2:].replace("\\", "/")
            path = Path(candidate)
            if not path.is_dir():
                continue
            version, source = self._version_from_dir(path)
            if version:
                out.append(self._entry("windows", version, ".".join(map(str, version)),
                                       source))
        return out

    def _scan_windows_registry(self) -> list[dict[str, object]]:
        try:
            import winreg
        except ImportError:
            return []
        out: list[dict[str, object]] = []
        for key_path in WINDOWS_REG_KEYS:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                    raw, _ = winreg.QueryValueEx(key, "Version")
            except OSError:
                continue
            version = parse_version(str(raw))
            if version:
                out.append(self._entry("windows", version, str(raw),
                                       f"HKLM\\{key_path}\\Version"))
        return out

    def _version_from_dir(self, path: Path) -> tuple[tuple[int, ...] | None, str]:
        """Version from a version file or from a subdirectory name."""
        for name in ("version.txt", "FortiClient.ver", "fcconfig.ver"):
            candidate = path / name
            if candidate.is_file():
                try:
                    text = candidate.read_text(errors="replace")
                except OSError:
                    continue
                if match := _VERSION_IN_TEXT.search(text):
                    return parse_version(match.group(1)), str(candidate)
        for child in sorted(path.iterdir()) if path.is_dir() else []:
            if child.is_dir() and (match := _VERSION_IN_TEXT.fullmatch(child.name)):
                return parse_version(match.group(1)), str(child)
        return None, str(path)

    # --- assessment -------------------------------------------------------
    def _entry(
        self, platform: str, version: tuple[int, ...], raw: str, source: str
    ) -> dict[str, object]:
        padded = version + (0,) * (3 - len(version))
        affected = any(
            low <= padded[:3] <= high
            for low, high in self._affected.get(platform, [])
        )
        return {
            "platform": platform,
            "version": raw or ".".join(map(str, version)),
            "parsed": ".".join(map(str, padded[:3])),
            "source": source,
            "affected": affected,
        }
