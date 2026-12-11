"""Read the SSH banner and flag versions known to be outdated."""
from __future__ import annotations

import re
import socket

from ...core.checker import BaseChecker, Option
from ...core.result import CheckResult, Severity
from ...core.versiondata import table

# The currency floor lives in data/versions.json.


class SSHBanner(BaseChecker):
    name = "network/ssh_banner"
    description = "SSH server version from the handshake banner"
    severity = Severity.MEDIUM
    references = ["CWE-200"]
    authors = ["Salvatore Bova"]
    options = [Option("PORT", "SSH port", default=22)]

    def check(self) -> CheckResult:
        min_openssh = tuple(table(self.name, "min_supported").values)

        host = self.get("TARGET")
        port = int(self.get("PORT"))
        with socket.create_connection((host, port), timeout=self.get("TIMEOUT")) as sock:
            sock.settimeout(self.get("TIMEOUT"))
            banner = sock.recv(256).decode("utf-8", errors="replace").strip()

        if not banner.startswith("SSH-"):
            return self.potential(f"the service does not look like SSH: {banner[:60]!r}")

        details = {"banner": banner, "port": port}
        match = re.search(r"OpenSSH[_-](\d+)\.(\d+)", banner)
        if not match:
            return self.potential(
                f"non-OpenSSH banner, version needs manual review: {banner}",
                details=details,
            )

        version = (int(match.group(1)), int(match.group(2)))
        details["openssh_version"] = ".".join(map(str, version))
        if version < min_openssh:
            return self.vulnerable(
                f"OpenSSH {details['openssh_version']} is outdated "
                f"(expected >= {'.'.join(map(str, min_openssh))})",
                evidence=[f"banner: {banner}"],
                details=details,
            )
        return self.safe(f"OpenSSH {details['openssh_version']}", details=details)
