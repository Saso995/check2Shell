"""Detect version control directories exposed on the webroot."""
from __future__ import annotations

from ...core.checker import BaseChecker, Option
from ...core.http import get
from ...core.result import CheckResult, Severity

# path -> signature confirming real content (not an SPA that 200s on everything)
PROBES = {
    "/.git/HEAD": "ref:",
    "/.svn/entries": "",
    "/.hg/requires": "",
}


class ExposedVCS(BaseChecker):
    name = "web/exposed_vcs"
    description = ".git/.svn/.hg metadata reachable over HTTP"
    severity = Severity.HIGH
    references = ["CWE-527"]
    authors = ["Salvatore Bova"]
    options = [Option("VERIFY_TLS", "Validate the TLS certificate", default=False)]

    def check(self) -> CheckResult:
        base = self.get("TARGET").rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = "https://" + base

        found, evidence = [], []
        for path, signature in PROBES.items():
            resp = get(base + path, timeout=self.get("TIMEOUT"),
                       verify_tls=self.get("VERIFY_TLS"))
            if resp.status != 200:
                continue
            snippet = resp.body[:80].strip().replace("\n", " ")
            if signature and signature not in resp.body[:200].lower():
                # 200 but an incoherent body: likely a catch-all, not confirmed
                evidence.append(f"{path}: 200 but incoherent content ({snippet!r})")
                continue
            found.append(path)
            evidence.append(f"{path}: 200, body starts with {snippet!r}")

        if found:
            return self.vulnerable(
                f"VCS metadata exposed: {', '.join(found)}",
                evidence=evidence,
                details={"paths": found, "base": base},
            )
        if evidence:
            return self.potential(
                "inconclusive 200 responses, manual verification advised",
                evidence=evidence,
            )
        return self.safe("no VCS path reachable")
