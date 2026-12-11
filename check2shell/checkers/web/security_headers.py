"""Check for the presence of HTTP security headers."""
from __future__ import annotations

from ...core.checker import BaseChecker, Option
from ...core.http import get
from ...core.result import CheckResult, Severity

# header -> why it matters
EXPECTED = {
    "strict-transport-security": "forces HTTPS on subsequent visits",
    "content-security-policy": "mitigates XSS and resource injection",
    "x-content-type-options": "blocks MIME sniffing",
    "x-frame-options": "mitigates clickjacking (when CSP frame-ancestors is absent)",
    "referrer-policy": "limits URL leakage through the Referer",
}


class SecurityHeaders(BaseChecker):
    name = "web/security_headers"
    description = "Missing or weak HTTP security headers"
    severity = Severity.LOW
    references = ["https://owasp.org/www-project-secure-headers/"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Path to request", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
    ]

    def check(self) -> CheckResult:
        url = self.get("TARGET").rstrip("/") + self.get("PATH")
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        resp = get(url, timeout=self.get("TIMEOUT"), verify_tls=self.get("VERIFY_TLS"))

        missing = [h for h in EXPECTED if h not in resp.headers]
        details = {"status": resp.status, "url": resp.url,
                   "present": [h for h in EXPECTED if h in resp.headers]}

        if not missing:
            return self.safe("every expected header is present", details=details)

        # A CSP with frame-ancestors makes X-Frame-Options redundant.
        csp = resp.header("content-security-policy")
        if "x-frame-options" in missing and "frame-ancestors" in csp:
            missing.remove("x-frame-options")
            if not missing:
                return self.safe("adequate coverage via CSP", details=details)

        sev = Severity.MEDIUM if len(missing) >= 3 else Severity.LOW
        return self.vulnerable(
            f"{len(missing)} security headers missing",
            evidence=[f"{h} absent -- {EXPECTED[h]}" for h in missing],
            details=details,
            severity=sev,
        )
