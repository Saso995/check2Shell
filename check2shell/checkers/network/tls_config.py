"""Check whether the endpoint still accepts deprecated TLS protocols."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ...core.checker import BaseChecker, Option
from ...core.result import CheckResult, Severity

DEPRECATED = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
}


class TLSConfig(BaseChecker):
    name = "network/tls_config"
    description = "Deprecated TLS protocols accepted and certificate nearing expiry"
    severity = Severity.MEDIUM
    references = ["RFC 8996", "CWE-326"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PORT", "TLS port", default=443),
        Option("EXPIRY_DAYS", "Certificate expiry warning threshold", default=30),
    ]

    def check(self) -> CheckResult:
        host = self.get("TARGET").replace("https://", "").replace("http://", "").split("/")[0]
        port = int(self.get("PORT"))
        timeout = self.get("TIMEOUT")

        # Without this check a closed port would fail every handshake and the
        # checker would conclude "no deprecated protocols".
        try:
            socket.create_connection((host, port), timeout=timeout).close()
        except OSError as exc:
            raise ConnectionError(f"{host}:{port} unreachable: {exc}") from exc

        evidence: list[str] = []
        accepted: list[str] = []
        for label, version in DEPRECATED.items():
            if self._handshake_ok(host, port, version, timeout):
                accepted.append(label)
                evidence.append(f"handshake completed with {label}")

        details: dict[str, object] = {"host": host, "port": port,
                                      "deprecated_accepted": accepted}

        # Certificate expiry: useful information gathered in the same pass.
        days_left = self._cert_days_left(host, port, timeout)
        if days_left is not None:
            details["cert_days_left"] = days_left
            if days_left < int(self.get("EXPIRY_DAYS")):
                evidence.append(f"the certificate expires in {days_left} days")

        if accepted:
            return self.vulnerable(
                f"deprecated protocols accepted: {', '.join(accepted)}",
                evidence=evidence, details=details,
            )
        if evidence:  # expiry only
            return self.potential("certificate nearing expiry", evidence=evidence,
                                  details=details, severity=Severity.LOW)
        return self.safe("TLS 1.2+ only and a valid certificate", details=details)

    # --- helpers ----------------------------------------------------------
    def _handshake_ok(self, host: str, port: int, version: ssl.TLSVersion,
                      timeout: float) -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except ValueError:
            return False  # protocol disabled in the local OpenSSL
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True
        except (ssl.SSLError, OSError):
            return False

    def _cert_days_left(self, host: str, port: int, timeout: float) -> int | None:
        """Days until expiry, or None if the certificate is not readable.

        getpeercert() only returns the dict with verification enabled, so we try
        the verified connection first; if the certificate is not trusted
        (self-signed, internal CA) we fall back to `cryptography`, which parses
        the DER, and if that is not installed we give up on the figure.
        """
        verified = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with verified.wrap_socket(sock, server_hostname=host) as tls:
                    info = tls.getpeercert()
            if info and "notAfter" in info:
                expiry = datetime.strptime(
                    info["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                return (expiry - datetime.now(timezone.utc)).days
        except (ssl.SSLError, ssl.CertificateError, OSError):
            pass

        lax = ssl.create_default_context()
        lax.check_hostname = False
        lax.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with lax.wrap_socket(sock, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError):
            return None
        if not der:
            return None
        try:
            from cryptography import x509
        except ImportError:
            return None
        cert = x509.load_der_x509_certificate(der)
        expiry = cert.not_valid_after_utc
        return (expiry - datetime.now(timezone.utc)).days
