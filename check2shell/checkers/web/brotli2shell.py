"""Brotli2Shell / Node2Shell (CVE-2026-111497) -- Brotli decompression surface.

The point is not whether the target *supports* Brotli, but whether it
**decompresses** Brotli data coming from outside: compressing responses exposes
nothing. So the checker separates the two directions and reports them apart:

  * Brotli outbound (`Accept-Encoding: br` -> compressed response): only
    confirms the library is there. On its own it is not a finding.
  * Brotli inbound (a body declared `Content-Encoding: br`): this is the
    direction that opens the decompression path.
  * Endpoints that fetch user-supplied URLs (webhook, import-from-URL, proxy,
    unfurl): Node's fetch() and .NET's HttpClient decompress an external
    server's response by themselves, so untrusted input enters there.

NO malicious Brotli stream is ever sent. The inbound probe is a two-byte
differential, borrowed from the control logic of Assetnote's scanner and kept
to just the inert half:

    0x3b -- a *valid*, empty Brotli stream. It decompresses to zero bytes, so a
            server that decompresses it accepts it and one that does not cannot
            be harmed by it.
    0xff -- not a Brotli stream at all.

If the two get different answers, the server is **actually decompressing** the
body rather than ignoring the header, which is the precondition that matters.
If they get the same answer, it is not acting on Content-Encoding at all. No
large stream is uploaded and no decompression bomb is constructed.
"""
from __future__ import annotations

import re

from ...core.checker import BaseChecker, Option
from ...core.fingerprint import base_url, in_affected_branch, parse_version, tech_hints
from ...core.http import get
from ...core.result import CheckResult, OpenItem, Severity
from ...core.versiondata import table

# Node and Brotli thresholds live in data/versions.json.

#: stacks that may decompress Brotli inbound, by header hint
STACK_MARKERS = {
    "node/express": ("express", "x-powered-by: express", "cannot get /",
                     "nodejs", "node.js"),
    "envoy/istio": ("envoy", "x-envoy-upstream-service-time", "istio",
                    "x-envoy-decorator-operation"),
    "asp.net core": ("kestrel", "asp.net core", "x-aspnetcore"),
}

#: endpoints that often decompress externally supplied bodies, or that fetch
#: user-supplied URLs (fetch/HttpClient decompress on their own)
INGEST_PATHS = (
    "/webhook", "/webhooks", "/api/webhook", "/hooks", "/callback",
    "/api/import", "/import", "/api/fetch", "/api/proxy", "/proxy",
    "/api/preview", "/api/unfurl", "/oembed", "/api/crawl",
)

_NODE_VERSION = re.compile(r"node(?:\.js)?[/ ]v?(\d+\.\d+\.\d+)", re.IGNORECASE)

#: a valid, empty Brotli stream -- decompresses to zero bytes
VALID_EMPTY_BROTLI = bytes.fromhex("3b")
#: not a Brotli stream at all
MALFORMED_BROTLI = bytes.fromhex("ff")


class Brotli2Shell(BaseChecker):
    name = "web/brotli2shell"
    description = "Brotli decompression of untrusted input (Brotli2Shell/Node2Shell)"
    severity = Severity.HIGH
    references = ["CVE-2026-111497"]
    authors = ["Salvatore Bova"]
    options = [
        Option("PATH", "Page to analyse", default="/"),
        Option("VERIFY_TLS", "Validate the TLS certificate", default=False),
        Option("PROBE_INGEST", "Look for webhook / import-from-URL endpoints",
               default=True),
    ]

    def check(self) -> CheckResult:
        node_table = table(self.name, "node_fixed")
        node_fixed = node_table.branch_map()
        brotli_table = table(self.name, "brotli_fixed")
        brotli_fixed = brotli_table.branch_map()
        brotli_floor = tuple(table(self.name, "brotli_floor").values)
        table_caveats = [
            c for c in (node_table.caveat(), brotli_table.caveat()) if c
        ]

        base = base_url(self.get("TARGET"))
        timeout = self.get("TIMEOUT")
        tls = self.get("VERIFY_TLS")

        evidence: list[str] = []
        details: dict[str, object] = {"base": base}

        page = get(base + self.get("PATH"), timeout=timeout, verify_tls=tls,
                   headers={"Accept-Encoding": "br, gzip"})
        details["tech_headers"] = tech_hints(page.headers)

        # 1. Brotli outbound: says the library is there, not that it decompresses.
        enc = page.header("content-encoding").lower()
        serves_brotli = "br" in enc
        if serves_brotli:
            evidence.append(f"the server responds with Content-Encoding: {enc}")
        details["brotli_outbound"] = serves_brotli

        # 2. Brotli inbound: this is the direction that matters.
        inbound, inbound_note = self._probes_brotli_inbound(base, timeout, tls)
        details["brotli_inbound"] = inbound
        details["brotli_inbound_detail"] = inbound_note
        evidence.append(inbound_note)
        decompresses = inbound == "confirmed"

        # 3. stacks that may decompress inbound
        blob = " ".join([
            *(f"{k}: {v}" for k, v in page.headers.items()), page.body[:4000]
        ]).lower()
        stacks: dict[str, list[str]] = {}
        for stack, needles in STACK_MARKERS.items():
            hits = [n for n in needles if n in blob]
            if hits:
                stacks[stack] = hits
                evidence.append(f"signs of {stack}: {', '.join(hits)}")
        details["stacks_detected"] = stacks

        # 4. Node version, if exposed (rare, but it happens behind sloppy proxies)
        node_version = None
        for header in ("x-powered-by", "server", "via"):
            if match := _NODE_VERSION.search(page.header(header)):
                node_version = parse_version(match.group(1))
                evidence.append(f"Node version from {header}: {match.group(1)}")
                break
        if node_version:
            dotted = ".".join(map(str, node_version))
            details["node_version"] = dotted
            affected, why = in_affected_branch(node_version, node_fixed)
            details["node_assessment"] = why
            evidence.append(f"Node {dotted}: {why}")
            if not affected:
                return self.unconfirmed_fix(
                    f"Node {dotted} looks fixed ({why})",
                    claim=f"a response header reports Node {dotted}",
                    evidence=evidence, details=details,
                )

        # 5. endpoints that ingest external data
        ingest: list[str] = []
        if self.get("PROBE_INGEST"):
            for path in INGEST_PATHS:
                resp = get(base + path, timeout=timeout, verify_tls=tls)
                # 405/401/400 mean the route exists but wants something else
                if resp.status in (200, 400, 401, 403, 405, 422):
                    ingest.append(f"{path} ({resp.status})")
            if ingest:
                evidence.append(f"candidate ingestion endpoints: {', '.join(ingest)}")
        details["ingestion_endpoints"] = ingest

        node_summary = " / ".join(
            f"{'.'.join(map(str, b))}.x<{'.'.join(map(str, f))}"
            for b, f in sorted(node_fixed.items())
        )
        brotli_summary = " / ".join(
            ".".join(map(str, f)) for _, f in sorted(brotli_fixed.items())
        )
        if not (serves_brotli or decompresses or stacks):
            return self.safe("no sign of Brotli or of a Node/Express stack",
                             details=details)

        unverifiable = [
            "that Brotli decompression is applied to *untrusted* input "
            "(merely compressing responses does not expose anything)",
            OpenItem(
                "use of express.json(), fetch() against external hosts or "
                "zlib.brotliDecompress on the reachable path",
                "grep -rnE \"brotliDecompress|express\\.json|fetch\\(\" src/ "
                "--include='*.[jt]s'",
            ),
            OpenItem(
                f"the upstream Brotli library version (affected from "
                f"{'.'.join(map(str, brotli_floor))}; fixed in "
                f"{brotli_summary}) and the runtime version "
                f"({node_summary}), when not exposed",
                # process.versions.brotli reports the bundled library version
                # directly -- this settles the condition rather than hinting at it.
                "node -v; node -p \"process.versions.brotli ?? 'unknown'\"",
            ),
            *table_caveats,
        ]

        if decompresses:
            return self.suspected(
                "the server decompresses Brotli bodies from outside: the "
                "decompression path is reachable",
                evidence=evidence, details=details, unverifiable=unverifiable,
            )
        if inbound == "refused":
            return self.suspected(
                "the server refuses Brotli bodies on the probed route; the "
                "stack could still decompress elsewhere",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=[
                    "other routes that may accept Brotli (this probe covers "
                    "one path)",
                    *unverifiable,
                ],
            )
        if inbound == "ignored":
            return self.suspected(
                "the server does not act on Content-Encoding on the probed "
                "route: no inbound decompression demonstrated",
                evidence=evidence, details=details, severity=Severity.LOW,
                unverifiable=[
                    "whether another route decompresses, or whether the "
                    "runtime decompresses responses it fetches itself "
                    "(fetch/HttpClient)",
                    *unverifiable,
                ],
            )
        return self.suspected(
            "stack compatible with the vulnerability, inbound decompression "
            "not determined",
            evidence=evidence, details=details, severity=Severity.MEDIUM,
            unverifiable=unverifiable,
        )

    # --- helpers ----------------------------------------------------------
    def _probes_brotli_inbound(
        self, base: str, timeout: float, tls: bool
    ) -> tuple[str, str]:
        """Two one-byte bodies, one valid Brotli and one not, then compare.

        Returns one of:
          confirmed -- the two got different answers, so the body is being
                       decompressed
          ignored   -- identical non-error answers: Content-Encoding is not
                       acted on
          refused   -- both rejected as an unsupported encoding
          unknown   -- the route does not accept the request at all, or the
                       probe failed

        Neither body can harm anything: 0x3b decompresses to zero bytes and
        0xff is not a Brotli stream.
        """
        headers = {"Content-Encoding": "br", "Content-Type": "application/json"}
        try:
            valid = get(base + "/", timeout=timeout, verify_tls=tls, method="POST",
                        headers=headers, data=VALID_EMPTY_BROTLI)
            malformed = get(base + "/", timeout=timeout, verify_tls=tls,
                            method="POST", headers=headers, data=MALFORMED_BROTLI)
        except Exception as exc:
            return "unknown", f"the inbound Brotli probe failed: {exc}"

        pair = f"valid 0x3b -> {valid.status}, malformed 0xff -> {malformed.status}"

        if valid.status in (404, 405) and malformed.status in (404, 405):
            return "unknown", (
                f"the probed route does not accept POST ({pair}): nothing to "
                "conclude about decompression"
            )
        if valid.status in (415, 501) and malformed.status in (415, 501):
            return "refused", f"Brotli bodies are refused outright ({pair})"
        if valid.status == malformed.status:
            # A server that decompresses cannot answer a malformed stream the
            # same way it answers a valid one.
            return "ignored", (
                f"a valid and a malformed Brotli body get the same answer "
                f"({pair}): the server is not decompressing them"
            )
        if valid.status < 400 <= malformed.status:
            return "confirmed", (
                f"the valid Brotli stream is accepted and the malformed one "
                f"rejected ({pair}): the body is being decompressed"
            )
        return "unknown", f"inconclusive differential ({pair})"
