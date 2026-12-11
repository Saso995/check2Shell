"""Entry point: interactive console or one-shot command-line execution."""
from __future__ import annotations

import argparse
import sys

from .console import BANNER, Console
from .core.reach import DEFAULT_PROBE_TIMEOUT
from .core.http import (
    PROBE_HEADER,
    new_probe_token,
    probe_token,
    set_default_proxy,
    set_probe_token,
)
from .core.registry import Registry
from .core.report import (
    FAIL_LEVELS,
    by_target,
    format_result,
    self_reported_note,
    should_fail,
    summary,
    to_json,
)
from .core.result import Status
from .core.runner import DEFAULT_PER_TARGET, DEFAULT_WORKERS, Runner
from .core.targets import TargetError, expand_all
from .core.versiondata import VersionDataError, inventory


def build_registry(extra_paths: list[str]) -> Registry:
    reg = Registry()
    reg.load_package("check2shell.checkers")
    for path in extra_paths:
        reg.load_path(path)
    return reg


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="check2shell",
        description="Check whether a vulnerability is present, without exploiting it.",
        epilog="Check2Shell by Salvatore Bova -- authorized use only.",
    )
    p.add_argument("-t", "--target", action="append", default=[], metavar="SPEC",
                   help="target: host, URL, CIDR, range 10.0.0.5-20, @file "
                        "(repeatable)")
    p.add_argument("-T", "--targets-file", metavar="FILE",
                   help="file with one target per line (# for comments)")
    p.add_argument("-c", "--checker", help="run a single checker and exit")
    p.add_argument("-a", "--all", action="store_true",
                   help="run every checker against the targets")
    p.add_argument("-f", "--filter", default="",
                   help="with --all: limit to the checkers matching this term")
    p.add_argument("-o", "--option", action="append", default=[], metavar="K=V",
                   help="extra option for the checker (repeatable)")
    p.add_argument("-l", "--list", action="store_true", help="list the checkers and exit")
    p.add_argument("-L", "--load", action="append", default=[], metavar="DIR",
                   help="load checkers from an external directory (repeatable)")
    p.add_argument("--json", metavar="FILE", help="write the JSON report to FILE ('-' = stdout)")
    p.add_argument("-w", "--workers", type=int, default=DEFAULT_WORKERS,
                   help=f"checks in parallel (default {DEFAULT_WORKERS})")
    p.add_argument("--per-target", type=int, default=DEFAULT_PER_TARGET,
                   help=f"simultaneous checks against a single host "
                        f"(default {DEFAULT_PER_TARGET})")
    p.add_argument("-d", "--deadline", type=float, metavar="SEC",
                   help="total budget for the run in seconds; remaining jobs "
                        "become 'skipped'")
    p.add_argument("--no-precheck", action="store_true",
                   help="do not probe host reachability before the checks")
    p.add_argument("--probe-timeout", type=float, default=DEFAULT_PROBE_TIMEOUT,
                   metavar="SEC", help=f"TCP probe timeout "
                                       f"(default {DEFAULT_PROBE_TIMEOUT})")
    p.add_argument("--fail-on", choices=FAIL_LEVELS, default="medium",
                   metavar="LEVEL",
                   help="exit 1 when a positive finding reaches this severity: "
                        + "|".join(FAIL_LEVELS) + " (default: medium). This tool "
                        "errs toward false positives, so most findings are "
                        "'potential' -- the severity, not the status, is the "
                        "useful gate")
    p.add_argument("-x", "--proxy", metavar="URL",
                   help="route the HTTP checks through a proxy "
                        "(e.g. http://127.0.0.1:8080 for Burp). Socket-level "
                        "checks -- SSH, TLS, ALPN, the reachability probe -- "
                        "cannot be proxied and go direct")
    p.add_argument("--probe-token", metavar="TOKEN",
                   help=f"pin the {PROBE_HEADER} value carried by every HTTP "
                        "request (default: a fresh c2s-<random> per run). Hand "
                        "it to the target's owners so they can find this scan "
                        "in their logs")
    p.add_argument("--no-probe-header", action="store_true",
                   help=f"do not send the {PROBE_HEADER} correlation header")
    p.add_argument("--trust-self-reported", action="store_true",
                   help="treat a target's own claim of being patched as "
                        "conclusive. By default such a claim is reported at "
                        "'low' instead of closed, because the version came "
                        "from the target itself")
    p.add_argument("--show-versions", action="store_true",
                   help="print the version thresholds and their provenance, "
                        "then exit")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    return p.parse_args(argv)


def _show_versions() -> int:
    """Print every threshold table with its confidence, newest doubt first."""
    try:
        tables = inventory()
    except VersionDataError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    rank = {"unconfirmed": 0, "empirical": 1, "advisory": 2}
    tables.sort(key=lambda t: (rank.get(t.confidence, 9), t.checker, t.name))
    width = max(len(f"{t.checker}/{t.name}") for t in tables)
    print()
    print(f"  {'TABLE'.ljust(width)}  CONFIDENCE   UPDATED")
    print(f"  {'-' * width}  -----------  -------")
    for t in tables:
        print(f"  {f'{t.checker}/{t.name}'.ljust(width)}  "
              f"{t.confidence.ljust(11)}  {t.updated}")
        print(f"  {' ' * width}  -> {t.source}")
    shaky = sum(1 for t in tables if not t.trustworthy)
    print(f"\n  {len(tables)} tables, {shaky} not advisory-confirmed\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    registry = build_registry(args.load)
    for err in registry.errors:
        print(f"[!] loading: {err}", file=sys.stderr)

    color = not args.no_color and sys.stdout.isatty()
    if args.no_probe_header:
        set_probe_token(None)
    else:
        set_probe_token(args.probe_token or new_probe_token())
    if args.proxy:
        set_default_proxy(args.proxy)
    console = Console(registry, color=color)
    console.proxy = args.proxy

    if args.list:
        console.do_list(args.filter)
        return 0

    if args.show_versions:
        return _show_versions()

    # --- targets ----------------------------------------------------------
    specs = list(args.target)
    if args.targets_file:
        specs.append("@" + args.targets_file)
    try:
        targets = expand_all(specs)
    except TargetError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    options: dict[str, object] = {}
    if args.trust_self_reported:
        options["TRUST_SELF_REPORTED"] = "true"
    for pair in args.option:
        key, sep, value = pair.partition("=")
        if not sep:
            print(f"[!] malformed option (K=V expected): {pair}", file=sys.stderr)
            return 2
        options[key.upper()] = value

    # --- batch mode -------------------------------------------------------
    if args.checker or args.all:
        if not targets:
            print("[!] at least one --target is required in batch mode", file=sys.stderr)
            return 2
        if args.checker:
            if args.checker not in registry:
                print(f"[!] checker not found: {args.checker}", file=sys.stderr)
                return 2
            names = [args.checker]
        else:
            names = registry.search(args.filter) if args.filter else registry.names()
        if not names:
            print("[!] no checker matches the filter", file=sys.stderr)
            return 2

        runner = Runner(
            registry,
            workers=args.workers,
            per_target=args.per_target,
            deadline=args.deadline,
            precheck=not args.no_precheck,
            probe_timeout=args.probe_timeout,
        )
        total = len(names) * len(targets)
        quiet_json = args.json == "-"   # only the JSON may reach stdout
        if not quiet_json:
            extra = f", deadline {args.deadline:g}s" if args.deadline else ""
            print(f"[*] {len(names)} checkers x {len(targets)} targets = {total} jobs{extra}")
            if token := probe_token():
                print(f"[*] every HTTP request carries {PROBE_HEADER}: {token}")

        results = []
        try:
            for res in runner.iter_run(targets, names, options):
                results.append(res)
                if not quiet_json and (res.positive or total == 1):
                    print(format_result(res, color=color, verbose=total == 1,
                                        show_target=len(targets) > 1))
        except KeyboardInterrupt:
            print(f"\n[*] interrupted after {len(results)}/{total} jobs", file=sys.stderr)

        if not quiet_json:
            print()
            if runner.skipped_unreachable:
                print(f"[*] {len(runner.skipped_unreachable)} unreachable hosts, "
                      f"skipped by the pre-check")
            if runner.expired:
                print(f"[!] deadline of {args.deadline:g}s exceeded: "
                      f"{sum(1 for r in results if r.status is Status.SKIPPED)} jobs skipped")
            if len(targets) > 1:
                print(by_target(results, color=color))
            print(f"[*] {summary(results)}")
            if note := self_reported_note(results):
                print(note)

        if args.json:
            payload = to_json(results)
            if quiet_json:
                print(payload)
            else:
                with open(args.json, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                print(f"[*] report written to {args.json}")

        # exit code 1 when the run crosses the --fail-on threshold: handy in CI
        return 1 if should_fail(results, args.fail_on) else 0

    # --- interactive mode -------------------------------------------------
    print(BANNER)
    print(f"  {len(registry)} checkers loaded")
    if token := probe_token():
        print(f"  HTTP requests carry {PROBE_HEADER}: {token}")
    print()
    if targets:
        console.targets = targets
        console.globals["TARGET"] = targets[0]
        print(f"  {len(targets)} targets preloaded\n")
    console.workers = args.workers
    console.per_target = args.per_target
    console.deadline = args.deadline
    console.precheck = not args.no_precheck
    try:
        console.cmdloop()
    except KeyboardInterrupt:
        print("\n[*] interrupted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
