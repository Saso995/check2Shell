"""Interactive, Metasploit-style console."""
from __future__ import annotations

import cmd
import shlex

from .core.checker import BaseChecker
from .core.http import (
    PROBE_HEADER,
    default_proxy,
    new_probe_token,
    probe_token,
    set_default_proxy,
    set_probe_token,
)
from .core.registry import Registry
from .core.report import (
    by_target,
    format_result,
    self_reported_note,
    summary,
    to_json,
)
from .core.result import CheckResult
from .core.runner import DEFAULT_PER_TARGET, DEFAULT_WORKERS, Runner
from .core.targets import TargetError, expand_all

BANNER = r"""
   ____ _               _    ____  ____  _          _ _
  / ___| |__   ___  ___| | _|___ \/ ___|| |__   ___| | |
 | |   | '_ \ / _ \/ __| |/ / __) \___ \| '_ \ / _ \ | |
 | |___| | | |  __/ (__|   < / __/ ___) | | | |  __/ | |
  \____|_| |_|\___|\___|_|\_\_____|____/|_| |_|\___|_|_|

            😇  by Salvatore Bova

  Detection-only vulnerability checks -- no exploitation, evidence only.
  'help' for commands, 'list' for the available checkers.
"""


class Console(cmd.Cmd):
    prompt = "c2s > "

    def __init__(self, registry: Registry, *, color: bool = True) -> None:
        super().__init__()
        self.registry = registry
        self.color = color
        self.current: BaseChecker | None = None
        self.results: list[CheckResult] = []
        #: global options propagated to every checker loaded with `use`
        self.globals: dict[str, str] = {}
        #: expanded target list, used by `runall`
        self.targets: list[str] = []
        self.workers = DEFAULT_WORKERS
        self.per_target = DEFAULT_PER_TARGET
        #: total budget for a `runall`, in seconds (None = unlimited)
        self.deadline: float | None = None
        self.precheck = True

    # --- utilities --------------------------------------------------------
    def _refresh_prompt(self) -> None:
        if self.current:
            self.prompt = f"c2s ({self.current.name}) > "
        else:
            self.prompt = "c2s > "

    def _need_checker(self) -> bool:
        if self.current is None:
            print("[!] no checker selected (use 'use <name>')")
            return False
        return True

    # --- commands ---------------------------------------------------------
    def do_list(self, arg: str) -> None:
        """list [filter] -- list the available checkers."""
        names = self.registry.search(arg.strip()) if arg.strip() else self.registry.names()
        if not names:
            print("[*] no checker matches")
            return
        width = max(len(n) for n in names)
        print()
        print(f"  {'NAME'.ljust(width)}  SEV       DESCRIPTION")
        print(f"  {'-' * width}  --------  -----------")
        for n in names:
            cls = self.registry.get(n)
            print(f"  {n.ljust(width)}  {cls.severity.value.ljust(8)}  {cls.description}")
        print(f"\n  {len(names)} checkers\n")

    do_show = do_list
    do_ls = do_list

    def do_search(self, arg: str) -> None:
        """search <term> -- search by name, description or CVE."""
        if not arg.strip():
            print("usage: search <term>")
            return
        self.do_list(arg)

    def do_use(self, arg: str) -> None:
        """use <name> -- select a checker."""
        name = arg.strip()
        if name not in self.registry:
            matches = self.registry.search(name) if name else []
            if len(matches) == 1:
                name = matches[0]
            else:
                print(f"[!] checker not found: {name}")
                if matches:
                    print("    did you mean: " + ", ".join(matches))
                return
        self.current = self.registry.get(name)()
        for k, v in self.globals.items():
            try:
                self.current.set_option(k, v)
            except KeyError:
                pass  # global option not relevant to this checker
        self._refresh_prompt()
        print(f"[*] checker selected: {name}")

    def complete_use(self, text: str, *a: object) -> list[str]:
        return [n for n in self.registry.names() if n.startswith(text)]

    def do_info(self, arg: str) -> None:
        """info [name] -- metadata and options of a checker."""
        name = arg.strip()
        inst = self.current
        if name:
            if name not in self.registry:
                print(f"[!] checker not found: {name}")
                return
            inst = self.registry.get(name)()
        if inst is None:
            print("[!] no checker selected")
            return
        print(f"\n  Name        : {inst.name}")
        print(f"  Severity    : {inst.severity.value}")
        print(f"  Description : {inst.description}")
        if inst.authors:
            print(f"  Authors     : {', '.join(inst.authors)}")
        if inst.references:
            print(f"  References  : {', '.join(inst.references)}")
        print("\n  Options:")
        for opt in inst.all_options():
            cur = inst.get(opt.name)
            flag = "yes" if opt.required else "no"
            print(f"    {opt.name:<14} {str(cur if cur is not None else ''):<22} "
                  f"req={flag:<3} {opt.description}")
        print()

    def do_options(self, arg: str) -> None:
        """options -- show the current checker's options."""
        if self._need_checker():
            self.do_info("")

    def do_set(self, arg: str) -> None:
        """set <OPTION> <value> -- set an option on the current checker."""
        parts = shlex.split(arg)
        if len(parts) < 2:
            print("usage: set <OPTION> <value>")
            return
        if not self._need_checker():
            return
        key, value = parts[0], " ".join(parts[1:])
        try:
            self.current.set_option(key, value)
        except (KeyError, ValueError) as exc:
            print(f"[!] {exc}")
            return
        print(f"{key.upper()} => {self.current.get(key)}")

    def complete_set(self, text: str, *a: object) -> list[str]:
        if not self.current:
            return []
        return [o.name for o in self.current.all_options() if o.name.startswith(text.upper())]

    def do_setg(self, arg: str) -> None:
        """setg <OPTION> <value> -- set a global option (e.g. TARGET)."""
        parts = shlex.split(arg)
        if len(parts) < 2:
            print("usage: setg <OPTION> <value>")
            return
        key, value = parts[0].upper(), " ".join(parts[1:])
        if key == "TARGET":
            # TARGET takes the same specs as `targets add` (CIDR, @file, ...)
            self.do_targets(f"set {value}")
            return
        self.globals[key] = value
        if self.current:
            try:
                self.current.set_option(key, value)
            except KeyError:
                pass
        print(f"{key} => {value}  (global)")

    def do_unset(self, arg: str) -> None:
        """unset <OPTION> -- remove a global option."""
        key = arg.strip().upper()
        if self.globals.pop(key, None) is None:
            print(f"[*] {key} was not set globally")
        else:
            print(f"[*] {key} removed")

    def do_run(self, arg: str) -> None:
        """run -- execute the current checker (detection only)."""
        if not self._need_checker():
            return
        print(f"[*] running {self.current.name} against {self.current.get('TARGET')}")
        res = self.current.run()
        self.results.append(res)
        print(format_result(res, color=self.color, verbose=True))

    do_check = do_run
    do_exploit = do_run  # muscle memory from msfconsole

    def do_targets(self, arg: str) -> None:
        """targets [add|set|load|clear] <spec> -- manage the target list.

        Accepted specs: host, URL, CIDR (10.0.0.0/24), range (10.0.0.5-20),
        comma-separated list, @file.txt. With no arguments it shows the list.
        """
        parts = shlex.split(arg)
        if not parts:
            if not self.targets:
                print("[*] no targets (use 'targets add <spec>')")
                return
            print(f"\n  {len(self.targets)} targets:")
            for t in self.targets:
                print(f"    {t}")
            print()
            return

        action, rest = parts[0].lower(), parts[1:]
        if action == "clear":
            self.targets.clear()
            self.globals.pop("TARGET", None)
            print("[*] target list cleared")
            return
        if action == "load":
            if not rest:
                print("usage: targets load <file>")
                return
            rest = ["@" + rest[0]]
            action = "add"
        if action in ("add", "set"):
            if not rest:
                print(f"usage: targets {action} <spec>")
                return
            try:
                expanded = expand_all(rest)
            except TargetError as exc:
                print(f"[!] {exc}")
                return
            if action == "set":
                self.targets = expanded
            else:
                self.targets.extend(t for t in expanded if t not in self.targets)
            # The first target stays available as TARGET for `use`/`run`.
            if self.targets:
                self.globals["TARGET"] = self.targets[0]
                if self.current:
                    self.current.set_option("TARGET", self.targets[0])
            print(f"[*] {len(self.targets)} targets in list "
                  f"(+{len(expanded)} expanded from this spec)")
            return
        # `targets <spec>` with no verb is an alias for `targets set <spec>`
        self.do_targets("set " + arg)

    def complete_targets(self, text: str, *a: object) -> list[str]:
        return [v for v in ("add", "set", "load", "clear") if v.startswith(text)]

    def do_threads(self, arg: str) -> None:
        """threads [n] [per-target] -- parallel workers and checks per host."""
        parts = shlex.split(arg)
        if not parts:
            print(f"[*] workers={self.workers} per-target={self.per_target}")
            return
        try:
            self.workers = max(1, int(parts[0]))
            if len(parts) > 1:
                self.per_target = max(1, int(parts[1]))
        except ValueError:
            print("usage: threads <n> [per-target]")
            return
        print(f"[*] workers={self.workers} per-target={self.per_target}")

    def do_proxy(self, arg: str) -> None:
        """proxy [url|off] -- route the HTTP checks through a proxy."""
        spec = arg.strip()
        if not spec:
            print(f"[*] proxy = {default_proxy() or 'direct'}")
            return
        if spec.lower() in ("off", "none", "direct"):
            set_default_proxy(None)
            self.proxy = None
            print("[*] proxy disabled")
            return
        set_default_proxy(spec)
        self.proxy = spec
        print(f"[*] proxy = {spec}")
        print("    note: SSH, TLS, ALPN and the reachability probe go direct")

    def do_probe(self, arg: str) -> None:
        """probe [token|new|off] -- the correlation header sent with every request."""
        spec = arg.strip()
        if not spec:
            token = probe_token()
            print(f"[*] {PROBE_HEADER}: {token or 'not sent'}")
            return
        if spec.lower() in ("off", "none"):
            set_probe_token(None)
            print(f"[*] {PROBE_HEADER} disabled")
            return
        set_probe_token(new_probe_token() if spec.lower() == "new" else spec)
        print(f"[*] {PROBE_HEADER}: {probe_token()}")
        print("    hand this to the target's owners: it marks this scan in "
              "their logs")

    def do_deadline(self, arg: str) -> None:
        """deadline [sec|off] -- total budget for a runall."""
        spec = arg.strip().lower()
        if not spec:
            print(f"[*] deadline = {self.deadline or 'unlimited'}")
            return
        if spec in ("off", "0", "none"):
            self.deadline = None
            print("[*] deadline disabled")
            return
        try:
            self.deadline = max(1.0, float(spec))
        except ValueError:
            print("usage: deadline <seconds|off>")
            return
        print(f"[*] deadline = {self.deadline:g}s")

    def do_precheck(self, arg: str) -> None:
        """precheck [on|off] -- TCP reachability probe before the checks."""
        spec = arg.strip().lower()
        if spec in ("on", "off"):
            self.precheck = spec == "on"
        elif spec:
            print("usage: precheck [on|off]")
            return
        print(f"[*] precheck = {'on' if self.precheck else 'off'}")

    def do_runall(self, arg: str) -> None:
        """runall [filter] -- run the checkers against every target, in parallel."""
        if not self.targets:
            print("[!] no targets: use 'targets add <spec>' or 'setg TARGET <host>'")
            return
        names = self.registry.search(arg.strip()) if arg.strip() else self.registry.names()
        if not names:
            print("[*] no checker matches the filter")
            return

        total = len(names) * len(self.targets)
        runner = Runner(
            self.registry, workers=self.workers, per_target=self.per_target,
            deadline=self.deadline, precheck=self.precheck,
        )
        extra = f", deadline {self.deadline:g}s" if self.deadline else ""
        print(f"[*] {len(names)} checkers x {len(self.targets)} targets = {total} jobs "
              f"({self.workers} workers, max {self.per_target} per host){extra}")

        batch: list[CheckResult] = []
        try:
            for res in runner.iter_run(self.targets, names, self.globals):
                batch.append(res)
                # With many targets the checker name alone is not enough to
                # tell where a finding came from.
                if res.positive or len(self.targets) == 1:
                    print(format_result(res, color=self.color, show_target=True))
        except KeyboardInterrupt:
            print(f"\n[*] interrupted after {len(batch)}/{total} jobs")

        self.results.extend(batch)
        print()
        if runner.skipped_unreachable:
            print(f"[*] {len(runner.skipped_unreachable)} unreachable hosts, "
                  f"skipped by the pre-check")
        if runner.expired:
            print(f"[!] deadline of {self.deadline:g}s exceeded")
        if len(self.targets) > 1:
            print(by_target(batch, color=self.color))
        print(f"[*] {summary(batch)}")
        if note := self_reported_note(batch):
            print(note)
        print()

    def do_results(self, arg: str) -> None:
        """results -- summary of the checks run in this session."""
        if not self.results:
            print("[*] no results")
            return
        multi = len({r.target for r in self.results}) > 1
        for res in self.results:
            print(format_result(res, color=self.color, show_target=multi))
        print()
        if multi:
            print(by_target(self.results, color=self.color))
        print(f"[*] {summary(self.results)}")
        if note := self_reported_note(self.results):
            print(note)
        print()

    def do_export(self, arg: str) -> None:
        """export <file.json> -- save the session results as JSON."""
        path = arg.strip()
        if not path:
            print("usage: export <file.json>")
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(to_json(self.results))
        print(f"[*] {len(self.results)} results written to {path}")

    def do_back(self, arg: str) -> None:
        """back -- deselect the current checker."""
        self.current = None
        self._refresh_prompt()

    def do_reload(self, arg: str) -> None:
        """reload -- reload the checkers from disk (handy while writing one)."""
        import importlib
        import sys

        for mod in [m for m in list(sys.modules) if ".checkers" in m]:
            try:
                importlib.reload(sys.modules[mod])
            except Exception:
                sys.modules.pop(mod, None)
        self.registry = Registry()
        self.registry.load_package("check2shell.checkers")
        for err in self.registry.errors:
            print(f"[!] {err}")
        print(f"[*] {len(self.registry)} checkers loaded")

    def do_exit(self, arg: str) -> bool:
        """exit -- leave the console."""
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def emptyline(self) -> None:
        pass

    def default(self, line: str) -> None:
        print(f"[!] unknown command: {line.split()[0]} ('help' for the list)")
