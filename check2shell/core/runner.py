"""Concurrent execution of checkers across several targets."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass

from .checker import BaseChecker
from .reach import DEFAULT_PROBE_TIMEOUT, Reachability, ports_for, probe_all
from .registry import Registry
from .result import CheckResult, Status

#: conservative default: enough parallelism for a /24 without hammering
DEFAULT_WORKERS = 16
#: checks in parallel against a single host; more than this risks rate limiting
DEFAULT_PER_TARGET = 4

ProgressFn = Callable[[CheckResult], None]


@dataclass
class Job:
    checker: str
    target: str


class Runner:
    """Builds the target x checker matrix and runs it on a thread pool.

    Every job gets a fresh instance of the checker, so option state is not
    shared across threads. Checkers stay written synchronously.
    """

    def __init__(
        self,
        registry: Registry,
        *,
        workers: int = DEFAULT_WORKERS,
        per_target: int = DEFAULT_PER_TARGET,
        deadline: float | None = None,
        precheck: bool = True,
        probe_timeout: float = DEFAULT_PROBE_TIMEOUT,
    ) -> None:
        self.registry = registry
        self.workers = max(1, int(workers))
        self.per_target = max(1, int(per_target))
        #: total budget in seconds for the whole run (None = unlimited)
        self.deadline = float(deadline) if deadline else None
        self.precheck = precheck
        self.probe_timeout = float(probe_timeout)
        self._gates: dict[str, threading.Semaphore] = {}
        self._gates_lock = threading.Lock()
        self._stop = threading.Event()
        self._expires_at: float | None = None
        #: pre-check outcome, readable after the run
        self.reachability: dict[str, Reachability] = {}
        self.skipped_unreachable: list[str] = []

    # --- API --------------------------------------------------------------
    def stop(self) -> None:
        """Request interruption: jobs not yet started are skipped."""
        self._stop.set()

    @property
    def expired(self) -> bool:
        """True once the run's time budget is exhausted."""
        return self._expires_at is not None and time.monotonic() >= self._expires_at

    @property
    def time_left(self) -> float | None:
        if self._expires_at is None:
            return None
        return max(0.0, self._expires_at - time.monotonic())

    def run(
        self,
        targets: list[str],
        checkers: list[str],
        options: dict[str, object] | None = None,
        *,
        progress: ProgressFn | None = None,
    ) -> list[CheckResult]:
        """Run everything and return the results (in completion order)."""
        return list(self.iter_run(targets, checkers, options, progress=progress))

    def iter_run(
        self,
        targets: list[str],
        checkers: list[str],
        options: dict[str, object] | None = None,
        *,
        progress: ProgressFn | None = None,
    ) -> Iterator[CheckResult]:
        """Like run(), but yields results as soon as they arrive."""
        self._stop.clear()
        self.reachability = {}
        self.skipped_unreachable = []
        self._expires_at = time.monotonic() + self.deadline if self.deadline else None

        if not targets or not checkers:
            return

        live = targets
        if self.precheck and len(targets) > 1:
            # With a single target the probe saves nothing: the checker itself
            # would report the connection error, with more detail.
            live, dead = self._filter_reachable(targets, checkers)
            for target in dead:
                for name in checkers:
                    yield CheckResult(
                        checker=name, target=target, status=Status.SKIPPED,
                        message=f"host unreachable: "
                                f"{self.reachability[target].detail}",
                    )

        jobs = [Job(c, t) for t in live for c in checkers]
        if not jobs:
            return

        opts = dict(options or {})
        # A pool larger than the number of jobs just wastes threads.
        workers = min(self.workers, len(jobs))

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="c2s") as pool:
            pending = {pool.submit(self._execute, job, opts) for job in jobs}
            try:
                while pending:
                    # The wait also wakes at the deadline even if no job has
                    # finished, so the stop fires on time rather than at the
                    # next completion.
                    done, pending = wait(
                        pending, timeout=self.time_left, return_when=FIRST_COMPLETED
                    )
                    if self.expired and not self._stop.is_set():
                        self.stop()
                    for future in done:
                        res = future.result()
                        if progress:
                            progress(res)
                        yield res
            except (KeyboardInterrupt, GeneratorExit):
                # Ctrl-C: accept no new jobs and do not wait for the rest.
                self.stop()
                for future in pending:
                    future.cancel()
                raise

    # --- internals --------------------------------------------------------
    def _filter_reachable(
        self, targets: list[str], checkers: list[str]
    ) -> tuple[list[str], list[str]]:
        """Probe the hosts and separate the live ones from the dead ones."""
        classes = [self.registry.get(name) for name in checkers]
        # The probe must not eat the budget: a quarter of it at most.
        timeout = self.probe_timeout
        if self.time_left is not None:
            timeout = max(0.2, min(timeout, self.time_left / 4))
        self.reachability = probe_all(
            targets, ports=ports_for(classes), timeout=timeout,
            workers=max(self.workers, 32),
        )
        live, dead = [], []
        for target in targets:
            info = self.reachability.get(target)
            (live if info is None or info.reachable else dead).append(target)
        self.skipped_unreachable = dead
        return live, dead

    def _gate(self, target: str) -> threading.Semaphore:
        with self._gates_lock:
            gate = self._gates.get(target)
            if gate is None:
                gate = self._gates[target] = threading.Semaphore(self.per_target)
            return gate

    def _instantiate(self, job: Job, opts: dict[str, object]) -> BaseChecker:
        inst = self.registry.get(job.checker)()
        inst.set_option("TARGET", job.target)
        for key, value in opts.items():
            if key == "TARGET":
                continue  # the job's target wins over the global option
            try:
                inst.set_option(key, value)
            except (KeyError, ValueError):
                pass  # option not relevant to this checker
        return inst

    def _execute(self, job: Job, opts: dict[str, object]) -> CheckResult:
        if self.expired:
            return CheckResult(
                checker=job.checker, target=job.target, status=Status.SKIPPED,
                message="run deadline exceeded before start",
            )
        if self._stop.is_set():
            return CheckResult(
                checker=job.checker, target=job.target, status=Status.SKIPPED,
                message="interrupted before start",
            )
        try:
            inst = self._instantiate(job, opts)
        except Exception as exc:  # malformed checker: must not stop the run
            return CheckResult(
                checker=job.checker, target=job.target, status=Status.ERROR,
                message=f"initialization: {type(exc).__name__}: {exc}",
            )
        with self._gate(job.target):
            if self.expired:
                return CheckResult(
                    checker=job.checker, target=job.target, status=Status.SKIPPED,
                    message="run deadline exceeded",
                )
            if self._stop.is_set():
                return CheckResult(
                    checker=job.checker, target=job.target, status=Status.SKIPPED,
                    message="interrupted",
                )
            # The checker's TIMEOUT must not exceed the time remaining.
            left = self.time_left
            if left is not None:
                current = inst.get("TIMEOUT")
                if isinstance(current, (int, float)) and current > left:
                    inst.set_option("TIMEOUT", max(0.5, left))
            return inst.run()
