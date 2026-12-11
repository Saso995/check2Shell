"""Discovery and dynamic loading of checkers."""
from __future__ import annotations

import importlib
import inspect
import pkgutil
from pathlib import Path

from .checker import BaseChecker


class Registry:
    """Index of available checkers, populated by scanning packages."""

    def __init__(self) -> None:
        self._checkers: dict[str, type[BaseChecker]] = {}
        self.errors: list[str] = []

    # --- population -------------------------------------------------------
    def load_package(self, package: str) -> None:
        """Recursively import `package` and register the checkers found."""
        try:
            pkg = importlib.import_module(package)
        except ImportError as exc:
            self.errors.append(f"{package}: {exc}")
            return

        for mod in pkgutil.walk_packages(pkg.__path__, prefix=f"{package}."):
            if mod.name.rsplit(".", 1)[-1].startswith("_"):
                continue
            try:
                module = importlib.import_module(mod.name)
            except Exception as exc:
                self.errors.append(f"{mod.name}: {type(exc).__name__}: {exc}")
                continue
            self._register_module(module)

    def load_path(self, path: str | Path) -> None:
        """Load checkers from an external directory (the team's own plugins)."""
        import sys

        p = Path(path).expanduser().resolve()
        if not p.is_dir():
            self.errors.append(f"{p}: directory does not exist")
            return
        sys.path.insert(0, str(p.parent))
        self.load_package(p.name)

    def _register_module(self, module: object) -> None:
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if not issubclass(obj, BaseChecker) or obj is BaseChecker:
                continue
            if inspect.isabstract(obj) or not obj.name:
                continue
            if obj.__module__ != getattr(module, "__name__", None):
                continue  # avoid registering a re-exported import
            if obj.name in self._checkers and self._checkers[obj.name] is not obj:
                self.errors.append(f"duplicate name: {obj.name}")
                continue
            self._checkers[obj.name] = obj

    # --- queries ----------------------------------------------------------
    def names(self) -> list[str]:
        return sorted(self._checkers)

    def get(self, name: str) -> type[BaseChecker]:
        return self._checkers[name]

    def __contains__(self, name: str) -> bool:
        return name in self._checkers

    def __len__(self) -> int:
        return len(self._checkers)

    def search(self, term: str) -> list[str]:
        """Search the name, the description and the references (CVEs)."""
        t = term.lower()
        hits = []
        for name, cls in self._checkers.items():
            haystack = " ".join(
                [name, cls.description, *cls.references, *cls.authors]
            ).lower()
            if t in haystack:
                hits.append(name)
        return sorted(hits)
