"""Dependency trees the user already installed, read by the detector (``--deps PATH``).

Nothing is installed, imported or executed: package metadata (``*.dist-info``) and source
files are only read. The point is internal libraries: the project calls
``mycorp_auth.sign(...)`` and the algorithm is chosen inside ``mycorp-auth``.

Supported: Python environments (a venv, or a ``site-packages`` directory). Maven, Gradle and
Go module caches are recognised and refused with a clear message until they are supported.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from importlib.metadata import Distribution, PathDistribution
from pathlib import Path


class DepsError(ValueError):
    pass


@dataclass(frozen=True)
class Package:
    name: str
    version: str | None
    files: tuple[Path, ...]
    """Python source files of the package (absolute)."""
    editable: bool = False

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name


def normalize(name: str) -> str:
    """PEP 503 normalisation: ``MyCorp_Auth`` -> ``mycorp-auth``."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class PythonEnvironment:
    sites: list[Path]
    packages: list[Package] = field(default_factory=list)
    modules: dict[str, Path] = field(default_factory=dict)
    """Dotted module name -> source file."""
    _by_module: dict[str, list[Package]] = field(default_factory=dict)

    @classmethod
    def open(cls, path: Path) -> PythonEnvironment:
        env = cls(sites=python_sites(path))
        for site in env.sites:
            env._index(site)
        return env

    def _add(self, package: Package, site: Path) -> None:
        self.packages.append(package)
        for file in package.files:
            parts = file.relative_to(site).with_suffix("").parts
            if parts[-1] == "__init__":
                parts = parts[:-1]
            if parts:
                self.modules.setdefault(".".join(parts), file)
            for i in range(1, len(parts) + 1):
                owners = self._by_module.setdefault(".".join(parts[:i]), [])
                if package not in owners:
                    owners.append(package)

    def _index(self, site: Path) -> None:
        claimed: set[Path] = set()
        for info in sorted(site.glob("*.dist-info")):
            dist: Distribution = PathDistribution(info)
            name = dist.metadata["Name"] or info.name.split("-")[0]
            files = []
            for entry in dist.files or []:
                if entry.suffix != ".py" or ".." in entry.parts or "__pycache__" in entry.parts:
                    continue
                path = (site / entry).resolve(strict=False)
                if path.is_relative_to(site.resolve()) and path.is_file():
                    files.append(site / entry)
                    claimed.add(site / entry)
            editable = not files and any(
                str(e).endswith(".pth") or "__editable__" in str(e) for e in dist.files or []
            )
            package = Package(name, dist.version, tuple(sorted(files)), editable)
            self._add(package, site)
            if editable:  # no files to map: assume the usual import name ("my-lib" -> my_lib)
                self._by_module.setdefault(normalize(name).replace("-", "_"), []).append(package)
        # Packages copied without metadata (vendored by hand, old installs).
        for child in sorted(site.iterdir()):
            if child.is_dir() and (child / "__init__.py").is_file() and not child.is_symlink():
                files = [p for p in sorted(child.rglob("*.py")) if p not in claimed]
                if files and not any(p in claimed for p in child.rglob("*.py")):
                    self._add(Package(child.name, None, tuple(files)), site)

    def lookup(self, module: str) -> list[Package]:
        """Packages providing a module (several for a shared namespace package)."""
        parts = module.split(".")
        for i in range(len(parts), 0, -1):
            owners = self._by_module.get(".".join(parts[:i]))
            if owners:
                return owners
        return []

    def module_name(self, file: Path) -> tuple[str, bool]:
        """(dotted name, is a package) of a source file of the environment."""
        parts = Path(self.relative(file)).with_suffix("").parts
        if parts and parts[-1] == "__init__":
            return ".".join(parts[:-1]), True
        return ".".join(parts), False

    def files_for_import(self, module: str) -> list[Path]:
        """Files run by ``import module`` (parent packages' ``__init__`` included).

        ``from a.b import c`` is recorded as ``a.b.c``: ``c`` may be a submodule or a name
        defined in ``a.b``, both are tried.
        """
        parts = module.split(".")
        return [f for i in range(1, len(parts) + 1) if (f := self.modules.get(".".join(parts[:i])))]

    def relative(self, path: Path) -> str:
        for site in self.sites:
            if path.is_relative_to(site):
                return path.relative_to(site).as_posix()
        return path.name


def python_sites(path: Path) -> list[Path]:
    """``site-packages`` directories of a venv, or the directory itself."""
    path = path.expanduser()
    if not path.is_dir():
        raise DepsError(f"not a directory: {path}")
    if path.name in ("site-packages", "dist-packages"):
        return [path]
    if (path / "pyvenv.cfg").is_file():
        sites = sorted(path.glob("lib/python*/site-packages")) + sorted(
            p for p in [path / "Lib" / "site-packages"] if p.is_dir()
        )
        if not sites:
            raise DepsError(f"{path}: venv without site-packages")
        return sites
    kind = _other_kind(path)
    if kind:
        raise DepsError(f"{path}: {kind} is not supported yet (Python environments only)")
    raise DepsError(f"{path}: not a Python environment (no pyvenv.cfg, not a site-packages)")


def _other_kind(path: Path) -> str | None:
    m2 = path.name == ".m2" and (path / "repository").is_dir()
    if m2 or (path.name == "repository" and path.parent.name == ".m2"):
        return "a Maven repository"
    if (path / "caches" / "modules-2").is_dir() or path.name == "modules-2":
        return "a Gradle cache"
    if (path / "cache" / "download").is_dir():
        return "a Go module cache"
    return None


def matches(package: Package, patterns: Sequence[str]) -> bool:
    if not patterns:
        return True
    name = normalize(package.name)
    return any(fnmatch.fnmatchcase(name, normalize(p)) for p in patterns)


def is_project_copy(package: Package, env: PythonEnvironment, project_files: Iterable[str]) -> bool:
    """True if the package is the scanned project itself, installed in the environment."""
    project = set(project_files)
    by_name: dict[str, list[str]] = {}
    for rel in project:
        by_name.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
    for file in package.files[:20]:
        rel = env.relative(file)
        for candidate in by_name.get(file.name, ()):
            if candidate == rel or candidate.endswith("/" + rel):
                return True
    return False


def absolute_import(name: str, module: str, is_package: bool) -> str | None:
    """Resolve ``..x.y`` written in ``module`` to an absolute name (None if it escapes)."""
    level = len(name) - len(name.lstrip("."))
    if not level:
        return name
    base = module.split(".") if is_package else module.split(".")[:-1]
    if level - 1 > len(base) or (level - 1 == len(base) and not name.lstrip(".")):
        return None
    base = base[: len(base) - (level - 1)]
    rest = name.lstrip(".")
    return ".".join([*base, rest] if rest else base) or None
