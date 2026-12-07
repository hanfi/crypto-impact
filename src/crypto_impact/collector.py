"""Local repository collector: runs CBOM scanners and builds a scan envelope.

Runs where the user's credentials already are (workstation or CI). Remote repositories are
shallow-cloned into a temporary directory with the user's own Git configuration; local
directories are scanned in place. The built-in source detector (``detector.py``) runs
in-process and only reads files. External scanners are separate processes, started with options that
keep them read-only (cdxgen: ``--no-install-deps``), with their working directory outside
the scanned tree. Their output is untrusted: it is validated against the CycloneDX schema,
key material and code snippets are removed, and local paths are made repository-relative.
"""

from __future__ import annotations

import copy
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from . import __version__, cbom, detector
from .envelope import (
    CodeOwners,
    CodeOwnersRule,
    Collector,
    Redactions,
    ScanEnvelope,
    ScannerRun,
    Scope,
    Source,
    key_material_issues,
)
from .owners import load_codeowners

DEFAULT_TIMEOUT = 900
_SCOPE_RE = re.compile(r"[^a-z0-9._-]+")
_REF_KEYS = frozenset(
    {"ref", "algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef", "issuerRef"}
)
_REF_LIST_KEYS = frozenset({"dependsOn", "provides", "cryptoRefArray"})
_VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?\b")


class ScanError(RuntimeError):
    """Raised when a source cannot be scanned at all."""


# ---------------------------------------------------------------------------- scanners
@dataclass(frozen=True)
class Scanner:
    """How to run one scanner.

    External scanners have a ``command`` (gets executable, root, output file). Built-in ones
    have ``builtin``: called in-process with the root and its options, returns (CBOM, what
    was not inspected).
    """

    name: str
    command: Callable[[str, Path, Path], list[str]] | None = None
    stdout_is_output: bool = False
    env: Mapping[str, str] = field(default_factory=dict)
    builtin: Callable[[Path, Mapping[str, Any]], tuple[dict[str, Any], list[str]]] | None = None


# cdxgen may run the project's own build (gradlew, mvn, npm, pip...) to resolve
# dependencies, i.e. execute code from the scanned repository, even with
# --no-install-deps (observed with Java on PATH: it ran ./gradlew and filled ~/.gradle).
# Its command allowlist blocks every child process not listed here.
CDXGEN_ALLOWED_COMMANDS = "git"


def _cdxgen(exe: str, root: Path, out: Path) -> list[str]:
    return [
        exe,
        "--include-crypto",
        "--evidence",
        "--no-install-deps",  # never run the project's package manager
        "--spec-version",
        "1.7",
        "-o",
        str(out),
        str(root),
    ]


def _theia(exe: str, root: Path, out: Path) -> list[str]:
    return [exe, "dir", str(root)]


def _detector(root: Path, options: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    result = detector.detect(root, **options)
    return detector.to_cbom(result, name=root.name), result.coverage()


SCANNERS: dict[str, Scanner] = {
    "detector": Scanner("detector", builtin=_detector),
    "cdxgen": Scanner("cdxgen", _cdxgen, env={"CDXGEN_ALLOWED_COMMANDS": CDXGEN_ALLOWED_COMMANDS}),
    "cbomkit-theia": Scanner("cbomkit-theia", _theia, stdout_is_output=True),
}


@dataclass
class ScannerOutcome:
    run: ScannerRun
    document: dict[str, Any] | None = None
    not_inspected: list[str] = field(default_factory=list)


def run_builtin(
    scanner: Scanner, root: Path, options: Mapping[str, Any] | None = None
) -> ScannerOutcome:
    assert scanner.builtin is not None
    try:
        doc, not_inspected = scanner.builtin(root, options or {})
    except Exception as e:  # a detector bug must not abort the other scanners
        return ScannerOutcome(
            ScannerRun(
                name=scanner.name,
                version=__version__,
                status="error",
                message=f"failed ({type(e).__name__}: {e})",
            )
        )
    if issues := cbom.validate(doc):
        return ScannerOutcome(
            ScannerRun(
                name=scanner.name,
                version=__version__,
                status="error",
                message=f"output is not valid CycloneDX ({issues[0]})",
            )
        )
    return ScannerOutcome(
        ScannerRun(name=scanner.name, version=__version__, status="ok"),
        document=doc,
        not_inspected=not_inspected,
    )


def _scanner_version(exe: str, cwd: Path) -> str | None:
    try:
        done = subprocess.run(
            [exe, "--version"], capture_output=True, text=True, timeout=30, cwd=cwd, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = _VERSION_RE.search(done.stdout or "") if done.returncode == 0 else None
    return match.group(0) if match else None


def run_scanner(
    scanner: Scanner,
    exe: str | None,
    root: Path,
    work: Path,
    timeout: int,
    options: Mapping[str, Any] | None = None,
) -> ScannerOutcome:
    if scanner.builtin is not None:
        return run_builtin(scanner, root, options)
    assert scanner.command is not None
    if exe is None:
        return ScannerOutcome(
            ScannerRun(name=scanner.name, status="skipped", message="not installed (not on PATH)")
        )
    version = _scanner_version(exe, work)
    out = work / f"{scanner.name}.cdx.json"
    err = work / f"{scanner.name}.stderr"

    def failed(message: str) -> ScannerOutcome:
        return ScannerOutcome(
            ScannerRun(name=scanner.name, version=version, status="error", message=message)
        )

    try:
        with out.open("wb") as stdout, err.open("wb") as stderr:
            done = subprocess.run(
                scanner.command(exe, root, out),
                stdout=stdout if scanner.stdout_is_output else subprocess.DEVNULL,
                stderr=stderr,
                stdin=subprocess.DEVNULL,
                cwd=work,  # never write into the scanned tree
                timeout=timeout,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0", **scanner.env},
                check=False,
            )
    except subprocess.TimeoutExpired:
        return failed(f"timed out after {timeout} s")
    except OSError as e:
        return failed(f"could not start ({e.strerror or e})")
    if done.returncode != 0:
        return failed(f"exited with status {done.returncode}")
    if not out.is_file() or out.stat().st_size == 0:
        return failed("produced no output")
    try:
        doc = cbom.load_document(out)
    except cbom.CbomError:
        return failed("output is not JSON")
    if issues := cbom.validate(doc):
        return failed(f"output is not valid CycloneDX ({issues[0]})")
    return ScannerOutcome(ScannerRun(name=scanner.name, version=version, status="ok"), document=doc)


# ---------------------------------------------------------------------------- merging
def _components(doc: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Every component of a BOM, nested ones included, metadata component first."""
    stack: list[Any] = list(reversed(doc.get("components") or []))
    meta = (doc.get("metadata") or {}).get("component")
    if isinstance(meta, dict):
        stack.append(meta)
    while stack:
        comp = stack.pop()
        if isinstance(comp, dict):
            yield comp
            stack.extend(reversed(comp.get("components") or []))


def _rewrite_refs(value: Any, refs: Mapping[str, str], key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {k: _rewrite_refs(v, refs, k) for k, v in value.items()}
    if isinstance(value, list):
        if key in _REF_LIST_KEYS:
            return [refs.get(v, v) if isinstance(v, str) else v for v in value]
        return [_rewrite_refs(v, refs) for v in value]
    if key in _REF_KEYS and isinstance(value, str):
        return refs.get(value, value)
    return value


def merge_cboms(documents: Sequence[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Merge scanner outputs into one CycloneDX document.

    ``bom-ref`` values are namespaced per scanner (``<scanner>:<ref>``) so that two scanners
    cannot collide; references are rewritten accordingly. The first metadata component is
    kept as the root and the others are mapped onto it.
    """
    specs = {str(doc.get("specVersion")) for _, doc in documents}
    merged: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7" if "1.7" in specs or not specs else "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {"type": "application", "name": "crypto-impact", "version": __version__},
                    *({"type": "application", "name": name} for name, _ in documents),
                ]
            },
        },
        "components": [],
        "dependencies": [],
    }
    root_ref: str | None = None
    deps: dict[str, dict[str, list[str]]] = {}
    for name, original in documents:
        doc = copy.deepcopy(original)
        meta = (doc.get("metadata") or {}).get("component")
        refs: dict[str, str] = {}
        for i, comp in enumerate(_components(doc)):
            old = comp.get("bom-ref")
            if not isinstance(old, str) or not old:
                digest = hashlib.sha256(f"{i}:{comp.get('name')}".encode()).hexdigest()[:12]
                comp["bom-ref"] = old = f"anon-{digest}"
            new = refs.setdefault(old, f"{name}:{old}")
            if comp is meta and root_ref is not None:
                refs[old] = new = root_ref
            comp["bom-ref"] = new
        doc = _rewrite_refs(doc, refs)
        metadata = doc.get("metadata") or {}
        if name == "detector" and metadata.get("properties"):
            merged["metadata"]["properties"] = metadata["properties"]
        meta = metadata.get("component")
        if isinstance(meta, dict) and root_ref is None:
            merged["metadata"]["component"] = meta
            root_ref = meta["bom-ref"]
        merged["components"].extend(doc.get("components") or [])
        for dep in doc.get("dependencies") or []:
            if not isinstance(dep, dict) or not isinstance(dep.get("ref"), str):
                continue
            entry = deps.setdefault(dep["ref"], {"dependsOn": [], "provides": []})
            for k in ("dependsOn", "provides"):
                entry[k].extend(r for r in dep.get(k) or [] if r not in entry[k])
    merged["dependencies"] = [
        {"ref": ref, **{k: v for k, v in entry.items() if v}} for ref, entry in deps.items()
    ]
    if not merged["dependencies"]:
        del merged["dependencies"]
    return merged


# ---------------------------------------------------------------------------- cleaning
@dataclass
class CleaningReport:
    snippets_removed: int = 0
    key_material_removed: int = 0


def clean_cbom(
    doc: dict[str, Any], roots: Sequence[Path], relative_roots: Sequence[str] = ()
) -> CleaningReport:
    """In place: drop key material and code snippets, make local paths relative.

    ``roots`` are absolute paths of the scanned tree; ``relative_roots`` are the same tree as
    seen from the scanners' working directory (e.g. ``../checkout``), matched at the start of
    a value only.
    """
    report = CleaningReport()
    prefixes = sorted(
        {str(r).rstrip("/") for r in roots if r.is_absolute() and str(r) != "/"},
        key=len,
        reverse=True,
    )
    pattern = (
        re.compile("(?:" + "|".join(map(re.escape, prefixes)) + r")(/|(?![\w.-]))")
        if prefixes
        else None
    )
    starts = sorted({r.rstrip("/") + "/" for r in relative_roots if r not in ("", ".")})

    def relative(text: str) -> str:
        if pattern is not None:
            text = pattern.sub(lambda m: "" if m.group(1) == "/" else ".", text)
        for start in starts:
            if text.startswith(start):
                return text[len(start) :]
        return text

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            material = value.get("relatedCryptoMaterialProperties")
            if isinstance(material, dict) and "value" in material:
                del material["value"]
                report.key_material_removed += 1
            if "additionalContext" in value:  # evidence occurrence snippet
                del value["additionalContext"]
                report.snippets_removed += 1
            for k, v in value.items():
                value[k] = walk(v)
            return value
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, str):
            return relative(value)
        return value

    walk(doc)
    return report


# ---------------------------------------------------------------------------- sources
def is_remote(source: str) -> bool:
    if re.match(r"^[\w.-]+@[\w.-]+:", source):  # scp-like: git@github.com:org/repo.git
        return True
    parts = urlsplit(source)
    return parts.scheme in {"https", "ssh", "git"} and bool(parts.netloc)


def public_ref(source: str) -> str:
    """Remote URL without credentials, query or fragment (refuses embedded credentials)."""
    if not source.startswith(("https://", "ssh://", "git://")):
        return source
    parts = urlsplit(source)
    if parts.password or (parts.scheme == "https" and parts.username):
        raise ScanError("the URL embeds credentials; rely on your Git configuration instead")
    return parts._replace(query="", fragment="").geturl()


def _git(*args: str, cwd: Path | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"},
        check=False,
    )


def git_revision(root: Path) -> str | None:
    try:
        done = _git("rev-parse", "HEAD", cwd=root)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def shallow_clone(source: str, dest: Path, timeout: int) -> None:
    try:
        done = _git(
            "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
            "clone", "--depth=1", "--no-tags", "--single-branch", "--no-recurse-submodules",
            "--", source, str(dest),
            timeout=timeout,
        )  # fmt: skip
    except subprocess.TimeoutExpired as e:
        raise ScanError(f"git clone timed out after {timeout} s") from e
    except OSError as e:
        raise ScanError(f"cannot run git ({e})") from e
    if done.returncode != 0:
        lines = (done.stderr or "").strip().splitlines()
        raise ScanError(f"git clone failed: {lines[-1] if lines else done.returncode}")


def default_scope(source: str) -> str:
    name = Path(urlsplit(source).path if is_remote(source) else source).name
    name = re.sub(r"\.git$", "", name.split(":")[-1])
    slug = _SCOPE_RE.sub("-", name.lower()).strip("-._")[:64]
    return slug or "default"


# ---------------------------------------------------------------------------- scan
@dataclass
class ScanResult:
    envelope: ScanEnvelope
    notes: list[str] = field(default_factory=list)

    @property
    def scanners_ok(self) -> int:
        return sum(r.status == "ok" for s in self.envelope.sources for r in s.scanners)


def scan_repository(
    source: str,
    *,
    scope: str | None = None,
    scanners: Sequence[str] = ("detector",),
    timeout: int = DEFAULT_TIMEOUT,
    which: Callable[[str], str | None] = shutil.which,
    detector_options: Mapping[str, Any] | None = None,
) -> ScanResult:
    """Scan one repository (Git URL or local directory) and return a validated envelope.

    ``detector_options`` go to the built-in detector (``deps``, ``dep_patterns``...).
    """
    unknown = [s for s in scanners if s not in SCANNERS]
    if unknown or not scanners:
        raise ScanError(f"unknown scanner(s): {', '.join(unknown) or '(none selected)'}")
    remote = is_remote(source)
    ref = public_ref(source) if remote else source
    notes: list[str] = []

    with tempfile.TemporaryDirectory(prefix="crypto-impact-") as tmp:
        work = Path(tmp) / "work"
        work.mkdir()
        if remote:
            root = Path(tmp) / "checkout"
            shallow_clone(source, root, timeout)
        else:
            root = Path(source).expanduser()
            if not root.is_dir():
                raise ScanError(f"not a directory: {source}")
            ref = str(root.resolve().name)  # do not leak the local absolute path
        revision = git_revision(root)

        outcomes = [
            run_scanner(
                SCANNERS[name],
                None if SCANNERS[name].builtin else which(name),
                root.resolve(),
                work,
                timeout,
                detector_options if name == "detector" else None,
            )
            for name in scanners
        ]
        documents = [
            (SCANNERS[n].name, o.document) for n, o in zip(scanners, outcomes, strict=True)
        ]
        merged = merge_cboms([(n, d) for n, d in documents if d is not None])
        cleaning = clean_cbom(
            merged,
            [root, root.resolve(), Path(tmp), Path(tmp).resolve()],
            [os.path.relpath(root.resolve(), work.resolve())],
        )
        if cleaning.key_material_removed:
            notes.append(f"removed {cleaning.key_material_removed} key material value(s)")
        if issues := cbom.validate(merged) or key_material_issues(merged):
            raise ScanError(f"merged CBOM is invalid: {issues[0]}")

        codeowners_file, rules = load_codeowners(root)

    not_inspected = [f"{o.run.name}: {o.run.message}" for o in outcomes if o.run.status != "ok"]
    not_inspected += [f"{o.run.name}: {note}" for o in outcomes for note in o.not_inspected]
    owners = sorted({owner for rule in rules for owner in rule.owners})
    envelope = ScanEnvelope(
        schema_version=0,
        scan_id=uuid4(),
        created_at=datetime.now(UTC),
        collector=Collector(version=__version__),
        scope=Scope(id=scope or default_scope(source)),
        sources=[
            Source(
                kind="git" if remote else "path",
                ref=ref,
                revision=revision,
                scanners=[o.run for o in outcomes],
                not_inspected=not_inspected,
                owners=owners,
                codeowners=CodeOwners(
                    file=codeowners_file,
                    rules=[CodeOwnersRule(pattern=r.pattern, owners=list(r.owners)) for r in rules],
                )
                if codeowners_file
                else None,
            )
        ],
        redactions=Redactions(snippets_removed=cleaning.snippets_removed > 0),
        cbom=merged,
    )
    return ScanResult(envelope, notes)
