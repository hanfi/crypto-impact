"""Command-line interface."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from . import (
    __version__,
    advisory,
    agent_prompt,
    cbom,
    certs,
    collector,
    dependencies,
    detector,
    envelope,
    impact,
    report,
)
from .model import CryptoAsset
from .owners import rules_from_records

app = typer.Typer(
    name="crypto-impact",
    help="Cryptographic blast-radius analysis: find where to act when cryptography weakens.",
    no_args_is_help=True,
    add_completion=False,
)

Files = Annotated[list[Path], typer.Argument(exists=True, dir_okay=False, readable=True)]
DepsOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--deps",
        help="Python environment you already installed (venv or site-packages), repeatable. "
        "The packages the code imports, directly or not, are read too; nothing is installed "
        "or run.",
    ),
]
DepOption = Annotated[
    list[str] | None,
    typer.Option(
        "--dep", help="Report findings for these packages (glob; keeps import traversal)."
    ),
]


def _check_deps(deps: list[Path] | None) -> None:
    for path in deps or []:
        try:
            dependencies.python_sites(path)
        except dependencies.DepsError as err:
            typer.echo(f"error: {err}", err=True)
            raise typer.Exit(1) from err


def _print_dependencies(reads: list[str]) -> None:
    for line in reads:
        typer.echo(f"deps    {line}")


class OutputFormat(StrEnum):
    text = "text"
    json = "json"


class SchemaName(StrEnum):
    advisory = "advisory"
    envelope = "envelope"


class ReportFormat(StrEnum):
    markdown = "markdown"
    json = "json"
    sarif = "sarif"


class FailOn(StrEnum):
    never = "never"
    affected = "affected"
    possibly = "possibly"


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command("validate-cbom")
def validate_cbom(files: Files) -> None:
    """Validate CycloneDX 1.6 / 1.7 documents against the bundled official schemas."""
    failed = 0
    for path in files:
        try:
            doc = cbom.load_document(path)
        except cbom.CbomError as err:
            typer.echo(f"FAIL {path}: {err}")
            failed += 1
            continue
        issues = cbom.validate(doc)
        if issues:
            failed += 1
            typer.echo(f"FAIL {path} (CycloneDX {doc.get('specVersion')})")
            for issue in issues:
                typer.echo(f"     {issue}")
        else:
            typer.echo(f"ok   {path} (CycloneDX {doc.get('specVersion')})")
    raise typer.Exit(1 if failed else 0)


@app.command("validate-advisory")
def validate_advisory(files: Files) -> None:
    """Validate advisory / scenario files (YAML)."""
    failed = 0
    for path in files:
        try:
            adv = advisory.load_advisory(path)
        except advisory.AdvisoryError as err:
            failed += 1
            typer.echo(f"FAIL {err}")
        else:
            typer.echo(f"ok   {path} ({adv.id}, {adv.kind}, {adv.status})")
    raise typer.Exit(1 if failed else 0)


@app.command("validate-envelope")
def validate_envelope(files: Files) -> None:
    """Validate scan envelopes (JSON), including the CBOM they carry."""
    failed = 0
    for path in files:
        env, issues = envelope.load_envelope(path)
        if issues:
            failed += 1
            typer.echo(f"FAIL {path}")
            for issue in issues:
                typer.echo(f"     {issue}")
        else:
            assert env is not None
            typer.echo(f"ok   {path} (scope {env.scope.id}, {len(env.sources)} source(s))")
    raise typer.Exit(1 if failed else 0)


def _assets_from(path: Path) -> tuple[str, list[CryptoAsset]]:
    if path.suffix.lower() in certs.CERT_SUFFIXES:
        return "X.509", certs.assets_from_file(path)
    doc = cbom.load_document(path)
    inventory = cbom.extract(doc)
    return f"CycloneDX {inventory.spec_version}", inventory.assets


def _location(asset: CryptoAsset) -> str:
    if not asset.occurrences:
        return ""
    occ = asset.occurrences[0]
    more = f" (+{len(asset.occurrences) - 1})" if len(asset.occurrences) > 1 else ""
    return f"{occ.location}:{occ.line}{more}" if occ.line else f"{occ.location}{more}"


@app.command()
def classify(
    files: Files,
    output: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.text,
) -> None:
    """Show what each cryptographic asset rests on (CBOM JSON files or certificates)."""
    results = []
    failed = 0
    for path in files:
        try:
            kind, assets = _assets_from(path)
        except (cbom.CbomError, certs.CertificateError) as err:
            failed += 1
            typer.echo(f"error: {err}", err=True)
            continue
        results.append((path, kind, assets))

    if output is OutputFormat.json:
        typer.echo(
            json.dumps(
                [
                    {"file": str(p), "format": k, "assets": [a.to_dict() for a in assets]}
                    for p, k, assets in results
                ],
                indent=2,
            )
        )
    else:
        for path, kind, assets in results:
            typer.echo(f"{path} ({kind}, {len(assets)} cryptographic asset(s))")
            for a in assets:
                c = a.classification
                typer.echo(
                    f"  {(a.name or a.ref)[:34]:34} {a.asset_type[:12]:12} {c.rendered}"
                    f"  [{c.source}, {c.confidence}]"
                )
                if loc := _location(a):
                    typer.echo(f"  {'':34} at {loc}")
                for note in c.notes:
                    typer.echo(f"  {'':34} ! {note}")
    raise typer.Exit(1 if failed else 0)


@app.command()
def scan(
    source: Annotated[str, typer.Argument(help="Git URL (cloned shallow) or local directory.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Envelope file to write.")],
    scope: Annotated[
        str | None, typer.Option(help="Scope id (default: derived from the repository name).")
    ] = None,
    scanner: Annotated[
        list[str] | None,
        typer.Option(
            "--scanner",
            "-s",
            help=f"Repeatable; default: detector. Available: {', '.join(collector.SCANNERS)}.",
        ),
    ] = None,
    timeout: Annotated[int, typer.Option(min=1, help="Per scanner, in seconds.")] = (
        collector.DEFAULT_TIMEOUT
    ),
    deps: DepsOption = None,
    dep: DepOption = None,
    include_tests: Annotated[bool, typer.Option(help="Also read test files.")] = False,
) -> None:
    """Scan a repository with the built-in detector or explicitly selected scanners."""
    selected = tuple(scanner or ("detector",))
    if deps and "detector" not in selected:
        typer.echo("error: --deps requires the built-in detector", err=True)
        raise typer.Exit(1)
    _check_deps(deps)
    try:
        result = collector.scan_repository(
            source,
            scope=scope,
            scanners=selected,
            timeout=timeout,
            detector_options={
                "deps": deps or [],
                "dep_patterns": dep or [],
                "include_tests": include_tests,
            },
        )
    except (collector.ScanError, ValueError) as err:
        typer.echo(f"error: {err}", err=True)
        raise typer.Exit(1) from err
    env = result.envelope
    output.write_text(env.model_dump_json(indent=2, exclude_none=True) + "\n", encoding="utf-8")
    src = env.sources[0]
    for run in src.scanners:
        msg = f" ({run.message})" if run.message else ""
        typer.echo(f"{run.status:7} {run.name}{' ' + run.version if run.version else ''}{msg}")
    for note in result.notes:
        typer.echo(f"note    {note}")
    failures = {f"{run.name}: {run.message}" for run in src.scanners if run.status != "ok"}
    for gap in src.not_inspected:
        if gap not in failures:
            typer.echo(f"gap     {gap}")
    assets = len(cbom.extract(env.cbom).assets)
    owners = f", CODEOWNERS: {src.codeowners.file}" if src.codeowners else ", no CODEOWNERS"
    typer.echo(f"wrote {output}: {assets} cryptographic asset(s){owners}")
    raise typer.Exit(0 if result.scanners_ok else 1)


@app.command()
def detect(
    root: Annotated[Path, typer.Argument(exists=True, file_okay=False, help="Source directory.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="CBOM file to write.")],
    include_tests: Annotated[bool, typer.Option(help="Also read test files.")] = False,
    deps: DepsOption = None,
    dep: DepOption = None,
) -> None:
    """Find crypto API calls in Python, Go and Java sources and write a CycloneDX CBOM.

    Only reads files: the project is never built or run. Paths in the CBOM are relative
    to ROOT.
    """
    _check_deps(deps)
    result = detector.detect(
        root, include_tests=include_tests, deps=deps or [], dep_patterns=dep or []
    )
    doc = detector.to_cbom(result, name=root.resolve().name)
    _print_dependencies(
        [f"{r.label}: {r.files} file(s), {r.detections} finding(s)" for r in result.dependencies]
        + [f"{label}: crypto library (its callers are reported)" for label in result.providers]
    )
    output.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    read = ", ".join(f"{n} {lang}" for lang, n in sorted(result.files_read.items()))
    for gap in result.coverage():
        typer.echo(f"gap     {gap}")
    typer.echo(
        f"wrote {output}: {len(doc['components'])} asset(s), {len(result.detections)} "
        f"occurrence(s), files read: {read or 'none'}"
    )


def _load_advisory(spec: str) -> advisory.Advisory:
    path = Path(spec)
    if path.is_file():
        return advisory.load_advisory(path)
    for adv in advisory.builtin_scenarios():
        if adv.id == spec:
            return adv
    raise advisory.AdvisoryError(f"{spec}: no such file or built-in scenario")


def _load_inventory(path: Path) -> report.Inventory:
    if path.suffix.lower() in certs.CERT_SUFFIXES:
        return report.Inventory(str(path), certs.assets_from_file(path))
    doc = cbom.load_document(path)
    if "cbom" in doc and "schema_version" in doc:
        env, issues = envelope.validate_envelope(doc)
        if issues or env is None:
            raise cbom.CbomError(f"{path}: invalid scan envelope ({issues[0]})")
        sources = env.sources
        rules = []
        if len(sources) == 1 and sources[0].codeowners:
            rules = rules_from_records([(r.pattern, r.owners) for r in sources[0].codeowners.rules])
        return report.Inventory(
            label=", ".join(s.ref for s in sources),
            assets=cbom.extract(env.cbom).assets,
            owner_rules=rules,
            scanners=[(r.name, r.status, r.message) for s in sources for r in s.scanners],
            not_inspected=[item for s in sources for item in s.not_inspected],
            revision=sources[0].revision if len(sources) == 1 else None,
            coverage_reported=True,
        )
    if issues := cbom.validate(doc):
        raise cbom.CbomError(f"{path}: invalid CycloneDX document ({issues[0]})")
    metadata = doc.get("metadata") or {}
    return report.Inventory(
        str(path),
        cbom.extract(doc).assets,
        not_inspected=cbom.property_values(metadata, cbom.NOT_INSPECTED_PROPERTY),
        coverage_reported=bool(cbom.property_values(metadata, cbom.DETECTOR_CATALOG_PROPERTY)),
    )


@app.command("impact")
def impact_command(
    advisory_spec: Annotated[
        str, typer.Argument(metavar="ADVISORY", help="Advisory file or built-in scenario id.")
    ],
    inputs: Files,
    output_format: Annotated[ReportFormat, typer.Option("--format", "-f")] = (
        ReportFormat.markdown
    ),
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    fail_on: Annotated[
        FailOn, typer.Option(help="Exit with status 3 when findings reach this level.")
    ] = FailOn.never,
    require_coverage: Annotated[
        bool,
        typer.Option(help="Exit with status 4 when coverage is incomplete or not reported."),
    ] = False,
    agent_prompt_out: Annotated[
        Path | None,
        typer.Option(help="Create a local triage prompt file without starting an agent."),
    ] = None,
) -> None:
    """Show what an advisory touches in scan envelopes, CBOMs or certificates."""
    try:
        adv = _load_advisory(advisory_spec)
        if adv.kind == "implementation":
            raise advisory.AdvisoryError(
                "implementation advisories are not evaluated yet (package version matching)"
            )
        if adv.status == "withdrawn":
            raise advisory.AdvisoryError(f"{adv.id}: withdrawn advisories are not evaluated")
        inventories = [_load_inventory(p) for p in inputs]
    except (advisory.AdvisoryError, cbom.CbomError, certs.CertificateError) as err:
        typer.echo(f"error: {err}", err=True)
        raise typer.Exit(1) from err
    rep = report.build_report(adv, [(i, impact.evaluate(adv, i.assets)) for i in inventories])
    if agent_prompt_out is not None:
        try:
            if output is not None and output.resolve() == agent_prompt_out.resolve():
                raise OSError("--output and --agent-prompt-out must be different files")
            agent_prompt.write(agent_prompt_out, rep)
            # A case-insensitive filesystem can alias names that resolve() compared as distinct.
            if output is not None and output.exists() and output.samefile(agent_prompt_out):
                raise OSError("--output and --agent-prompt-out must be different files")
        except (OSError, RuntimeError) as err:
            typer.echo(f"error writing agent prompt: {err}", err=True)
            raise typer.Exit(1) from err
        typer.echo(f"wrote agent prompt to {agent_prompt_out}", err=True)
    if output_format is ReportFormat.markdown:
        text = report.to_markdown(rep)
    else:
        data = report.to_json(rep) if output_format is ReportFormat.json else report.to_sarif(rep)
        text = json.dumps(data, indent=2) + "\n"
    if output:
        output.write_text(text, encoding="utf-8")
        typer.echo(
            f"wrote {output}: {rep.count(impact.Status.AFFECTED)} affected, "
            f"{rep.count(impact.Status.POSSIBLY)} to verify, "
            f"{rep.count(impact.Status.PARTIAL)} hybrid(s) partially affected, "
            f"{rep.count(impact.Status.UNCLASSIFIED)} unclassified"
        )
    else:
        typer.echo(text, nl=False)
    if require_coverage:
        incomplete = [i.label for i in inventories if i.coverage != "no-gaps-reported"]
        if incomplete:
            typer.echo(f"coverage incomplete or not reported: {', '.join(incomplete)}", err=True)
            raise typer.Exit(4)
    hit = rep.count(impact.Status.AFFECTED)
    if fail_on is FailOn.possibly:  # strict: unknown is not safe
        hit += rep.count(impact.Status.POSSIBLY) + rep.count(impact.Status.UNCLASSIFIED)
    raise typer.Exit(3 if fail_on is not FailOn.never and hit else 0)


@app.command()
def scenarios() -> None:
    """List the built-in scenarios."""
    for adv in advisory.builtin_scenarios():
        typer.echo(f"{adv.id:32} {adv.title}")


@app.command()
def schema(name: SchemaName) -> None:
    """Print the JSON Schema of the advisory or scan envelope format."""
    data = advisory.json_schema() if name is SchemaName.advisory else envelope.json_schema()
    typer.echo(json.dumps(data, indent=2, sort_keys=True))


if __name__ == "__main__":  # pragma: no cover
    app()
