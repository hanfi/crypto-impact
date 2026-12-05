"""Command-line interface."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from . import __version__, advisory, cbom, certs, envelope
from .model import CryptoAsset

app = typer.Typer(
    name="crypto-impact",
    help="Cryptographic blast-radius analysis: find where to act when cryptography weakens.",
    no_args_is_help=True,
    add_completion=False,
)

Files = Annotated[list[Path], typer.Argument(exists=True, dir_okay=False, readable=True)]


class OutputFormat(StrEnum):
    text = "text"
    json = "json"


class SchemaName(StrEnum):
    advisory = "advisory"
    envelope = "envelope"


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
