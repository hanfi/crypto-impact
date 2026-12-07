"""Scan envelope, version 0: what a collector pushes to the tracking platform.

The envelope wraps a CycloneDX CBOM with the metadata needed to track an inventory over
time: which scope it belongs to, which sources were scanned, with which scanners, and what
could *not* be inspected. See docs/scan-envelope.md.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
)

from . import cbom
from .cbom import ValidationIssue

NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]
ScopeId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Collector(_Strict):
    name: NonEmptyStr = "crypto-impact"
    version: NonEmptyStr


class Scope(_Strict):
    id: ScopeId = Field(description="Stable identifier chosen by the user, e.g. 'payments'.")
    name: str | None = None


class ScannerRun(_Strict):
    name: NonEmptyStr
    version: str | None = None
    status: Literal["ok", "error", "skipped"]
    message: str | None = None


class CodeOwnersRule(_Strict):
    pattern: NonEmptyStr
    owners: list[NonEmptyStr] = Field(
        default_factory=list, description="Empty list: the pattern clears ownership."
    )


class CodeOwners(_Strict):
    file: NonEmptyStr = Field(description="Path of the CODEOWNERS file in the repository.")
    rules: list[CodeOwnersRule] = Field(description="In file order; the last match wins.")


class Source(_Strict):
    kind: Literal["git", "path", "endpoint", "gcp"]
    ref: NonEmptyStr = Field(description="Repository URL, path, host:port or GCP project id.")
    revision: str | None = Field(None, description="Commit SHA for git sources.")
    scanners: list[ScannerRun] = Field(min_length=1)
    not_inspected: list[NonEmptyStr] = Field(
        default_factory=list,
        description="What could not be inspected (unsupported language, scan error...).",
    )
    owners: list[NonEmptyStr] = Field(
        default_factory=list, description="Every owner named for this source."
    )
    codeowners: CodeOwners | None = Field(
        None, description="CODEOWNERS rules, to find the owner of each finding's file."
    )


class Redactions(_Strict):
    snippets_removed: bool = False
    hostnames_hashed: bool = False


class ScanEnvelope(_Strict):
    schema_version: Literal[0]
    scan_id: UUID
    created_at: AwareDatetime
    collector: Collector
    scope: Scope
    sources: list[Source] = Field(min_length=1)
    redactions: Redactions = Field(default_factory=Redactions)
    cbom: dict[str, Any] = Field(description="CycloneDX 1.6 or 1.7 document.")


def validate_envelope(data: Any) -> tuple[ScanEnvelope | None, list[ValidationIssue]]:
    """Validate the envelope and the CBOM it carries."""
    try:
        envelope = ScanEnvelope.model_validate(data)
    except ValidationError as err:
        return None, [ValidationIssue(".".join(map(str, e["loc"])), e["msg"]) for e in err.errors()]
    issues = [
        ValidationIssue(f"cbom/{i.path}" if i.path else "cbom", i.message)
        for i in cbom.validate(envelope.cbom)
    ]
    issues += key_material_issues(envelope.cbom)
    return envelope, issues


def key_material_issues(doc: dict[str, Any]) -> list[ValidationIssue]:
    """Report any key material value: envelopes must carry metadata only."""
    issues = []

    def walk(components: list[Any], path: str) -> None:
        for i, comp in enumerate(components):
            if not isinstance(comp, dict):
                continue
            here = f"{path}/{i}"
            props = (comp.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties")
            if isinstance(props, dict) and props.get("value"):
                issues.append(
                    ValidationIssue(
                        f"cbom{here}/cryptoProperties/relatedCryptoMaterialProperties/value",
                        "key material must not be sent; remove the value",
                    )
                )
            walk(comp.get("components") or [], f"{here}/components")

    walk(doc.get("components") or [], "/components")
    return issues


def load_envelope(path: Path) -> tuple[ScanEnvelope | None, list[ValidationIssue]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        return None, [ValidationIssue("", f"cannot read JSON ({err})")]
    return validate_envelope(data)


def json_schema() -> dict[str, Any]:
    schema = ScanEnvelope.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "urn:crypto-impact:schema:scan-envelope:v0"
    schema["title"] = "crypto-impact scan envelope (schema version 0)"
    return schema
