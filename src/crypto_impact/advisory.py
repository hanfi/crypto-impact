"""Advisory / scenario format, version 0. See docs/advisory-format.md."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from .resources import data_path, list_files
from .taxonomy import cyclonedx_algorithm_families, default_taxonomy

_TAX = default_taxonomy()
FAMILY_CODES = sorted(_TAX.families)
ALGORITHM_NAMES = sorted(cyclonedx_algorithm_families() | set(_TAX.generic_algorithms))
AdvisoryId = Annotated[str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9._-]{2,63}$")]
FamilyCode = Annotated[str, Field(json_schema_extra={"enum": FAMILY_CODES})]
AlgorithmName = Annotated[str, Field(json_schema_extra={"enum": ALGORITHM_NAMES})]
Primitive = Literal[
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
    "key-agree", "kem", "ae", "combiner", "key-wrap", "other", "unknown",
]  # fmt: skip
NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IntRange(_Strict):
    """Numeric bound, e.g. ``{lt: 3072}``. All given bounds must hold."""

    lt: int | None = None
    lte: int | None = None
    gt: int | None = None
    gte: int | None = None
    eq: int | None = None

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        if all(v is None for v in self.__dict__.values()):
            raise ValueError("give at least one of lt, lte, gt, gte, eq")
        return self


class Matcher(_Strict):
    """Describes affected assets. Fields are combined with AND; at least one is required."""

    family: FamilyCode | None = Field(None, description="Assumption family code.")
    algorithm_family: AlgorithmName | None = Field(
        None, description="CycloneDX algorithmFamily value or generic name (RSA, EC...)."
    )
    parameter_set: list[NonEmptyStr] | None = Field(
        None, description="Parameter sets, e.g. ML-KEM-512 (matched on name / identifier)."
    )
    curve: list[NonEmptyStr] | None = Field(None, description="Elliptic curves, e.g. secp256r1.")
    primitive: list[Primitive] | None = None
    key_size: IntRange | None = None
    tls_group: list[NonEmptyStr] | None = None
    tls_signature_scheme: list[NonEmptyStr] | None = None
    oid: list[NonEmptyStr] | None = None

    @field_validator("family")
    @classmethod
    def _known_family(cls, value: str | None) -> str | None:
        if value is not None and value not in _TAX.families:
            raise ValueError(f"unknown family {value!r} (known: {', '.join(FAMILY_CODES)})")
        return value

    @field_validator("algorithm_family")
    @classmethod
    def _known_algorithm(cls, value: str | None) -> str | None:
        if value is not None and value not in ALGORITHM_NAMES:
            raise ValueError(f"unknown algorithm family {value!r}")
        return value

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if all(v is None for v in self.__dict__.values()):
            raise ValueError("a matcher needs at least one field")
        return self


class Reference(_Strict):
    url: AnyHttpUrl
    title: str | None = None


class ImpactModel(_Strict):
    confidentiality: Literal["retroactive", "future", "none", "unknown"] = Field(
        description="retroactive: data already captured can be decrypted."
    )
    authenticity: Literal["immediate", "future", "none", "unknown"] = Field(
        description="immediate: forgery is possible now."
    )


class VersionRange(_Strict):
    """OSV-style range: affected from ``introduced`` up to (excluding) ``fixed``."""

    introduced: NonEmptyStr
    fixed: NonEmptyStr | None = None
    last_affected: NonEmptyStr | None = None


class AffectedPackage(_Strict):
    purl: Annotated[str, StringConstraints(pattern=r"^pkg:[a-z0-9.+-]+/.+")]
    ranges: list[VersionRange] = Field(min_length=1)
    ids: list[NonEmptyStr] = Field(default_factory=list, description="CVE, GHSA, OSV ids.")


class Remediation(_Strict):
    summary: NonEmptyStr
    recommended: list[NonEmptyStr] = Field(default_factory=list)


class Advisory(_Strict):
    schema_version: Literal[0]
    id: AdvisoryId
    kind: Literal["algorithmic", "implementation"]
    status: Literal["published", "scenario", "withdrawn"]
    title: NonEmptyStr
    summary: str | None = None
    published: dt.date
    updated: dt.date | None = None
    references: list[Reference] = Field(default_factory=list)
    impact: ImpactModel
    affects: list[Matcher] = Field(default_factory=list)
    exclusions: list[Matcher] = Field(default_factory=list)
    hybrid_policy: Literal["all-components", "any-component"] = "all-components"
    packages: list[AffectedPackage] = Field(default_factory=list)
    remediation: Remediation | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.kind == "algorithmic" and not self.affects:
            raise ValueError("an algorithmic advisory needs at least one 'affects' matcher")
        if self.kind == "implementation" and not self.packages:
            raise ValueError("an implementation advisory needs at least one 'packages' entry")
        if self.updated and self.updated < self.published:
            raise ValueError("'updated' is earlier than 'published'")
        return self


class AdvisoryError(ValueError):
    """Raised when an advisory file is unreadable or invalid."""


def parse_advisory(data: Any, *, source: str = "<data>") -> Advisory:
    try:
        return Advisory.model_validate(data)
    except ValidationError as err:
        lines = [f"  {'.'.join(map(str, e['loc'])) or '<root>'}: {e['msg']}" for e in err.errors()]
        raise AdvisoryError(f"{source}: invalid advisory\n" + "\n".join(lines)) from err


def load_advisory(path: Path) -> Advisory:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as err:
        raise AdvisoryError(f"{path}: cannot read YAML ({err})") from err
    return parse_advisory(data, source=str(path))


def builtin_scenarios() -> list[Advisory]:
    """Scenarios shipped with the package (``data/scenarios``)."""
    result = []
    for name in list_files("scenarios", suffix=".yaml"):
        text = data_path("scenarios", name).read_text(encoding="utf-8")
        result.append(parse_advisory(yaml.safe_load(text), source=f"scenarios/{name}"))
    return result


def json_schema() -> dict[str, Any]:
    schema = Advisory.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "urn:crypto-impact:schema:advisory:v0"
    schema["title"] = "crypto-impact advisory (schema version 0)"
    return schema
