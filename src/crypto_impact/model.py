"""Internal inventory model shared by the importers (CBOM, certificates, ...)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import expr as ex

CONFIDENCE_ORDER = {"unknown": 0, "probable": 1, "confirmed": 2}
type RuntimeDefault = str | int | list[str]


def weakest(confidences: list[str]) -> str:
    """Lowest confidence of a list (``unknown`` < ``probable`` < ``confirmed``)."""
    if not confidences:
        return "unknown"
    return min(confidences, key=lambda c: CONFIDENCE_ORDER[c])


@dataclass
class Classification:
    """What an asset rests on, how we know it, and how sure we are."""

    expr: ex.Expr
    source: str  # algorithmFamily | oid | name | tls | reference | combiner | none
    confidence: str  # confirmed | probable | unknown
    notes: list[str] = field(default_factory=list)

    @property
    def rendered(self) -> str:
        return ex.render(self.expr)

    def to_dict(self) -> dict[str, Any]:
        return {
            "expression": ex.to_obj(self.expr),
            "rendered": self.rendered,
            "families": sorted(ex.families(self.expr)),
            "algorithms": sorted(ex.algorithms(self.expr)),
            "source": self.source,
            "confidence": self.confidence,
            "notes": list(self.notes),
        }


@dataclass
class Occurrence:
    """Where an asset was found (file and line, endpoint, cloud resource...)."""

    location: str
    line: int | None = None
    offset: int | None = None
    symbol: str | None = None
    context: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass
class CryptoAsset:
    ref: str
    name: str | None
    asset_type: str  # algorithm | certificate | protocol | related-crypto-material
    classification: Classification
    primitive: str | None = None
    algorithm_family: str | None = None
    parameter_set: str | None = None
    curve: str | None = None
    oid: str | None = None
    key_size: int | None = None
    protocol: str | None = None
    protocol_version: str | None = None
    cipher_suites: list[str] = field(default_factory=list)
    tls_groups: list[str] = field(default_factory=list)
    tls_signature_schemes: list[str] = field(default_factory=list)
    occurrences: list[Occurrence] = field(default_factory=list)
    parent: str | None = None
    provided_by: list[str] = field(default_factory=list)
    details: dict[str, str] = field(default_factory=dict)
    unresolved: tuple[str, ...] = ()
    runtime_defaults: dict[str, RuntimeDefault] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "ref": self.ref,
            "name": self.name,
            "asset_type": self.asset_type,
            "classification": self.classification.to_dict(),
        }
        for key in (
            "primitive",
            "algorithm_family",
            "parameter_set",
            "curve",
            "oid",
            "key_size",
            "protocol",
            "protocol_version",
            "parent",
        ):
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        for key in ("cipher_suites", "tls_groups", "tls_signature_schemes", "provided_by"):
            value = getattr(self, key)
            if value:
                data[key] = list(value)
        if self.occurrences:
            data["occurrences"] = [o.to_dict() for o in self.occurrences]
        if self.details:
            data["details"] = dict(self.details)
        if self.unresolved:
            data["unresolved"] = list(self.unresolved)
        if self.runtime_defaults:
            data["runtime_defaults"] = dict(self.runtime_defaults)
        return data
