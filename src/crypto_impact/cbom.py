"""CycloneDX CBOM (1.6 / 1.7) validation and extraction into the internal model."""

from __future__ import annotations

import itertools
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from . import expr as ex
from .model import Classification, CryptoAsset, Occurrence, RuntimeDefault, weakest
from .resources import list_files, load_json
from .taxonomy import CONFIRMED, PROBABLE, Taxonomy, default_taxonomy

SUPPORTED_SPEC_VERSIONS = ("1.6", "1.7")
NOT_INSPECTED_PROPERTY = "crypto-impact:not-inspected"
DETECTOR_CATALOG_PROPERTY = "crypto-impact:detector-catalog"
UNRESOLVED_PROPERTY = "crypto-impact:unresolved"
RUNTIME_DEFAULTS_PROPERTY = "crypto-impact:runtime-defaults"

_KEY_SIZE = re.compile(r"(?<!\d)(1024|1536|2048|3072|4096|6144|7680|8192|15360)(?!\d)")


class CbomError(ValueError):
    """Raised when a document cannot be read as a CycloneDX BOM."""


@dataclass(frozen=True)
class ValidationIssue:
    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path or '<root>'}: {self.message}"


# ---------------------------------------------------------------------------- validation
@cache
def _registry() -> Registry:
    resources = []
    for name in list_files("cyclonedx", suffix=".schema.json"):
        doc = load_json("cyclonedx", name)
        resources.append((doc["$id"], Resource.from_contents(doc)))
    return Registry().with_resources(resources)


@cache
def _validator(spec_version: str) -> Draft7Validator:
    schema = load_json("cyclonedx", f"bom-{spec_version}.schema.json")
    return Draft7Validator(schema, registry=_registry())


def load_document(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise CbomError(f"{path}: cannot read JSON ({err})") from err
    if not isinstance(doc, dict):
        raise CbomError(f"{path}: top-level JSON value is not an object")
    return doc


def validate(doc: dict[str, Any], *, max_issues: int = 50) -> list[ValidationIssue]:
    """Validate a CycloneDX document offline against the bundled official schema."""
    if doc.get("bomFormat") != "CycloneDX":
        return [ValidationIssue("bomFormat", "expected 'CycloneDX'")]
    spec = doc.get("specVersion")
    if spec not in SUPPORTED_SPEC_VERSIONS:
        return [
            ValidationIssue(
                "specVersion",
                f"unsupported version {spec!r} (supported: {', '.join(SUPPORTED_SPEC_VERSIONS)})",
            )
        ]
    errors = sorted(_validator(spec).iter_errors(doc), key=lambda e: list(map(str, e.path)))
    return [ValidationIssue("/".join(map(str, e.path)), e.message) for e in errors[:max_issues]]


# ---------------------------------------------------------------------------- extraction
@dataclass
class CbomInventory:
    spec_version: str
    assets: list[CryptoAsset]
    components: dict[str, dict[str, Any]] = field(default_factory=dict)
    dependencies: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    def asset(self, ref: str) -> CryptoAsset | None:
        return next((a for a in self.assets if a.ref == ref), None)


def extract(doc: dict[str, Any], taxonomy: Taxonomy | None = None) -> CbomInventory:
    """Turn every ``cryptographic-asset`` of a CBOM into a classified :class:`CryptoAsset`."""
    tax = taxonomy or default_taxonomy()
    raw: dict[str, tuple[dict[str, Any], str | None]] = {}
    order: list[str] = []
    counter = itertools.count()

    def visit(comp: dict[str, Any], parent: str | None) -> None:
        ref = comp.get("bom-ref") or f"#{next(counter)}"
        while ref in raw:  # duplicated bom-ref: keep both, disambiguate the second
            ref = f"{ref}#{next(counter)}"
        raw[ref] = (comp, parent)
        order.append(ref)
        for child in comp.get("components") or []:
            visit(child, ref)

    meta = (doc.get("metadata") or {}).get("component")
    if isinstance(meta, dict):
        visit(meta, None)
    for comp in doc.get("components") or []:
        visit(comp, None)

    dependencies: dict[str, dict[str, list[str]]] = {}
    provided_by: dict[str, list[str]] = defaultdict(list)
    for dep in doc.get("dependencies") or []:
        if "ref" not in dep:
            continue
        entry = {
            "dependsOn": list(dep.get("dependsOn") or []),
            "provides": list(dep.get("provides") or []),
        }
        dependencies[dep["ref"]] = entry
        for provided in entry["provides"]:
            provided_by[provided].append(dep["ref"])

    resolver = _Resolver(raw, dependencies, tax)
    assets: list[CryptoAsset] = []
    components: dict[str, dict[str, Any]] = {}
    for ref in order:
        comp, parent = raw[ref]
        if comp.get("cryptoProperties"):
            asset = _asset(ref, comp, parent, resolver.classify(ref), tax)
            asset.provided_by = list(provided_by.get(ref, []))
            assets.append(asset)
        else:
            components[ref] = {
                k: comp[k] for k in ("type", "name", "version", "purl", "group") if k in comp
            }
    return CbomInventory(
        spec_version=str(doc.get("specVersion")),
        assets=assets,
        components=components,
        dependencies=dependencies,
    )


def _occurrences(comp: dict[str, Any]) -> list[Occurrence]:
    result = []
    for occ in (comp.get("evidence") or {}).get("occurrences") or []:
        if "location" not in occ:
            continue
        result.append(
            Occurrence(
                location=str(occ["location"]),
                line=occ.get("line"),
                offset=occ.get("offset"),
                symbol=occ.get("symbol"),
                context=occ.get("additionalContext"),
            )
        )
    return result


def _asset(
    ref: str,
    comp: dict[str, Any],
    parent: str | None,
    classification: Classification,
    tax: Taxonomy,
) -> CryptoAsset:
    cp = comp["cryptoProperties"]
    ap = cp.get("algorithmProperties") or {}
    pp = cp.get("protocolProperties") or {}
    mp = cp.get("relatedCryptoMaterialProperties") or {}
    certp = cp.get("certificateProperties") or {}
    suites = pp.get("cipherSuites") or []

    unresolved = property_values(comp, UNRESOLVED_PROPERTY)
    key_size = mp.get("size")
    name = comp.get("name")
    if key_size is None and ex.families(classification.expr) & {"IFP", "DLP-FF"}:
        identifier = ap.get("parameterSetIdentifier") or ""
        if _property(comp, ALGORITHM_PROPERTY) and re.fullmatch(r"[0-9]{1,6}", identifier):
            key_size = int(identifier)
        elif name and not unresolved:
            match = _KEY_SIZE.search(name)
            key_size = int(match.group(1)) if match else None

    details = {
        k: str(certp[k])
        for k in ("subjectName", "issuerName", "notValidBefore", "notValidAfter")
        if certp.get(k)
    }
    if mp.get("type"):
        details["materialType"] = str(mp["type"])
    if dependency := _property(comp, DEPENDENCY_PROPERTY):
        details["dependency"] = dependency
    if dependency_path := _property(comp, DEPENDENCY_PATH_PROPERTY):
        details["dependency_path"] = dependency_path
    if _property(comp, REACHABLE_PROPERTY) == "false":
        details["reachable"] = "false"

    return CryptoAsset(
        ref=ref,
        name=name,
        asset_type=str(cp.get("assetType", "unknown")),
        classification=classification,
        primitive=ap.get("primitive"),
        algorithm_family=ap.get("algorithmFamily"),
        parameter_set=ap.get("parameterSetIdentifier"),
        curve=ap.get("ellipticCurve") or ap.get("curve") or _described_curve(comp),
        oid=cp.get("oid"),
        key_size=key_size,
        protocol=pp.get("type"),
        protocol_version=pp.get("version"),
        cipher_suites=[s["name"] for s in suites if s.get("name")],
        tls_groups=[g for s in suites for g in s.get("tlsGroups") or []],
        tls_signature_schemes=[g for s in suites for g in s.get("tlsSignatureSchemes") or []],
        occurrences=_occurrences(comp),
        parent=parent,
        details=details,
        unresolved=tuple(unresolved),
        runtime_defaults=_runtime_defaults(comp, unresolved),
    )


ALGORITHM_PROPERTY = "crypto-impact:algorithm"
"""CycloneDX property naming the algorithm in taxonomy terms when ``algorithmFamily`` cannot.

CycloneDX has no family value for "an RSA key" or "an EC key" (only RSASSA-PSS, ECDSA...);
our detector knows it is RSA without knowing the scheme, so it says so here.
"""


DEPENDENCY_PROPERTY = "crypto-impact:dependency"
"""Set when the asset was found inside a dependency: "<package> <version>"."""

DEPENDENCY_PATH_PROPERTY = "crypto-impact:dependency-path"
"""How the project pulls the dependency in: "pydantic 2.1 > email-validator 2.4 > dnspython 2.9"."""

REACHABLE_PROPERTY = "crypto-impact:reachable"
""""false" when no static import chain from the project reaches the dependency code."""

DEPENDENCY_PREFIX = "python-env:"
"""Location prefix of an occurrence inside a dependency (path relative to site-packages)."""


def property_values(container: dict[str, Any], name: str) -> list[str]:
    return [
        str(prop["value"])
        for prop in container.get("properties") or []
        if isinstance(prop, dict) and prop.get("name") == name and prop.get("value")
    ]


def _property(comp: dict[str, Any], name: str) -> str | None:
    return next(iter(property_values(comp, name)), None)


def _runtime_defaults(comp: dict[str, Any], unresolved: list[str]) -> dict[str, RuntimeDefault]:
    raw = _property(comp, RUNTIME_DEFAULTS_PROPERTY)
    if not raw or not unresolved:
        return {}
    try:
        values = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(values, dict):
        return {}
    return {
        key: value
        for key in unresolved
        if isinstance(value := values.get(key), str)
        or type(value) is int
        or (isinstance(value, list) and all(isinstance(item, str) for item in value))
    }


_DESCRIBED_CURVE = re.compile(r"\bCurve:\s*([\w-]+)")


def _described_curve(comp: dict[str, Any]) -> str | None:
    """cbomkit-theia puts the curve of a key in the description ("Curve: P-256;...")."""
    match = _DESCRIBED_CURVE.search(str(comp.get("description") or ""))
    return match.group(1) if match else None


def _related_refs(props: dict[str, Any]) -> list[str]:
    """CycloneDX 1.7 ``relatedCryptographicAssets`` references."""
    return [r["ref"] for r in props.get("relatedCryptographicAssets") or [] if r.get("ref")]


class _Resolver:
    """Classifies assets, following references between them (memoised, cycle-safe)."""

    def __init__(
        self,
        raw: dict[str, tuple[dict[str, Any], str | None]],
        dependencies: dict[str, dict[str, list[str]]],
        tax: Taxonomy,
    ) -> None:
        self.raw = raw
        self.dependencies = dependencies
        self.tax = tax
        self.cache: dict[str, Classification] = {}
        self.active: set[str] = set()

    def classify(self, ref: str) -> Classification:
        if ref in self.cache:
            return self.cache[ref]
        if ref in self.active:
            return Classification(
                ex.Unknown("reference cycle"),
                "reference",
                "unknown",
                [f"reference cycle through {ref}"],
            )
        entry = self.raw.get(ref)
        if entry is None:
            return Classification(
                ex.Unknown(f"unresolved {ref}"),
                "reference",
                "unknown",
                [f"unresolved reference {ref}"],
            )
        comp = entry[0]
        cp = comp.get("cryptoProperties")
        if not cp:
            return Classification(
                ex.Unknown("not a cryptographic asset"),
                "reference",
                "unknown",
                [f"{ref} is not a cryptographic asset"],
            )
        self.active.add(ref)
        try:
            kind = cp.get("assetType")
            if kind == "certificate":
                result = self._certificate(ref, comp, cp)
            elif kind == "protocol":
                result = self._protocol(ref, comp, cp)
            elif kind == "related-crypto-material":
                result = self._material(ref, comp, cp)
            else:
                result = self._algorithm(ref, comp, cp)
        finally:
            self.active.discard(ref)
        self.cache[ref] = result
        return result

    # -- helpers
    def _inherited_notes(self, refs: list[str], parts: list[Classification]) -> list[str]:
        notes = []
        for ref, part in zip(refs, parts, strict=True):
            name = (self.raw.get(ref, ({}, None))[0].get("name")) or ref
            notes += [n if n.startswith("via ") else f"via {name}: {n}" for n in part.notes]
        return notes

    def _combine(self, refs: list[str], *, source: str = "reference") -> Classification | None:
        parts = [self.classify(r) for r in refs]
        if not parts:
            return None
        return Classification(
            ex.all_of(p.expr for p in parts),
            source,
            weakest([p.confidence for p in parts]),
            self._inherited_notes(refs, parts),
        )

    def _direct(self, comp: dict[str, Any], cp: dict[str, Any]) -> Classification:
        """Classification from the component's own identifiers (family, OID, name, curve)."""
        ap = cp.get("algorithmProperties") or {}
        name = comp.get("name") or ""
        notes: list[str] = []
        candidates: list[tuple[str, ex.Expr, str]] = []

        family = ap.get("algorithmFamily")
        if family:
            e = self.tax.for_algorithm_family(family)
            if e is not None:
                candidates.append(("algorithmFamily", e, CONFIRMED))
            else:
                notes.append(f"unknown algorithmFamily {family!r}")
        declared = _property(comp, ALGORITHM_PROPERTY)
        if declared:
            e = self.tax.algorithm_expr(declared)
            if e is not None:
                candidates.append(("detector", e, CONFIRMED))
            else:
                notes.append(f"unknown {ALGORITHM_PROPERTY} {declared!r}")
        oid = cp.get("oid")
        if oid:
            info = self.tax.for_oid(oid)
            if info is not None:
                candidates.append((f"oid ({info.name})", info.expr, CONFIRMED))
        unresolved = property_values(comp, UNRESOLVED_PROPERTY)
        if unresolved:
            notes.append(f"not resolved statically: {', '.join(unresolved)}")
        elif name:
            e = self.tax.for_name(name)
            if e is not None:
                candidates.append(("name", e, PROBABLE))
        curve = ap.get("ellipticCurve") or ap.get("curve")
        if curve:
            candidates.append(("curve", ex.Leaf("ECDLP", "EC"), PROBABLE))

        if not candidates:
            return Classification(
                ex.Unknown("no recognised identifier"),
                "none",
                "unknown",
                [*notes, f"could not classify {name or 'unnamed asset'!r}"],
            )

        source, primary, confidence = candidates[0]
        for other_source, other, _ in candidates[1:]:
            if not self._agree(primary, other):
                notes.append(
                    f"{other_source} suggests {ex.render(other)} "
                    f"but {source} says {ex.render(primary)}"
                )
                confidence = PROBABLE
        return Classification(primary, source.split(" ")[0], confidence, notes)

    def _agree(self, a: ex.Expr, b: ex.Expr) -> bool:
        """Two classifications agree if they share at least one related algorithm."""
        algs_a, algs_b = ex.algorithms(a), ex.algorithms(b)
        if not algs_a or not algs_b:
            return bool(ex.families(a) & ex.families(b))
        return any(self.tax.related(x, y) for x in algs_a for y in algs_b)

    # -- per asset type
    def _algorithm(self, ref: str, comp: dict[str, Any], cp: dict[str, Any]) -> Classification:
        ap = cp.get("algorithmProperties") or {}
        if ap.get("primitive") == "combiner":
            parts_refs = self.dependencies.get(ref, {}).get("dependsOn", [])
            parts = [self.classify(r) for r in parts_refs]
            if len(parts) >= 2:
                return Classification(
                    ex.any_of(p.expr for p in parts),
                    "combiner",
                    weakest([p.confidence for p in parts]),
                    self._inherited_notes(parts_refs, parts),
                )
            direct = self._direct(comp, cp)
            direct.notes.append("combiner without at least two dependsOn components")
            return direct
        return self._direct(comp, cp)

    def _material(self, ref: str, comp: dict[str, Any], cp: dict[str, Any]) -> Classification:
        props = cp.get("relatedCryptoMaterialProperties") or {}
        refs = [r for r in [props.get("algorithmRef")] if r]
        secured_by = (props.get("securedBy") or {}).get("algorithmRef")
        if secured_by:
            refs.append(secured_by)
        refs += _related_refs(props)
        return self._combine(refs) or self._direct(comp, cp)

    def _certificate(self, ref: str, comp: dict[str, Any], cp: dict[str, Any]) -> Classification:
        props = cp.get("certificateProperties") or {}
        refs = [
            r for r in (props.get("signatureAlgorithmRef"), props.get("subjectPublicKeyRef")) if r
        ]
        refs += _related_refs(props)
        result = self._combine(refs)
        if result is None:
            result = self._direct(comp, cp)
            result.notes.append("certificate without algorithm references")
        return result

    def _protocol(self, ref: str, comp: dict[str, Any], cp: dict[str, Any]) -> Classification:
        props = cp.get("protocolProperties") or {}
        parts: list[Classification] = []
        for suite in props.get("cipherSuites") or []:
            suite_refs = suite.get("algorithms") or []
            if suite_refs:
                combined = self._combine(suite_refs)
                if combined:
                    parts.append(combined)
            elif suite.get("name"):
                e = self.tax.for_name(suite["name"])
                parts.append(
                    Classification(e, "name", PROBABLE)
                    if e is not None
                    else Classification(
                        ex.Unknown(suite["name"]),
                        "none",
                        "unknown",
                        [f"unknown cipher suite {suite['name']!r}"],
                    )
                )
            for group in suite.get("tlsGroups") or []:
                parts.append(self._tls(group, self.tax.for_tls_group(group), "TLS group"))
            for scheme in suite.get("tlsSignatureSchemes") or []:
                parts.append(
                    self._tls(
                        scheme, self.tax.for_tls_signature_scheme(scheme), "TLS signature scheme"
                    )
                )
        ike = props.get("ikev2TransformTypes") or {}
        ike_refs = [r for v in ike.values() if isinstance(v, list) for r in v]
        refs = list(props.get("cryptoRefArray") or []) + ike_refs + _related_refs(props)
        for r in refs:
            parts.append(self.classify(r))
        if not parts:
            result = self._direct(comp, cp)
            result.notes.append("protocol without cipher suites or references")
            return result
        return Classification(
            ex.all_of(p.expr for p in parts),
            "reference",
            weakest([p.confidence for p in parts]),
            [n for p in parts for n in p.notes],
        )

    @staticmethod
    def _tls(name: str, e: ex.Expr | None, what: str) -> Classification:
        if e is None:
            return Classification(ex.Unknown(name), "none", "unknown", [f"unknown {what} {name!r}"])
        return Classification(e, "tls", CONFIRMED)
