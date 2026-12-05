"""Mapping from cryptographic identifiers to security expressions.

The data lives in ``data/taxonomy.yaml``; this module loads and checks it and exposes
lookup functions for each kind of identifier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from . import expr as ex
from .resources import load_json, load_yaml

CONFIRMED = "confirmed"
PROBABLE = "probable"


class TaxonomyError(ValueError):
    """Raised when the taxonomy data is inconsistent."""


@dataclass(frozen=True)
class FamilyInfo:
    code: str
    title: str
    shor_vulnerable: bool
    note: str = ""
    examples: tuple[str, ...] = ()


@dataclass(frozen=True)
class GenericAlgorithm:
    name: str
    family: str
    members: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class OidInfo:
    oid: str
    name: str
    expr: ex.Expr
    source: str = ""


@dataclass(frozen=True)
class _PatternRule:
    pattern: re.Pattern[str]
    expr: ex.Expr


@dataclass(frozen=True)
class _NameRule:
    pattern: re.Pattern[str]
    algorithm: str


@cache
def cyclonedx_algorithm_families() -> frozenset[str]:
    """Every algorithm family known to CycloneDX (schema enum and registry)."""
    enum = load_json("cyclonedx", "cryptography-defs.schema.json")["definitions"][
        "algorithmFamiliesEnum"
    ]["enum"]
    registry = load_json("cyclonedx", "cryptography-defs.json")["algorithms"]
    return frozenset(enum) | frozenset(a["family"] for a in registry)


@cache
def cyclonedx_elliptic_curves() -> frozenset[str]:
    enum = load_json("cyclonedx", "cryptography-defs.schema.json")["definitions"][
        "ellipticCurvesEnum"
    ]["enum"]
    return frozenset(enum)


def normalize_name(name: str) -> str:
    """Upper-case and turn ``_`` and whitespace into ``-`` (used for name heuristics)."""
    return re.sub(r"[\s_]+", "-", name.strip().upper())


@dataclass
class Taxonomy:
    version: str
    families: dict[str, FamilyInfo]
    generic_algorithms: dict[str, GenericAlgorithm]
    algorithm_families: dict[str, ex.Expr]
    oids: dict[str, OidInfo]
    _tls_groups: list[_PatternRule] = field(repr=False)
    _tls_signature_schemes: list[_PatternRule] = field(repr=False)
    _name_rules: list[_NameRule] = field(repr=False)
    _hybrid_name_patterns: list[re.Pattern[str]] = field(repr=False)
    post_quantum_algorithms: frozenset[str] = frozenset()

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_data(cls, data: dict[str, Any]) -> Taxonomy:
        families = {
            code: FamilyInfo(
                code=code,
                title=info["title"],
                shor_vulnerable=bool(info["shor_vulnerable"]),
                note=info.get("note", ""),
                examples=tuple(info.get("examples", ())),
            )
            for code, info in data["families"].items()
        }
        known = families.keys()

        def parse(obj: Any, default: str | None = None) -> ex.Expr:
            return ex.parse(obj, default_algorithm=default, known_families=known)

        generic = {
            name: GenericAlgorithm(
                name=name,
                family=info["family"],
                members=tuple(info.get("members", ())),
                note=info.get("note", ""),
            )
            for name, info in data["generic_algorithms"].items()
        }
        algorithm_families = {
            str(name): parse(value, str(name)) for name, value in data["algorithm_families"].items()
        }
        oids = {
            str(oid): OidInfo(
                oid=str(oid), name=v["name"], expr=parse(v["expr"]), source=v.get("source", "")
            )
            for oid, v in data["oids"].items()
        }

        def rules(key: str) -> list[_PatternRule]:
            return [
                _PatternRule(re.compile(r["pattern"], re.IGNORECASE), parse(r["expr"]))
                for r in data[key]
            ]

        tax = cls(
            version=str(data["version"]),
            families=families,
            generic_algorithms=generic,
            algorithm_families=algorithm_families,
            oids=oids,
            _tls_groups=rules("tls_groups"),
            _tls_signature_schemes=rules("tls_signature_schemes"),
            _name_rules=[
                _NameRule(re.compile(r["pattern"]), str(r["algorithm"])) for r in data["name_rules"]
            ],
            _hybrid_name_patterns=[re.compile(p) for p in data["hybrid_name_patterns"]],
            post_quantum_algorithms=frozenset(data.get("post_quantum_algorithms", ())),
        )
        tax._check()
        return tax

    def _check(self) -> None:
        problems: list[str] = []
        for name, info in self.generic_algorithms.items():
            if info.family not in self.families:
                problems.append(f"generic algorithm {name}: unknown family {info.family}")
            for member in info.members:
                if member not in self.algorithm_families:
                    problems.append(f"generic algorithm {name}: unknown member {member}")
        known_algorithms = self.known_algorithms()
        exprs: list[tuple[str, ex.Expr]] = [
            *((f"algorithm_families.{k}", v) for k, v in self.algorithm_families.items()),
            *((f"oids.{k}", v.expr) for k, v in self.oids.items()),
            *((f"tls_groups[{i}]", r.expr) for i, r in enumerate(self._tls_groups)),
            *(
                (f"tls_signature_schemes[{i}]", r.expr)
                for i, r in enumerate(self._tls_signature_schemes)
            ),
        ]
        for where, e in exprs:
            for leaf in ex.leaves(e):
                if leaf.algorithm and leaf.algorithm not in known_algorithms:
                    problems.append(f"{where}: unknown algorithm {leaf.algorithm}")
                expected = self.family_of(leaf.algorithm) if leaf.algorithm else None
                if (
                    expected
                    and expected != leaf.family
                    and not self._family_is_ambiguous(leaf.algorithm)
                ):
                    problems.append(
                        f"{where}: {leaf.algorithm} is in {leaf.family}, expected {expected}"
                    )
        for rule in self._name_rules:
            if rule.algorithm not in known_algorithms:
                problems.append(f"name rule {rule.pattern.pattern}: unknown {rule.algorithm}")
        for name in self.post_quantum_algorithms:
            if name not in known_algorithms:
                problems.append(f"post_quantum_algorithms: unknown {name}")
        if problems:
            raise TaxonomyError("invalid taxonomy:\n  " + "\n  ".join(problems))

    def _family_is_ambiguous(self, algorithm: str) -> bool:
        e = self.algorithm_families.get(algorithm)
        return e is not None and len(ex.families(e)) > 1

    # ------------------------------------------------------------------ queries
    def known_algorithms(self) -> set[str]:
        return set(self.algorithm_families) | set(self.generic_algorithms)

    def family_of(self, algorithm: str) -> str | None:
        """Single family of an algorithm, or None if unknown or ambiguous."""
        if algorithm in self.generic_algorithms:
            return self.generic_algorithms[algorithm].family
        e = self.algorithm_families.get(algorithm)
        if e is None:
            return None
        fams = ex.families(e)
        return next(iter(fams)) if len(fams) == 1 else None

    def related(self, a: str, b: str) -> bool:
        """True if two algorithm names designate the same thing or one contains the other."""
        if a == b:
            return True
        ga, gb = self.generic_algorithms.get(a), self.generic_algorithms.get(b)
        return bool((ga and b in ga.members) or (gb and a in gb.members))

    def algorithm_expr(self, algorithm: str) -> ex.Expr | None:
        if algorithm in self.algorithm_families:
            return self.algorithm_families[algorithm]
        generic = self.generic_algorithms.get(algorithm)
        if generic:
            return ex.Leaf(generic.family, generic.name)
        return None

    def for_algorithm_family(self, name: str) -> ex.Expr | None:
        """CycloneDX ``algorithmFamily`` value (case-sensitive, as in the specification)."""
        return self.algorithm_families.get(name)

    def for_oid(self, oid: str) -> OidInfo | None:
        return self.oids.get(oid.strip())

    def for_tls_group(self, name: str) -> ex.Expr | None:
        return _first_match(self._tls_groups, name)

    def for_tls_signature_scheme(self, name: str) -> ex.Expr | None:
        return _first_match(self._tls_signature_schemes, name)

    def for_name(self, name: str) -> ex.Expr | None:
        """Heuristic classification of a free-form algorithm name (result is *probable*)."""
        text = normalize_name(name)
        if not text:
            return None
        work = text
        found: list[str] = []
        for rule in self._name_rules:
            if rule.pattern.search(work):
                if rule.algorithm not in found:
                    found.append(rule.algorithm)
                work = rule.pattern.sub(lambda m: " " * len(m.group()), work)
        if not found:
            return None
        # Drop a generic name when one of its precise members was also found
        # ("ECDSA-P256" -> ECDSA, not ECDSA + EC).
        found = [
            alg
            for alg in found
            if not (
                alg in self.generic_algorithms
                and any(other in self.generic_algorithms[alg].members for other in found)
            )
        ]
        parts = [e for alg in found if (e := self.algorithm_expr(alg)) is not None]
        hybrid = any(p.search(text) for p in self._hybrid_name_patterns)
        if hybrid:
            pq = [
                e
                for alg, e in zip(found, parts, strict=True)
                if alg in self.post_quantum_algorithms
            ]
            classical = [
                e
                for alg, e in zip(found, parts, strict=True)
                if alg not in self.post_quantum_algorithms
            ]
            if pq and classical:
                return ex.any_of([ex.all_of(pq), ex.all_of(classical)])
        return ex.all_of(parts)


def _first_match(rules: list[_PatternRule], name: str) -> ex.Expr | None:
    text = name.strip()
    for rule in rules:
        if rule.pattern.fullmatch(text):
            return rule.expr
    return None


@cache
def default_taxonomy() -> Taxonomy:
    return Taxonomy.from_data(load_yaml("taxonomy.yaml"))
