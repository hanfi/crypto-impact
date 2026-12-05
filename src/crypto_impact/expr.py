"""Security expressions over mathematical assumption families.

An expression describes what the security of a cryptographic asset rests on:

* ``Leaf(family, algorithm)`` - one algorithm resting on one assumption family;
* ``AllOf(parts)`` - security needs *every* part (e.g. RSA signature over SHA-256):
  the asset is broken as soon as one part is broken;
* ``AnyOf(parts)`` - hybrid or composite construction (e.g. X25519 + ML-KEM):
  the asset is broken only when *every* part is broken;
* ``OneOf(parts)`` - exactly one part is in use but we do not know which
  (e.g. MQV over a finite field *or* an elliptic curve);
* ``Unknown`` - nothing is known.

``evaluate`` turns an expression into an ``Impact`` given a function that rates each leaf.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class ExprError(ValueError):
    """Raised for malformed expressions."""


class Impact(IntEnum):
    NOT_AFFECTED = 0
    POSSIBLY = 1
    AFFECTED = 2


@dataclass(frozen=True)
class Leaf:
    family: str
    algorithm: str | None = None


@dataclass(frozen=True)
class AllOf:
    parts: tuple[Expr, ...]


@dataclass(frozen=True)
class AnyOf:
    parts: tuple[Expr, ...]


@dataclass(frozen=True)
class OneOf:
    parts: tuple[Expr, ...]


@dataclass(frozen=True)
class Unknown:
    reason: str = ""


type Expr = Leaf | AllOf | AnyOf | OneOf | Unknown

_COMBINATORS: dict[str, type[AllOf] | type[AnyOf] | type[OneOf]] = {
    "all": AllOf,
    "any": AnyOf,
    "one_of": OneOf,
}


def parse(
    obj: Any,
    *,
    default_algorithm: str | None = None,
    known_families: Collection[str] | None = None,
) -> Expr:
    """Parse the YAML/JSON notation described in docs/taxonomy.md."""
    if isinstance(obj, str):
        text = obj.strip()
        if text == "UNKNOWN":
            return Unknown()
        family, sep, algorithm = text.partition(":")
        family = family.strip()
        alg = algorithm.strip() if sep else default_algorithm
        if not family:
            raise ExprError(f"empty family in {obj!r}")
        if known_families is not None and family not in known_families:
            raise ExprError(f"unknown family {family!r}")
        return Leaf(family, alg or None)
    if isinstance(obj, dict) and len(obj) == 1:
        ((key, value),) = obj.items()
        ctor = _COMBINATORS.get(key)
        if ctor is None:
            raise ExprError(f"unknown combinator {key!r} (expected one of {sorted(_COMBINATORS)})")
        if not isinstance(value, list) or len(value) < 2:
            raise ExprError(f"{key!r} needs a list of at least two expressions")
        return ctor(
            tuple(
                parse(v, default_algorithm=default_algorithm, known_families=known_families)
                for v in value
            )
        )
    raise ExprError(f"cannot parse expression {obj!r}")


def to_obj(expr: Expr) -> Any:
    """Inverse of :func:`parse` (always writes explicit ``FAMILY:algorithm`` leaves)."""
    match expr:
        case Leaf(family, algorithm):
            return f"{family}:{algorithm}" if algorithm else family
        case Unknown():
            return "UNKNOWN"
        case AllOf(parts):
            return {"all": [to_obj(p) for p in parts]}
        case AnyOf(parts):
            return {"any": [to_obj(p) for p in parts]}
        case OneOf(parts):
            return {"one_of": [to_obj(p) for p in parts]}
    raise ExprError(f"not an expression: {expr!r}")  # pragma: no cover


def render(expr: Expr) -> str:
    """Short human-readable form, e.g. ``all(IFP(RSASSA-PKCS1), HASH(SHA-2))``."""
    match expr:
        case Leaf(family, algorithm):
            return f"{family}({algorithm})" if algorithm else family
        case Unknown():
            return "unknown"
        case AllOf(parts):
            return "all(" + ", ".join(render(p) for p in parts) + ")"
        case AnyOf(parts):
            return "hybrid(" + ", ".join(render(p) for p in parts) + ")"
        case OneOf(parts):
            return "one-of(" + ", ".join(render(p) for p in parts) + ")"
    raise ExprError(f"not an expression: {expr!r}")  # pragma: no cover


def _combine(cls: type[AllOf] | type[AnyOf], parts: Iterable[Expr]) -> Expr:
    flat: list[Expr] = []
    for part in parts:
        children = part.parts if isinstance(part, cls) else (part,)
        for child in children:
            if child not in flat:
                flat.append(child)
    if not flat:
        return Unknown("nothing to combine")
    if len(flat) == 1:
        return flat[0]
    return cls(tuple(flat))


def all_of(parts: Iterable[Expr]) -> Expr:
    """Combine parts that must all hold; flattens and removes duplicates."""
    return _combine(AllOf, parts)


def any_of(parts: Iterable[Expr]) -> Expr:
    """Combine hybrid parts; flattens and removes duplicates."""
    return _combine(AnyOf, parts)


def leaves(expr: Expr) -> Iterator[Leaf]:
    match expr:
        case Leaf():
            yield expr
        case AllOf(parts) | AnyOf(parts) | OneOf(parts):
            for part in parts:
                yield from leaves(part)


def families(expr: Expr) -> set[str]:
    return {leaf.family for leaf in leaves(expr)}


def algorithms(expr: Expr) -> set[str]:
    return {leaf.algorithm for leaf in leaves(expr) if leaf.algorithm}


def is_unknown(expr: Expr) -> bool:
    """True when the expression contains no information at all."""
    return not any(True for _ in leaves(expr))


def evaluate(
    expr: Expr,
    leaf_impact: Callable[[Leaf], Impact],
    *,
    unknown: Impact = Impact.POSSIBLY,
) -> Impact:
    """Rate an expression. ``unknown`` is the rating given to ``Unknown`` nodes."""
    match expr:
        case Leaf():
            return leaf_impact(expr)
        case Unknown():
            return unknown
        case AllOf(parts):
            return max(evaluate(p, leaf_impact, unknown=unknown) for p in parts)
        case AnyOf(parts):
            return min(evaluate(p, leaf_impact, unknown=unknown) for p in parts)
        case OneOf(parts):
            values = [evaluate(p, leaf_impact, unknown=unknown) for p in parts]
            if min(values) == Impact.AFFECTED:
                return Impact.AFFECTED
            if max(values) >= Impact.POSSIBLY:
                return Impact.POSSIBLY
            return Impact.NOT_AFFECTED
    raise ExprError(f"not an expression: {expr!r}")  # pragma: no cover


def broken_families(codes: Iterable[str]) -> Callable[[Leaf], Impact]:
    """Leaf rating for a scenario where the given families are broken."""
    broken = frozenset(codes)

    def rate(leaf: Leaf) -> Impact:
        return Impact.AFFECTED if leaf.family in broken else Impact.NOT_AFFECTED

    return rate
