"""Evaluate an advisory against an inventory of classified cryptographic assets.

Matchers are combined with OR and, inside a matcher, fields with AND (docs/advisory-format.md).

* **Leaf fields** (``family``, ``algorithm_family``) rate each leaf of an asset's security
  expression. Leaf ratings are combined across matchers *before* the expression is
  evaluated, so a composite RSA + ECDSA signature is affected by "IFP or ECDLP broken".
* **Asset fields** (``parameter_set``, ``curve``, ``primitive``, ``key_size``, ``tls_group``,
  ``tls_signature_scheme``, ``oid``) are checked on the asset itself. An asset that does
  not say (no curve, no key size...) gets at most ``POSSIBLY``.
* ``hybrid_policy: all-components`` evaluates hybrids normally (broken only if every part
  is); a hybrid with only some parts matched is reported as *partially affected*.
  ``any-component`` treats a hybrid as broken as soon as one part is.
* An asset fully matched by an exclusion is not affected.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from . import expr as ex
from .advisory import Advisory, Matcher
from .expr import Impact
from .model import CryptoAsset
from .taxonomy import Taxonomy, default_taxonomy

_LEAF_FIELDS = ("family", "algorithm_family")
_ASSET_FIELDS = (
    "parameter_set",
    "curve",
    "primitive",
    "key_size",
    "tls_group",
    "tls_signature_scheme",
    "oid",
)

# Same curve, different names (SEC 2 / NIST / ANSI X9.62).
_CURVE_ALIASES = [
    {"secp256r1", "p-256", "prime256v1", "nistp256"},
    {"secp384r1", "p-384", "nistp384"},
    {"secp521r1", "p-521", "nistp521"},
    {"secp224r1", "p-224", "nistp224"},
    {"secp192r1", "p-192", "prime192v1", "nistp192"},
    {"x25519", "curve25519"},
    {"x448", "curve448"},
]


def _norm(text: str) -> str:
    return re.sub(r"[\s_-]+", "", text.strip().lower())


def _curve_names(curve: str) -> set[str]:
    key = curve.strip().lower()
    for group in _CURVE_ALIASES:
        if key in group:
            return {_norm(n) for n in group}
    return {_norm(key)}


class Status(StrEnum):
    AFFECTED = "affected"
    POSSIBLY = "possibly-affected"
    PARTIAL = "hybrid-partially-affected"
    UNCLASSIFIED = "unclassified"
    NOT_AFFECTED = "not-affected"


@dataclass
class AssetImpact:
    asset: CryptoAsset
    status: Status
    reasons: list[str] = field(default_factory=list)

    @property
    def needs_action(self) -> bool:
        return self.status is not Status.NOT_AFFECTED


# ---------------------------------------------------------------------------- asset fields
def _asset_condition(m: Matcher, a: CryptoAsset) -> tuple[bool | None, list[str]]:
    """AND of the asset-level fields: True, False, or None when the asset does not say."""
    result: bool | None = True
    unknown: list[str] = []

    def combine(value: bool | None, label: str) -> None:
        nonlocal result
        if value is False:
            result = False
        elif value is None and result is not False:
            result = None
            unknown.append(label)

    if m.parameter_set is not None:
        wanted = {_norm(p) for p in m.parameter_set}
        if a.parameter_set:
            combine(_norm(a.parameter_set) in wanted, "parameter set")
        else:
            name = _norm(a.name or "")
            inferred = not a.unresolved and any(w in name for w in wanted)
            combine(True if inferred else None, "parameter set")
    if m.curve is not None:
        if a.curve:
            wanted = set().union(*(_curve_names(c) for c in m.curve))
            combine(bool(_curve_names(a.curve) & wanted), "curve")
        else:
            combine(None, "curve")
    if m.primitive is not None:
        combine(a.primitive in m.primitive if a.primitive else None, "primitive")
    if m.key_size is not None:
        if a.key_size is None:
            combine(None, "key size")
        else:
            r, size = m.key_size, a.key_size
            combine(
                (r.lt is None or size < r.lt)
                and (r.lte is None or size <= r.lte)
                and (r.gt is None or size > r.gt)
                and (r.gte is None or size >= r.gte)
                and (r.eq is None or size == r.eq),
                "key size",
            )
    for wanted_list, offered, label in (
        (m.tls_group, a.tls_groups, "TLS groups"),
        (m.tls_signature_scheme, a.tls_signature_schemes, "TLS signature schemes"),
    ):
        if wanted_list is None:
            continue
        if offered:
            wanted = {w.lower() for w in wanted_list}
            combine(any(o.lower() in wanted for o in offered), label)
        else:
            combine(None if a.asset_type == "protocol" else False, label)
    if m.oid is not None:
        combine(a.oid.strip() in {o.strip() for o in m.oid} if a.oid else None, "OID")
    return result, unknown


# ---------------------------------------------------------------------------- leaf fields
def _leaf_rater(m: Matcher, tax: Taxonomy) -> Callable[[ex.Leaf], Impact] | None:
    if m.family is None and m.algorithm_family is None:
        return None

    def rate(leaf: ex.Leaf) -> Impact:
        impact = Impact.AFFECTED
        if m.family is not None and leaf.family != m.family:
            return Impact.NOT_AFFECTED
        if m.algorithm_family is not None:
            impact = min(impact, _algorithm_match(m.algorithm_family, leaf, tax))
        return impact

    return rate


def _algorithm_match(wanted: str, leaf: ex.Leaf, tax: Taxonomy) -> Impact:
    alg = leaf.algorithm
    if alg is None:  # only the family is known
        same_family = tax.family_of(wanted) in (None, leaf.family)
        return Impact.POSSIBLY if same_family else Impact.NOT_AFFECTED
    if alg == wanted:
        return Impact.AFFECTED
    generic = tax.generic_algorithms.get(wanted)
    if generic and alg in generic.members:
        return Impact.AFFECTED  # advisory on "RSA" covers RSASSA-PSS
    generic = tax.generic_algorithms.get(alg)
    if generic and wanted in generic.members:
        return Impact.POSSIBLY  # asset only says "RSA"; the advisory is about RSASSA-PSS
    return Impact.NOT_AFFECTED


# ---------------------------------------------------------------------------- evaluation
def _as_all(e: ex.Expr) -> ex.Expr:
    """``any-component`` policy: a hybrid is broken as soon as one part is."""
    match e:
        case ex.AnyOf(parts) | ex.AllOf(parts):
            return ex.AllOf(tuple(_as_all(p) for p in parts))
        case ex.OneOf(parts):
            return ex.OneOf(tuple(_as_all(p) for p in parts))
    return e


def _rate_matchers(
    matchers: Iterable[Matcher], asset: CryptoAsset, tax: Taxonomy, *, any_component: bool
) -> tuple[Impact, Impact, list[str]]:
    """Return (impact, impact if hybrids were not protective, uncertainty notes)."""
    raters: list[Callable[[ex.Leaf], Impact]] = []
    asset_only = Impact.NOT_AFFECTED
    notes: list[str] = []
    for m in matchers:
        cond, unknown = _asset_condition(m, asset)
        if cond is False:
            continue
        cap = Impact.AFFECTED if cond else Impact.POSSIBLY
        rater = _leaf_rater(m, tax)
        relevant = rater is None or any(
            rater(leaf) for leaf in ex.leaves(asset.classification.expr)
        )
        if cond is None and relevant:
            notes.append(f"asset does not state its {', '.join(unknown)}")
        if rater is None:
            asset_only = max(asset_only, cap)
        else:
            raters.append(lambda leaf, r=rater, c=cap: min(r(leaf), c))

    def rate(leaf: ex.Leaf) -> Impact:
        return max((r(leaf) for r in raters), default=Impact.NOT_AFFECTED)

    expression = asset.classification.expr
    if not raters:
        return asset_only, asset_only, notes
    unknown = Impact.POSSIBLY
    strict = ex.evaluate(_as_all(expression), rate, unknown=unknown)
    normal = strict if any_component else ex.evaluate(expression, rate, unknown=unknown)
    return max(normal, asset_only), max(strict, asset_only), notes


def evaluate_asset(
    advisory: Advisory, asset: CryptoAsset, tax: Taxonomy | None = None
) -> AssetImpact:
    tax = tax or default_taxonomy()
    any_component = advisory.hybrid_policy == "any-component"
    impact, without_hybrid, notes = _rate_matchers(
        advisory.affects, asset, tax, any_component=any_component
    )
    reasons = list(dict.fromkeys(notes))
    if ex.is_unknown(asset.classification.expr) and impact == Impact.POSSIBLY:
        # Nothing is known about what it rests on: report it apart, not as "to verify" for
        # every advisory (it would drown the real findings), but never as safe.
        return AssetImpact(
            asset, Status.UNCLASSIFIED, list(asset.classification.notes) or ["no algorithm"]
        )
    if impact == Impact.NOT_AFFECTED and without_hybrid > Impact.NOT_AFFECTED:
        return AssetImpact(
            asset,
            Status.PARTIAL,
            ["hybrid: part of it is affected, the other part still protects it", *reasons],
        )
    if impact == Impact.NOT_AFFECTED:
        return AssetImpact(asset, Status.NOT_AFFECTED)
    if advisory.exclusions:
        excluded, _, _ = _rate_matchers(advisory.exclusions, asset, tax, any_component=False)
        if excluded == Impact.AFFECTED:
            return AssetImpact(asset, Status.NOT_AFFECTED, ["matched by an exclusion"])
    if asset.classification.confidence != "confirmed" and impact == Impact.AFFECTED:
        reasons.append(f"classification is {asset.classification.confidence}")
    status = Status.AFFECTED if impact == Impact.AFFECTED else Status.POSSIBLY
    return AssetImpact(asset, status, reasons)


def evaluate(
    advisory: Advisory, assets: Iterable[CryptoAsset], tax: Taxonomy | None = None
) -> list[AssetImpact]:
    tax = tax or default_taxonomy()
    return [evaluate_asset(advisory, a, tax) for a in assets]
