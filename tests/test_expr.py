from __future__ import annotations

import pytest

from crypto_impact import expr as ex
from crypto_impact.expr import AllOf, AnyOf, Impact, Leaf, OneOf, Unknown

FAMILIES = {"IFP", "ECDLP", "LAT-STRUCT", "HASH", "DLP-FF"}

RSA_SHA256 = AllOf((Leaf("IFP", "RSASSA-PKCS1"), Leaf("HASH", "SHA-2")))
HYBRID_KEX = AnyOf((Leaf("ECDLP", "ECDH"), Leaf("LAT-STRUCT", "ML-KEM")))
MQV = OneOf((Leaf("DLP-FF", "MQV"), Leaf("ECDLP", "MQV")))


def test_parse_leaf_with_default_and_explicit_algorithm():
    assert ex.parse("IFP", default_algorithm="RSASSA-PSS") == Leaf("IFP", "RSASSA-PSS")
    assert ex.parse("IFP:RSA", default_algorithm="X") == Leaf("IFP", "RSA")
    assert ex.parse("UNKNOWN") == Unknown()


def test_parse_combinators_round_trip():
    obj = {"any": ["LAT-STRUCT:ML-DSA", {"one_of": ["IFP:RSA", "ECDLP:EC"]}]}
    parsed = ex.parse(obj, known_families=FAMILIES)
    assert parsed == AnyOf(
        (Leaf("LAT-STRUCT", "ML-DSA"), OneOf((Leaf("IFP", "RSA"), Leaf("ECDLP", "EC"))))
    )
    assert ex.parse(ex.to_obj(parsed)) == parsed


@pytest.mark.parametrize(
    ("obj", "message"),
    [
        ("NOPE", "unknown family"),
        ({"all": ["IFP"]}, "at least two"),
        ({"xor": ["IFP", "HASH"]}, "unknown combinator"),
        (42, "cannot parse"),
    ],
)
def test_parse_errors(obj, message):
    with pytest.raises(ex.ExprError, match=message):
        ex.parse(obj, known_families=FAMILIES)


def test_all_of_and_any_of_flatten_and_deduplicate():
    a, b, c = Leaf("IFP", "RSA"), Leaf("HASH", "SHA-2"), Leaf("ECDLP", "ECDSA")
    assert ex.all_of([a, AllOf((b, a)), c]) == AllOf((a, b, c))
    assert ex.all_of([a]) == a
    assert isinstance(ex.all_of([]), Unknown)
    assert ex.any_of([a, AnyOf((b, c))]) == AnyOf((a, b, c))


@pytest.mark.parametrize(
    ("expression", "broken", "expected"),
    [
        # all(): broken as soon as one part is broken
        (RSA_SHA256, {"IFP"}, Impact.AFFECTED),
        (RSA_SHA256, {"HASH"}, Impact.AFFECTED),
        (RSA_SHA256, {"ECDLP"}, Impact.NOT_AFFECTED),
        # hybrid: broken only when every part is broken
        (HYBRID_KEX, {"ECDLP"}, Impact.NOT_AFFECTED),
        (HYBRID_KEX, {"LAT-STRUCT"}, Impact.NOT_AFFECTED),
        (HYBRID_KEX, {"ECDLP", "LAT-STRUCT"}, Impact.AFFECTED),
        # one_of: we do not know which part is used
        (MQV, {"ECDLP"}, Impact.POSSIBLY),
        (MQV, {"ECDLP", "DLP-FF"}, Impact.AFFECTED),
        (MQV, {"IFP"}, Impact.NOT_AFFECTED),
        # unknown is "possibly" by default
        (Unknown(), {"IFP"}, Impact.POSSIBLY),
    ],
)
def test_evaluate_semantics(expression, broken, expected):
    assert ex.evaluate(expression, ex.broken_families(broken)) is expected


def test_unknown_inside_hybrid_and_all():
    # hybrid with an unknown part: the known part being broken is not enough
    hybrid = AnyOf((Leaf("ECDLP", "ECDH"), Unknown()))
    assert ex.evaluate(hybrid, ex.broken_families({"ECDLP"})) is Impact.POSSIBLY
    # all() with an unknown part: possibly, even if the known part holds
    both = AllOf((Leaf("SYM", "AES"), Unknown()))
    assert ex.evaluate(both, ex.broken_families({"IFP"})) is Impact.POSSIBLY
    assert ex.evaluate(both, ex.broken_families({"IFP"}), unknown=Impact.NOT_AFFECTED) is (
        Impact.NOT_AFFECTED
    )


def test_render_and_introspection():
    assert ex.render(RSA_SHA256) == "all(IFP(RSASSA-PKCS1), HASH(SHA-2))"
    assert ex.render(HYBRID_KEX) == "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))"
    assert ex.render(MQV) == "one-of(DLP-FF(MQV), ECDLP(MQV))"
    assert ex.families(HYBRID_KEX) == {"ECDLP", "LAT-STRUCT"}
    assert ex.algorithms(RSA_SHA256) == {"RSASSA-PKCS1", "SHA-2"}
    assert ex.is_unknown(Unknown())
    assert not ex.is_unknown(RSA_SHA256)
