from __future__ import annotations

import json

import pytest
from conftest import FIXTURES

from crypto_impact import cbom, certs
from crypto_impact import expr as ex
from crypto_impact.advisory import builtin_scenarios, parse_advisory
from crypto_impact.impact import Status, evaluate, evaluate_asset
from crypto_impact.model import Classification, CryptoAsset

SCENARIOS = {a.id: a for a in builtin_scenarios()}


def advisory(affects, **extra):
    return parse_advisory(
        {
            "schema_version": 0,
            "id": "TEST-1",
            "kind": "algorithmic",
            "status": "scenario",
            "title": "test",
            "published": "2026-12-05",
            "impact": {"confidentiality": "unknown", "authenticity": "unknown"},
            "affects": affects,
            **extra,
        }
    )


def asset(expression, *, confidence="confirmed", **fields) -> CryptoAsset:
    e = ex.parse(expression) if not isinstance(expression, ex.Unknown) else expression
    return CryptoAsset(
        ref=fields.pop("ref", "a"),
        name=fields.pop("name", "asset"),
        asset_type=fields.pop("asset_type", "algorithm"),
        classification=Classification(e, "test", confidence),
        **fields,
    )


@pytest.fixture(scope="module")
def sample():
    doc = json.loads((FIXTURES / "cbom" / "app-sample-1.7.json").read_text())
    return {a.ref: a for a in cbom.extract(doc).assets}


def statuses(adv, assets):
    return {r.asset.ref: r.status for r in evaluate(adv, assets.values())}


def test_ecdlp_break_on_sample(sample):
    got = statuses(SCENARIOS["SCN-ECDLP-BREAK"], sample)
    assert got["alg-ecdsa-p256"] is Status.AFFECTED
    assert got["alg-x25519"] is Status.AFFECTED
    assert got["proto-tls13"] is Status.AFFECTED  # offers ECDSA signatures
    assert got["alg-hybrid-kex"] is Status.PARTIAL  # ML-KEM still protects it
    assert got["alg-custom"] is Status.UNCLASSIFIED  # unknown is never "safe"
    for ref in ("alg-sha256-rsa", "alg-pbkdf2", "alg-mlkem768", "key-signing"):
        assert got[ref] is Status.NOT_AFFECTED, ref


def test_lattice_weakened_on_sample(sample):
    got = statuses(SCENARIOS["SCN-STRUCTURED-LATTICE-WEAKENED"], sample)
    assert got["alg-mlkem768"] is Status.AFFECTED
    assert got["alg-hybrid-kex"] is Status.PARTIAL  # X25519 still protects it
    assert got["alg-ecdsa-p256"] is Status.NOT_AFFECTED


def test_classical_break_breaks_classical_composites():
    composite = asset({"any": ["IFP:RSASSA-PSS", "ECDLP:ECDSA"]})
    hybrid = asset({"any": ["ECDLP:ECDH", "LAT-STRUCT:ML-KEM"]})
    adv = SCENARIOS["SCN-CLASSICAL-PK-BREAK"]
    # Leaf ratings are combined across matchers before evaluating the expression.
    assert evaluate_asset(adv, composite).status is Status.AFFECTED
    assert evaluate_asset(adv, hybrid).status is Status.PARTIAL


def test_any_component_policy():
    hybrid = asset({"any": ["ECDLP:ECDH", "LAT-STRUCT:ML-KEM"]})
    adv = advisory([{"algorithm_family": "ECDH"}], hybrid_policy="any-component")
    assert evaluate_asset(adv, hybrid).status is Status.AFFECTED


def test_one_of_is_possibly_until_all_parts_match():
    mqv = asset({"one_of": ["DLP-FF:MQV", "ECDLP:MQV"]})
    assert evaluate_asset(advisory([{"family": "ECDLP"}]), mqv).status is Status.POSSIBLY
    both = advisory([{"family": "ECDLP"}, {"family": "DLP-FF"}])
    assert evaluate_asset(both, mqv).status is Status.AFFECTED


def test_generic_and_precise_algorithms():
    precise = asset("IFP:RSASSA-PSS")
    generic = asset("IFP:RSA")
    on_generic = advisory([{"algorithm_family": "RSA"}])
    on_precise = advisory([{"algorithm_family": "RSASSA-PSS"}])
    assert evaluate_asset(on_generic, precise).status is Status.AFFECTED
    assert evaluate_asset(on_precise, precise).status is Status.AFFECTED
    assert evaluate_asset(on_precise, generic).status is Status.POSSIBLY
    assert evaluate_asset(on_precise, asset("IFP:RSAES-OAEP")).status is Status.NOT_AFFECTED


def test_key_size():
    adv = advisory([{"algorithm_family": "RSA", "key_size": {"lt": 3072}}])
    assert evaluate_asset(adv, asset("IFP:RSA", key_size=2048)).status is Status.AFFECTED
    assert evaluate_asset(adv, asset("IFP:RSA", key_size=4096)).status is Status.NOT_AFFECTED
    unknown_size = evaluate_asset(adv, asset("IFP:RSA"))
    assert unknown_size.status is Status.POSSIBLY
    assert "asset does not state its key size" in unknown_size.reasons
    # Not RSA at all: no note about a key size it would not need.
    assert evaluate_asset(adv, asset("ECDLP:ECDSA")).reasons == []


def test_curve_aliases():
    adv = advisory([{"family": "ECDLP", "curve": ["P-256"]}])
    assert evaluate_asset(adv, asset("ECDLP:ECDSA", curve="secp256r1")).status is Status.AFFECTED
    assert evaluate_asset(adv, asset("ECDLP:ECDSA", curve="prime256v1")).status is Status.AFFECTED
    assert evaluate_asset(adv, asset("ECDLP:ECDSA", curve="secp384r1")).status is (
        Status.NOT_AFFECTED
    )


def test_asset_only_matchers():
    adv = advisory([{"tls_group": ["X25519MLKEM768"]}])
    tls = asset("SYM:AES", asset_type="protocol", tls_groups=["X25519MLKEM768"])
    other = asset("SYM:AES", asset_type="protocol", tls_groups=["secp256r1"])
    assert evaluate_asset(adv, tls).status is Status.AFFECTED
    assert evaluate_asset(adv, other).status is Status.NOT_AFFECTED
    assert evaluate_asset(adv, asset("SYM:AES")).status is Status.NOT_AFFECTED


def test_parameter_set_from_name():
    adv = advisory([{"algorithm_family": "ML-KEM", "parameter_set": ["ML-KEM-512"]}])
    assert evaluate_asset(adv, asset("LAT-STRUCT:ML-KEM", name="ML-KEM-512")).status is (
        Status.AFFECTED
    )
    explicit = asset("LAT-STRUCT:ML-KEM", name="kem", parameter_set="ML-KEM-768")
    assert evaluate_asset(adv, explicit).status is Status.NOT_AFFECTED


def test_exclusions():
    adv = advisory([{"family": "HASH"}], exclusions=[{"algorithm_family": "SHA-3"}])
    assert evaluate_asset(adv, asset("HASH:SHA-3")).status is Status.NOT_AFFECTED
    assert evaluate_asset(adv, asset("HASH:SHA-2")).status is Status.AFFECTED


def test_probable_classification_is_noted():
    result = evaluate_asset(advisory([{"family": "IFP"}]), asset("IFP:RSA", confidence="probable"))
    assert result.status is Status.AFFECTED
    assert "classification is probable" in result.reasons


def test_certificates(tax):
    adv = SCENARIOS["SCN-CLASSICAL-PK-BREAK"]
    pq = certs.assets_from_file(FIXTURES / "certs" / "mldsa65.pem")
    rsa = certs.assets_from_file(FIXTURES / "certs" / "rsa2048-sha256.pem")
    assert evaluate_asset(adv, pq[0], tax).status is Status.NOT_AFFECTED
    assert evaluate_asset(adv, rsa[0], tax).status is Status.AFFECTED


def test_curve_from_theia_description(tax):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "k",
                "name": "ECDSA",
                "description": "Curve: P-256;Identified a Private Key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "private-key"},
                },
            }
        ],
    }
    (key,) = cbom.extract(doc, tax).assets
    assert key.curve == "P-256"
    adv = advisory([{"family": "ECDLP", "curve": ["secp256r1"]}])
    assert evaluate_asset(adv, key, tax).status is Status.AFFECTED
