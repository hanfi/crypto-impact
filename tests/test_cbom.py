from __future__ import annotations

import copy

import pytest
from conftest import FIXTURES

from crypto_impact import cbom
from crypto_impact import expr as ex

CBOM_DIR = FIXTURES / "cbom"
ALL_CBOMS = sorted(CBOM_DIR.rglob("*.json"))


def load(name: str) -> dict:
    return cbom.load_document(CBOM_DIR / name)


@pytest.mark.parametrize("path", ALL_CBOMS, ids=lambda p: p.name)
def test_fixtures_are_valid_cyclonedx(path):
    assert cbom.validate(cbom.load_document(path)) == []


def test_invalid_documents_are_reported():
    doc = load("app-sample-1.7.json")
    broken = copy.deepcopy(doc)
    broken["components"][1]["cryptoProperties"]["assetType"] = "spaceship"
    issues = cbom.validate(broken)
    assert issues and "assetType" in issues[0].path

    assert cbom.validate({"bomFormat": "SPDX"})[0].path == "bomFormat"
    assert (
        "unsupported version"
        in cbom.validate({"bomFormat": "CycloneDX", "specVersion": "1.4"})[0].message
    )


def test_unreadable_document(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(cbom.CbomError):
        cbom.load_document(bad)


# ----------------------------------------------------------------- application sample
@pytest.fixture(scope="module")
def app():
    return cbom.extract(load("app-sample-1.7.json"))


EXPECTED_APP = {
    "alg-ecdsa-p256": ("ECDLP(ECDSA)", "algorithmFamily", "confirmed"),
    "alg-sha256-rsa": ("all(IFP(RSA), HASH(SHA-2))", "name", "probable"),
    "alg-pbkdf2": ("all(HASH(SHA-2), HASH(HMAC), HASH(PBKDF2))", "name", "probable"),
    "alg-mlkem768": ("LAT-STRUCT(ML-KEM)", "algorithmFamily", "confirmed"),
    "alg-x25519": ("ECDLP(ECDH)", "algorithmFamily", "confirmed"),
    "alg-hybrid-kex": ("hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))", "combiner", "confirmed"),
    "key-signing": ("all(IFP(RSA), HASH(SHA-2))", "reference", "probable"),
    "alg-custom": ("unknown", "none", "unknown"),
}


@pytest.mark.parametrize("ref", sorted(EXPECTED_APP))
def test_app_classification(app, ref):
    asset = app.asset(ref)
    assert asset is not None
    rendered, source, confidence = EXPECTED_APP[ref]
    assert (
        asset.classification.rendered,
        asset.classification.source,
        asset.classification.confidence,
    ) == (rendered, source, confidence)


def test_app_protocol_collects_every_offered_option(app):
    tls = app.asset("proto-tls13")
    assert tls.protocol == "tls" and tls.protocol_version == "1.3"
    assert tls.tls_groups == ["X25519MLKEM768", "x25519"]
    assert tls.tls_signature_schemes == ["ecdsa_secp256r1_sha256", "mldsa65"]
    assert ex.families(tls.classification.expr) == {"SYM", "HASH", "ECDLP", "LAT-STRUCT"}


def test_app_locations_and_providers(app):
    ecdsa = app.asset("alg-ecdsa-p256")
    assert [(o.location, o.line) for o in ecdsa.occurrences] == [
        ("src/payments/signing.py", 42),
        ("src/payments/webhooks.py", 17),
    ]
    assert ecdsa.curve == "secg/secp256r1"
    assert ecdsa.provided_by == ["pkg:pypi/cryptography@46.0.0"]
    assert app.asset("key-signing").key_size == 2048
    assert app.components["pkg:pypi/cryptography@46.0.0"]["purl"] == "pkg:pypi/cryptography@46.0.0"


@pytest.mark.parametrize(
    ("broken", "expected"),
    [
        (
            {"IFP", "DLP-FF", "ECDLP"},
            {
                "alg-ecdsa-p256": ex.Impact.AFFECTED,
                "alg-sha256-rsa": ex.Impact.AFFECTED,
                "alg-pbkdf2": ex.Impact.NOT_AFFECTED,
                "alg-mlkem768": ex.Impact.NOT_AFFECTED,
                "alg-x25519": ex.Impact.AFFECTED,
                "alg-hybrid-kex": ex.Impact.NOT_AFFECTED,  # ML-KEM still holds
                "proto-tls13": ex.Impact.AFFECTED,  # plain x25519 is still offered
                "key-signing": ex.Impact.AFFECTED,
                "alg-custom": ex.Impact.POSSIBLY,
            },
        ),
        (
            {"LAT-STRUCT"},
            {
                "alg-ecdsa-p256": ex.Impact.NOT_AFFECTED,
                "alg-sha256-rsa": ex.Impact.NOT_AFFECTED,
                "alg-pbkdf2": ex.Impact.NOT_AFFECTED,
                "alg-mlkem768": ex.Impact.AFFECTED,
                "alg-x25519": ex.Impact.NOT_AFFECTED,
                "alg-hybrid-kex": ex.Impact.NOT_AFFECTED,  # X25519 still holds
                "proto-tls13": ex.Impact.AFFECTED,  # mldsa65 is offered
                "key-signing": ex.Impact.NOT_AFFECTED,
                "alg-custom": ex.Impact.POSSIBLY,
            },
        ),
    ],
)
def test_app_scenarios(app, broken, expected):
    rate = ex.broken_families(broken)
    actual = {a.ref: ex.evaluate(a.classification.expr, rate) for a in app.assets}
    assert actual == expected


# ----------------------------------------------------------------- official examples
def test_official_example_inconsistencies_are_flagged():
    """The CycloneDX examples give ML-KEM-1024 an AES key-wrap OID and SHA-384 the
    SHA3-384 OID. Both must be reported, and confidence lowered."""
    algorithm = cbom.extract(load("cyclonedx-examples/algorithm.json"))
    mlkem = algorithm.asset("mlkem1024")
    assert mlkem.classification.rendered == "LAT-STRUCT(ML-KEM)"
    assert mlkem.classification.confidence == "probable"
    assert any("id-aes256-wrap-pad" in n for n in mlkem.classification.notes)

    protocol = cbom.extract(load("cyclonedx-examples/protocol.json"))
    sha384 = next(a for a in protocol.assets if a.name == "SHA-384")
    assert sha384.classification.rendered == "HASH(SHA-2)"
    assert any("sha3-384" in n for n in sha384.classification.notes)


def test_official_example_combiner_is_hybrid():
    algorithm = cbom.extract(load("cyclonedx-examples/algorithm.json"))
    combiner = algorithm.asset("draftietftlshybriddesign13")
    assert combiner.classification.source == "combiner"
    assert combiner.classification.rendered == "hybrid(LAT-STRUCT(ML-KEM), ECDLP(ECDH))"
    assert ex.evaluate(combiner.classification.expr, ex.broken_families({"ECDLP"})) is (
        ex.Impact.NOT_AFFECTED
    )


def test_official_example_certificate_follows_references():
    inv = cbom.extract(load("cyclonedx-examples/certificate.json"))
    cert = next(a for a in inv.assets if a.asset_type == "certificate")
    assert cert.classification.rendered == "all(IFP(RSASSA-PKCS1), HASH(SHA-2), IFP(RSA))"
    assert cert.details["subjectName"] == "CN = www.google.com"


def test_official_example_unresolved_reference_is_reported():
    inv = cbom.extract(load("cyclonedx-examples/protocol.json"))
    tls = next(a for a in inv.assets if a.asset_type == "protocol")
    assert tls.classification.confidence == "unknown"
    assert any("unresolved reference" in n for n in tls.classification.notes)


def test_reference_cycle_does_not_loop():
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "a",
                "name": "key-a",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "key", "algorithmRef": "b"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "b",
                "name": "key-b",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "key", "algorithmRef": "a"},
                },
            },
        ],
    }
    inv = cbom.extract(doc)
    assert all(a.classification.confidence == "unknown" for a in inv.assets)
    assert any("cycle" in n for a in inv.assets for n in a.classification.notes)
