from __future__ import annotations

import pytest
from conftest import FIXTURES

from crypto_impact import certs
from crypto_impact import expr as ex

CERTS = FIXTURES / "certs"

# file -> (classification, key size)
EXPECTED = {
    "rsa2048-sha256": ("all(IFP(RSASSA-PKCS1), HASH(SHA-2), IFP(RSA))", 2048),
    "rsa2048-sha1": ("all(IFP(RSASSA-PKCS1), HASH(SHA-1), IFP(RSA))", 2048),
    "rsapss3072-sha256": ("IFP(RSASSA-PSS)", 3072),
    "ec-p256-sha256": ("all(ECDLP(ECDSA), HASH(SHA-2), ECDLP(EC))", 256),
    "ec-p384-sha384": ("all(ECDLP(ECDSA), HASH(SHA-2), ECDLP(EC))", 384),
    "ed25519": ("ECDLP(EdDSA)", None),
    "ed448": ("ECDLP(EdDSA)", None),
    "dsa2048-sha256": ("all(DLP-FF(DSA), HASH(SHA-2))", 2048),
    "mldsa44": ("LAT-STRUCT(ML-DSA)", None),
    "mldsa65": ("LAT-STRUCT(ML-DSA)", None),
    "mldsa87": ("LAT-STRUCT(ML-DSA)", None),
    "slhdsa-sha2-128s": ("HASH(SLH-DSA)", None),
    "slhdsa-shake-256f": ("HASH(SLH-DSA)", None),
}


def test_every_fixture_has_an_expectation():
    assert sorted(p.stem for p in CERTS.glob("*.pem")) == sorted(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_certificate_classification(name, tax):
    (asset,) = certs.assets_from_file(CERTS / f"{name}.pem", tax)
    rendered, key_size = EXPECTED[name]
    assert asset.asset_type == "certificate"
    assert asset.classification.rendered == rendered
    assert asset.classification.confidence == "confirmed"
    assert asset.classification.notes == []
    assert asset.key_size == key_size
    assert asset.occurrences[0].location.endswith(f"{name}.pem")
    assert asset.ref.startswith("cert:sha256:")


def test_slh_dsa_is_classified_although_the_key_cannot_be_loaded(tax):
    # pyca/cryptography cannot load SLH-DSA public keys yet; OIDs are enough.
    (asset,) = certs.assets_from_file(CERTS / "slhdsa-sha2-128s.pem", tax)
    assert asset.details["signatureAlgorithm"] == "SLH-DSA-SHA2-128s"


def test_scenarios_on_certificates(tax):
    classical = ex.broken_families({"IFP", "DLP-FF", "ECDLP"})
    for name in EXPECTED:
        (asset,) = certs.assets_from_file(CERTS / f"{name}.pem", tax)
        impact = ex.evaluate(asset.classification.expr, classical)
        post_quantum = name.startswith(("mldsa", "slhdsa"))
        assert impact is (ex.Impact.NOT_AFFECTED if post_quantum else ex.Impact.AFFECTED), name


def test_not_a_certificate(tmp_path):
    bogus = tmp_path / "bogus.pem"
    bogus.write_text("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
    with pytest.raises(certs.CertificateError):
        certs.assets_from_file(bogus)
