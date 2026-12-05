from __future__ import annotations

import copy

import pytest

from crypto_impact import expr as ex
from crypto_impact.resources import load_yaml
from crypto_impact.taxonomy import Taxonomy, TaxonomyError, cyclonedx_algorithm_families


def test_every_cyclonedx_algorithm_family_is_mapped(tax):
    """Fails when a new CycloneDX schema adds families: the taxonomy must be extended."""
    missing = sorted(cyclonedx_algorithm_families() - set(tax.algorithm_families))
    assert missing == []


def test_no_invented_algorithm_family(tax):
    extra = sorted(set(tax.algorithm_families) - cyclonedx_algorithm_families())
    assert extra == []


def test_every_family_is_used(tax):
    used = set()
    for e in tax.algorithm_families.values():
        used |= ex.families(e)
    assert used == set(tax.families)


def test_inconsistent_data_is_rejected():
    data = copy.deepcopy(load_yaml("taxonomy.yaml"))
    data["algorithm_families"]["ECDSA"] = "IFP:ECDSA-but-wrong"
    data["oids"]["1.2.3"] = {"name": "bogus", "expr": "NOT-A-FAMILY"}
    with pytest.raises((TaxonomyError, ex.ExprError)):
        Taxonomy.from_data(data)


def test_wrong_family_for_algorithm_is_rejected():
    data = copy.deepcopy(load_yaml("taxonomy.yaml"))
    data["oids"]["1.3.101.112"] = {"name": "Ed25519", "expr": "IFP:EdDSA"}
    with pytest.raises(TaxonomyError, match="EdDSA is in IFP, expected ECDLP"):
        Taxonomy.from_data(data)


@pytest.mark.parametrize(
    ("family", "expected"),
    [
        ("RSASSA-PSS", "IFP(RSASSA-PSS)"),
        ("ECDSA", "ECDLP(ECDSA)"),
        ("ML-KEM", "LAT-STRUCT(ML-KEM)"),
        ("FrodoKEM", "LAT-UNSTRUCT(FrodoKEM)"),
        ("HQC", "CODE(HQC)"),
        ("SLH-DSA", "HASH(SLH-DSA)"),
        ("MQV", "one-of(DLP-FF(MQV), ECDLP(MQV))"),
        ("Composite-ML-DSA", "hybrid(LAT-STRUCT(ML-DSA), one-of(IFP(RSA), ECDLP(EC)))"),
    ],
)
def test_algorithm_families(tax, family, expected):
    assert ex.render(tax.for_algorithm_family(family)) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("SHA256withRSA", "all(IFP(RSA), HASH(SHA-2))"),
        ("ECDHE-RSA-AES256-GCM-SHA384", "all(ECDLP(ECDH), IFP(RSA), HASH(SHA-2), SYM(AES))"),
        (
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "all(ECDLP(ECDH), IFP(RSA), HASH(SHA-2), SYM(AES))",
        ),
        ("DHE-RSA-AES128-SHA", "all(IFP(RSA), DLP-FF(FFDH), HASH(SHA-1), SYM(AES))"),
        ("Ed25519", "ECDLP(EdDSA)"),
        ("X25519MLKEM768", "hybrid(LAT-STRUCT(ML-KEM), ECDLP(ECDH))"),
        (
            "ML-DSA-65-ECDSA-P256-SHA512",
            "hybrid(LAT-STRUCT(ML-DSA), all(ECDLP(ECDSA), HASH(SHA-2)))",
        ),
        ("RSA-2048", "IFP(RSA)"),
        ("RSASSA-PSS", "IFP(RSASSA-PSS)"),
        ("SHA3-256", "HASH(SHA-3)"),
        ("SHA384", "HASH(SHA-2)"),
        ("HmacSHA1", "all(HASH(SHA-1), HASH(HMAC))"),
        ("DESede/CBC/PKCS5Padding", "SYM(3DES)"),
        ("DES-CBC", "SYM(DES)"),
        ("secp256r1", "ECDLP(EC)"),
        ("AES-128-GCM-128-12", "SYM(AES)"),
        ("SHA256withDSA", "all(DLP-FF(DSA), HASH(SHA-2))"),
        ("SHA256withECDSA", "all(ECDLP(ECDSA), HASH(SHA-2))"),
    ],
)
def test_name_heuristics(tax, name, expected):
    result = tax.for_name(name)
    assert result is not None
    assert ex.render(result) == expected


@pytest.mark.parametrize(
    "name",
    ["google.com", "MyCustomCipher", "draft-ietf-tls-hybrid-design-13", "", "VARIABLE-IDEAL"],
)
def test_names_without_algorithms(tax, name):
    assert tax.for_name(name) is None


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("X25519MLKEM768", "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))"),
        ("SecP256r1MLKEM768", "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))"),
        ("SecP384r1MLKEM1024", "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))"),
        ("X25519Kyber768Draft00", "hybrid(ECDLP(ECDH), LAT-STRUCT(Kyber))"),
        ("MLKEM768", "LAT-STRUCT(ML-KEM)"),
        ("x25519", "ECDLP(ECDH)"),
        ("secp384r1", "ECDLP(ECDH)"),
        ("brainpoolP256r1tls13", "ECDLP(ECDH)"),
        ("ffdhe2048", "DLP-FF(FFDH)"),
    ],
)
def test_tls_groups(tax, group, expected):
    assert ex.render(tax.for_tls_group(group)) == expected


def test_unknown_tls_group(tax):
    assert tax.for_tls_group("x25519-but-not-really") is None


@pytest.mark.parametrize(
    ("scheme", "expected"),
    [
        ("rsa_pkcs1_sha1", "all(IFP(RSASSA-PKCS1), HASH(SHA-1))"),
        ("rsa_pss_rsae_sha256", "all(IFP(RSASSA-PSS), HASH(SHA-2))"),
        ("ecdsa_secp256r1_sha256", "all(ECDLP(ECDSA), HASH(SHA-2))"),
        ("ed25519", "ECDLP(EdDSA)"),
        ("mldsa65", "LAT-STRUCT(ML-DSA)"),
        ("slhdsa_sha2_128s", "HASH(SLH-DSA)"),
    ],
)
def test_tls_signature_schemes(tax, scheme, expected):
    assert ex.render(tax.for_tls_signature_scheme(scheme)) == expected


def test_generic_algorithms(tax):
    assert tax.related("RSA", "RSASSA-PSS")
    assert tax.related("RSASSA-PSS", "RSA")
    assert not tax.related("RSASSA-PSS", "RSAES-OAEP")
    assert tax.family_of("EC") == "ECDLP"
    assert tax.family_of("MQV") is None  # ambiguous


def test_oid_lookup(tax):
    info = tax.for_oid(" 2.16.840.1.101.3.4.4.2 ")
    assert info is not None and info.name == "ML-KEM-768"
    assert tax.for_oid("1.2.3.4") is None
