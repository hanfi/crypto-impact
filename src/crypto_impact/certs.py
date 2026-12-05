"""X.509 certificate import (PEM or DER) into the internal model.

Classification relies only on the signature and public-key algorithm OIDs, so it also works
for algorithms that ``cryptography`` cannot load yet (e.g. SLH-DSA keys).
"""

from __future__ import annotations

import warnings
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.utils import CryptographyDeprecationWarning

from . import expr as ex
from .model import Classification, CryptoAsset, Occurrence
from .taxonomy import CONFIRMED, PROBABLE, Taxonomy, default_taxonomy

CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der")


class CertificateError(ValueError):
    """Raised when a file cannot be read as an X.509 certificate."""


def load_certificates(path: Path) -> list[x509.Certificate]:
    data = path.read_bytes()
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificates(data)
        return [x509.load_der_x509_certificate(data)]
    except ValueError as err:
        raise CertificateError(f"{path}: not a readable X.509 certificate ({err})") from err


def _key_details(cert: x509.Certificate) -> tuple[int | None, str | None]:
    # Inventorying deprecated algorithms (DSA) is the point: do not warn about them.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        try:
            key = cert.public_key()
        except (UnsupportedAlgorithm, ValueError):
            return None, None
        if isinstance(key, rsa.RSAPublicKey | dsa.DSAPublicKey):
            return key.key_size, None
        if isinstance(key, ec.EllipticCurvePublicKey):
            return key.key_size, key.curve.name
    return None, None


def certificate_asset(
    cert: x509.Certificate, location: str, taxonomy: Taxonomy | None = None
) -> CryptoAsset:
    tax = taxonomy or default_taxonomy()
    sig_oid = cert.signature_algorithm_oid.dotted_string
    key_oid = cert.public_key_algorithm_oid.dotted_string
    parts: list[ex.Expr] = []
    notes: list[str] = []
    names: dict[str, str] = {}
    for label, oid in (("signature", sig_oid), ("public key", key_oid)):
        info = tax.for_oid(oid)
        if info is None:
            parts.append(ex.Unknown(f"unknown {label} OID {oid}"))
            notes.append(f"unknown {label} algorithm OID {oid}")
        else:
            parts.append(info.expr)
            names[label] = info.name

    key_size, curve = _key_details(cert)
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    details = {
        "subjectName": cert.subject.rfc4514_string(),
        "issuerName": cert.issuer.rfc4514_string(),
        "notValidAfter": cert.not_valid_after_utc.isoformat(),
        "signatureAlgorithm": names.get("signature", sig_oid),
        "publicKeyAlgorithm": names.get("public key", key_oid),
        "sha256": fingerprint,
    }
    return CryptoAsset(
        ref=f"cert:sha256:{fingerprint}",
        name=details["subjectName"] or None,
        asset_type="certificate",
        classification=Classification(
            ex.all_of(parts), "oid", PROBABLE if notes else CONFIRMED, notes
        ),
        oid=sig_oid,
        key_size=key_size,
        curve=curve,
        occurrences=[Occurrence(location=location)],
        details=details,
    )


def assets_from_file(path: Path, taxonomy: Taxonomy | None = None) -> list[CryptoAsset]:
    return [certificate_asset(c, str(path), taxonomy) for c in load_certificates(path)]
