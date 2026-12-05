#!/usr/bin/env bash
# Regenerates the self-signed test certificates in tests/fixtures/certs.
# Requires OpenSSL >= 3.5 (ML-DSA / SLH-DSA support).
# Private keys are generated in a temporary directory and deleted: only certificates are kept.
set -euo pipefail

OPENSSL="${OPENSSL:-openssl}"
OUT="$(cd "$(dirname "$0")/.." && pwd)/tests/fixtures/certs"
KEYS="$(mktemp -d)"
trap 'rm -rf "$KEYS"' EXIT

mkdir -p "$OUT"
"$OPENSSL" version

# name | -newkey argument | extra options
make_cert() {
  local name="$1" newkey="$2"
  shift 2
  "$OPENSSL" req -x509 -new -newkey "$newkey" "$@" -nodes \
    -keyout "$KEYS/$name.key" -out "$OUT/$name.pem" \
    -days 3650 -subj "/CN=crypto-impact test $name" 2>/dev/null
  echo "generated $name.pem"
}

make_cert rsa2048-sha256      rsa:2048 -sha256
make_cert rsa2048-sha1        rsa:2048 -sha1
make_cert rsapss3072-sha256   rsa-pss  -pkeyopt rsa_keygen_bits:3072 -sha256
make_cert ec-p256-sha256      ec       -pkeyopt ec_paramgen_curve:P-256 -sha256
make_cert ec-p384-sha384      ec       -pkeyopt ec_paramgen_curve:P-384 -sha384
make_cert ed25519             ED25519
make_cert ed448               ED448
make_cert mldsa44             ML-DSA-44
make_cert mldsa65             ML-DSA-65
make_cert mldsa87             ML-DSA-87
make_cert slhdsa-sha2-128s    SLH-DSA-SHA2-128s
make_cert slhdsa-shake-256f   SLH-DSA-SHAKE-256f

"$OPENSSL" genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 \
  -out "$KEYS/dsa.params" 2>/dev/null
make_cert dsa2048-sha256 "dsa:$KEYS/dsa.params" -sha256
