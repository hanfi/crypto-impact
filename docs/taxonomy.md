# Taxonomy and security expressions

`crypto-impact` does not reason about algorithm *names*: it reasons about the
**mathematical assumptions** each asset rests on. The mapping lives in
[`src/crypto_impact/data/taxonomy.yaml`](../src/crypto_impact/data/taxonomy.yaml).

## Assumption families

| Code | Family | Examples | Broken by Shor's algorithm |
|---|---|---|---|
| `IFP` | Integer factorisation | RSA | yes |
| `DLP-FF` | Discrete logarithm, finite fields | DSA, FFDH, ElGamal, SRP | yes |
| `ECDLP` | Elliptic-curve discrete logarithm (incl. pairings) | ECDSA, ECDH, EdDSA, X25519, BLS | yes |
| `LAT-STRUCT` | Structured lattices (Module-LWE / SIS, NTRU) | ML-KEM, ML-DSA, Falcon | no |
| `LAT-UNSTRUCT` | Unstructured lattices (LWE) | FrodoKEM | no |
| `CODE` | Error-correcting codes | HQC, BIKE, Classic McEliece | no |
| `HASH` | Hash functions and constructions resting only on them | SHA-2, SHA-3, SLH-DSA, LMS, XMSS, HMAC | no |
| `SYM` | Symmetric primitives | AES, ChaCha20, CMAC | no |

Families are deliberately coarse. Advisories can be more precise by naming an algorithm
(`algorithm_family`), a parameter set or a key size.

## Security expressions

Each asset is classified into an expression:

| Form | Meaning | Broken when... | Example |
|---|---|---|---|
| `FAMILY:Algorithm` | one algorithm on one family | the family / algorithm is broken | `ECDLP:ECDSA` |
| `all(a, b, ...)` | security needs **every** part | **any** part is broken | RSA signature over SHA-256: `all(IFP, HASH)` |
| `any(a, b, ...)` (shown as `hybrid`) | hybrid or composite | **every** part is broken | X25519MLKEM768: `any(ECDLP, LAT-STRUCT)` |
| `one_of(a, b, ...)` | one part is used, we do not know which | possibly if any part is broken; certainly if all are | MQV: finite field *or* curve |
| `UNKNOWN` | nothing known | possibly | unrecognised algorithm |

Evaluation gives one of `AFFECTED`, `POSSIBLY`, `NOT_AFFECTED`:

- `all` takes the worst rating of its parts;
- `any` takes the best rating of its parts;
- `one_of` is `AFFECTED` only if every part is, `POSSIBLY` if any part is at least possibly;
- `UNKNOWN` is `POSSIBLY` by default (an unknown asset is never reported as safe).

A **protocol configuration** is classified as `all(...)` over every option it offers: a TLS
endpoint offering `X25519MLKEM768` *and* plain `x25519` is affected by an elliptic-curve
break, because clients can still negotiate the classical group.

## Where classifications come from

For each asset, sources are tried in this order; the first that answers wins and the
others are used as cross-checks:

1. **combiner**: a CycloneDX `combiner` with at least two `dependsOn` components → `any(...)`;
2. **`algorithmFamily`** (CycloneDX 1.7) → confirmed;
3. **OID** (table in `taxonomy.yaml`, verified against OpenSSL's object database) → confirmed;
4. **name heuristics** (`name_rules`, e.g. `SHA256withRSA`, `ECDHE-RSA-AES256-GCM-SHA384`)
   → probable;
5. **curve** only → probable `ECDLP`.

Certificates, keys and protocols are classified by **following their references**
(`signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `securedBy`, cipher-suite
`algorithms`, `cryptoRefArray`, `relatedCryptographicAssets`), plus TLS groups and signature
schemes.

When two sources disagree (no related algorithm in common), the asset keeps the first
answer, its confidence drops to `probable` and a note explains the conflict. The official
CycloneDX examples contain two such cases (an ML-KEM-1024 with an AES key-wrap OID, a
SHA-384 with the SHA3-384 OID); both are caught by the tests.

## Generic algorithm names

Sources often say "RSA" or "EC" without saying which scheme. The taxonomy defines generic
names (`RSA`, `EC`, `Kyber`, `Dilithium`, `SPHINCS+`) with their members. Matching rules
(phase 1):

- advisory on a **member** (e.g. `RSASSA-PSS`) vs a generic asset (`RSA`) → `POSSIBLY`;
- advisory on the **generic name** (`RSA`) vs any member → `AFFECTED`.

## Keeping the taxonomy up to date

- A test fails if a CycloneDX `algorithmFamily` value (schema enum or registry) has no
  mapping, so schema updates cannot be missed.
- At load time, every leaf must use a known family and an algorithm whose own family
  matches (e.g. `IFP:EdDSA` is rejected).
- OIDs not known to OpenSSL carry a `source` (RFC) in the data file.
