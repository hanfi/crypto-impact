# Advisory format (schema version 0)

An **advisory** describes a weakness; a **scenario** is the same thing used as an exercise
("what if ECDLP fell?"). Both use one YAML format, validated by
[`schemas/advisory-v0.schema.json`](../schemas/advisory-v0.schema.json) and by
`crypto-impact validate-advisory`.

Built-in scenarios live in
[`src/crypto_impact/data/scenarios/`](../src/crypto_impact/data/scenarios/) (`crypto-impact scenarios`).

## Example

```yaml
schema_version: 0
id: SCN-CLASSICAL-PK-BREAK
kind: algorithmic             # algorithmic | implementation
status: scenario              # published | scenario | withdrawn
title: Classical public-key cryptography broken
summary: >-
  Factoring and discrete logarithms become solvable in practice.
published: 2026-12-05
updated: 2026-12-20           # optional, not before `published`
references:
  - url: https://example.org/advisory
    title: Optional title
impact:
  confidentiality: retroactive  # retroactive | future | none | unknown
  authenticity: immediate       # immediate | future | none | unknown
affects:                      # OR between entries, AND inside an entry
  - family: IFP
  - family: DLP-FF
  - family: ECDLP
exclusions: []                # same shape as `affects`; matching assets are not affected
hybrid_policy: all-components # default; see below
remediation:
  summary: Move to ML-KEM (hybrid during the transition) and ML-DSA / SLH-DSA.
  recommended: [ML-KEM, ML-DSA, SLH-DSA]
```

## Fields

| Field | Required | Notes |
|---|---|---|
| `schema_version` | yes | `0` |
| `id` | yes | `^[A-Z0-9][A-Z0-9._-]{2,63}$`, unique |
| `kind` | yes | `algorithmic` (needs `affects`) or `implementation` (needs `packages`) |
| `status` | yes | `published`, `scenario` (exercise) or `withdrawn` |
| `title` | yes | |
| `summary` | no | |
| `published` / `updated` | `published` yes | ISO dates |
| `references` | no | list of `{url, title?}` |
| `impact.confidentiality` | yes | `retroactive` means data already captured can be decrypted |
| `impact.authenticity` | yes | `immediate` means forgery is possible now |
| `affects` | for `algorithmic` | list of matchers |
| `exclusions` | no | list of matchers |
| `hybrid_policy` | no | `all-components` (default) or `any-component` |
| `packages` | for `implementation` | see below |
| `remediation` | no | `{summary, recommended?}` |

Unknown fields are rejected (typos are caught).

## Matchers

Every field of a matcher must hold (AND); at least one field is required.

| Field | Matches |
|---|---|
| `family` | an assumption family code (`IFP`, `DLP-FF`, `ECDLP`, `LAT-STRUCT`, `LAT-UNSTRUCT`, `CODE`, `HASH`, `SYM`) |
| `algorithm_family` | a CycloneDX `algorithmFamily` value (`RSASSA-PSS`, `ML-KEM`, `SHA-1`...) or a generic name (`RSA`, `EC`, `Kyber`...) |
| `parameter_set` | list, e.g. `[ML-KEM-512]` |
| `curve` | list, e.g. `[secp256k1]` |
| `primitive` | list of CycloneDX primitives (`signature`, `kem`, `hash`...) |
| `key_size` | `{lt, lte, gt, gte, eq}` (all given bounds hold) |
| `tls_group` | list of TLS group names |
| `tls_signature_scheme` | list of TLS signature scheme names |
| `oid` | list of OIDs |

Example: RSA keys under 3072 bits, except when used as a hash (nonsensical but shows the
syntax):

```yaml
affects:
  - algorithm_family: RSA
    key_size: { lt: 3072 }
exclusions:
  - primitive: [hash]
```

## Hybrids

With `hybrid_policy: all-components` (default), a hybrid asset (`any(...)` in the
[taxonomy](taxonomy.md)) is affected only if **every** component is matched. An advisory
on ML-KEM therefore does not flag `X25519MLKEM768` as broken, but flags it as needing
attention in the report (phase 1).

`any-component` treats a hybrid as affected as soon as one component is matched; useful for
policies such as "remove every use of X25519, including in hybrids".

## Implementation advisories

```yaml
kind: implementation
packages:
  - purl: pkg:pypi/example-crypto     # package URL, without version
    ranges:                           # OSV-style ranges
      - introduced: "0"
        fixed: "2.4.1"
    ids: [CVE-2026-00000, GHSA-xxxx-xxxx-xxxx]
```

Matching against SBOM versions is planned for phase 5. These advisory files can be
validated, but `impact` rejects them with exit code 1 instead of returning an empty report.
`impact` also rejects advisories marked `withdrawn`.

## Evaluation

`crypto-impact impact ADVISORY INPUT...` (advisory file or built-in scenario id; inputs are
scan envelopes, CBOMs or certificates).

- `family` and `algorithm_family` rate each **leaf** of the asset's expression: `AFFECTED`,
  or `POSSIBLY` when the asset is less precise than the matcher (generic `RSA` vs
  `RSASSA-PSS`). Ratings are combined across matchers (OR) *before* the expression is
  evaluated as described in [taxonomy.md](taxonomy.md), so "IFP or ECDLP broken" breaks a
  composite RSA + ECDSA signature.
- The other fields are checked on the **asset**. When the asset does not state the value
  (no curve, no key size...), it is at most `POSSIBLY` and the report says what is missing.
  Curve aliases are recognised (`P-256` = `secp256r1` = `prime256v1`).
- Assets fully matched by an exclusion are not affected.

Report statuses:

| Status | Meaning |
|---|---|
| `affected` | every part the asset needs is matched |
| `possibly-affected` | the asset may be affected; the report says what to check |
| `hybrid-partially-affected` | a hybrid with one component matched; still protected by the other |
| `unclassified` | nothing is known about what the asset rests on; listed apart, never "safe" |

`--format markdown|json|sarif`; `--fail-on affected` (exit 3 if anything is affected) or
`--fail-on possibly` (also possibly affected and unclassified) for CI. SARIF results
cover findings with a file location; unclassified assets are in the Markdown and JSON reports
only. A visible runtime default is evidence to verify, not a resolved parameter. JSON findings
carry `unresolved` fields and `runtime_defaults` separately.

Use `--require-coverage` independently of `--fail-on`. It writes the report, then exits 4 if
any input declares inspection gaps or has no coverage information. A successful run means
no gaps were reported, not that every cryptographic use was found. Each report format
carries coverage, including SARIF run properties.
