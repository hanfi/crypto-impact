# crypto-impact

**Cryptographic blast-radius analysis.** When an algorithm, a parameter set or a whole
mathematical family is weakened, `crypto-impact` tells you **where to act and who has to
act** — in your code, your endpoints and your cloud resources.

> Status: **pre-alpha (phase 0 — foundations)**. The data model, taxonomy, advisory format
> and scan envelope format exist; scanning and matching are being built. See
> [PLAN.md](PLAN.md) (French) for the roadmap.

## Why

Recent announcements of AI-assisted cryptanalysis (weaknesses found in some deployed
cryptography, research on structured lattices) and the post-quantum migration share one
practical question: *if X falls tomorrow, what is exposed, and how fast can we switch?*

Existing tools ([CBOMkit](https://github.com/cbomkit), [cdxgen](https://github.com/cdxgen/cdxgen),
sonar-cryptography...) produce **inventories** (CycloneDX CBOM). `crypto-impact` builds on
them: it maps every asset to the **mathematical assumptions** it rests on, handles hybrid and
composite constructions correctly, and evaluates **advisories and scenarios** against that
inventory.

## Design principles

- **Read-only** on every source; **never collects key material** (metadata only).
- **Runs where your credentials already are** (an admin workstation or CI). Results can be
  pushed to a self-hosted tracking platform with a write-only token; no git or cloud
  credential ever leaves your environment.
- **Every finding carries evidence** (source, location, date) and a confidence level.
- **Unknown is explicit**: what was not inspected is reported as such, never as "safe".
- **Policies, scenarios and taxonomy are versioned data files**, not code.

## Concepts

| Concept | Where |
|---|---|
| Assumption families (`IFP`, `DLP-FF`, `ECDLP`, `LAT-STRUCT`, `LAT-UNSTRUCT`, `CODE`, `HASH`, `SYM`) and security expressions (`all`, `any` = hybrid, `one_of`) | [docs/taxonomy.md](docs/taxonomy.md) |
| Advisory / scenario format | [docs/advisory-format.md](docs/advisory-format.md) |
| Scan envelope (what the collector pushes) | [docs/scan-envelope.md](docs/scan-envelope.md) |

## Quick start (development)

```bash
uv sync
uv run crypto-impact --help

# Validate CycloneDX CBOMs (1.6 / 1.7) offline against the official schemas
uv run crypto-impact validate-cbom tests/fixtures/cbom/cyclonedx-examples/*.json

# Show what each crypto asset rests on
uv run crypto-impact classify tests/fixtures/cbom/app-sample-1.7.json tests/fixtures/certs/*.pem

# Built-in scenarios and advisory validation
uv run crypto-impact scenarios
uv run crypto-impact validate-advisory src/crypto_impact/data/scenarios/*.yaml

uv run pytest
```

Test certificates are generated with `scripts/gen-fixture-certs.sh` (OpenSSL ≥ 3.5);
private keys are discarded.

## License

Apache-2.0. Bundles the CycloneDX schemas (Apache-2.0) and CBOM examples (CC0); see
[NOTICE](NOTICE).
