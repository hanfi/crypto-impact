# crypto-impact

**Cryptographic blast-radius analysis.** When an algorithm, a parameter set or a whole
mathematical family is weakened, `crypto-impact` tells you **where to act and who has to
act** — starting with your code and its Python dependencies.

> Status: **pre-alpha — local repository inventory and algorithmic scenarios, focused on Python**.
> The built-in detector can also read an existing Python environment. Endpoint and cloud
> collection, and advisory matching by package version, are not available yet. See
> [PLAN.md](PLAN.md) (French) for the roadmap and known gaps.

**[Wiki du projet (FR)](docs/wiki.md)** — scanner un projet Python, trier les résultats et contribuer.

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

### Scan a repository and evaluate a scenario

The built-in detector finds crypto API calls in **Python, Go and Java** sources from a catalog
(`src/crypto_impact/data/detector-catalog.yaml`). It only reads files. Other languages are
listed as "not inspected".

- Python: `hashlib`, `hmac`, pyca/cryptography (including key types such as
  `isinstance(k, rsa.RSAPublicKey)`), PyCryptodome (`Crypto` and `Cryptodome`), PyNaCl,
  python-ecdsa, python-rsa, pyOpenSSL, bcrypt, passlib, PyJWT, python-jose, josepy,
  paramiko. Imports are resolved by lexical scope. A value set at run time may have a
  visible default (`opts.get("hash_type", "md5")`, `def f(key_size=2048)`), but the
  evaluator does not treat it as a resolved algorithm or parameter.
- Existing Go and Java rules are unchanged. `scan` runs only the built-in detector unless
  you explicitly select scanners. For key and certificate files, install an external scanner
  on `PATH` and select it, e.g. `--scanner detector --scanner cbomkit-theia`. External scanners
  are not sandboxed; use them only where you trust the inputs and the tools.

```bash
# Git URL (shallow clone with your own Git credentials) or local directory
uv run crypto-impact scan https://github.com/org/repo -o out/repo.json

# Detector only, plain CycloneDX CBOM (paths relative to the directory)
uv run crypto-impact detect path/to/repo -o out/repo.cdx.json

# Also read the libraries underneath: a Python environment you installed yourself
# Nothing is installed or run. --dep selects reported packages without stopping traversal.
uv run crypto-impact scan path/to/repo -o out/repo.json --deps path/to/repo/.venv --dep 'mycorp-*'

# What does "ECDLP broken" touch? Markdown, JSON or SARIF (GitHub / GitLab code scanning)
uv run crypto-impact impact SCN-ECDLP-BREAK out/repo.json
uv run crypto-impact impact SCN-ECDLP-BREAK out/repo.json -f sarif -o out/repo.sarif

# CI: distinguish findings (exit 3) from incomplete or unknown coverage (exit 4)
uv run crypto-impact impact SCN-ECDLP-BREAK out/repo.json --fail-on possibly --require-coverage
```

With `--deps`, the report has a "By dependency" section: each library whose code contains an
affected algorithm, the chain it is pulled in through, and the project lines that import it
(with their CODEOWNERS). A static import path does not prove that a module is loaded or a
function is called. Maven, Gradle and Go module caches are not read yet.

`--require-coverage` fails on reported gaps (including skipped tests unless scanned with
`--include-tests`) and inputs that do not report coverage. A report with no gaps listed is
not proof of exhaustive detection; coverage is relative to the selected inputs and tooling.

### Hand off Python findings to a coding agent

```bash
uv run crypto-impact impact SCN-SHA1-DEPRECATED out/repo.json \
  -o out/impact.md --agent-prompt-out out/review-prompt.md
```

`--agent-prompt-out` creates a separate local Markdown file, without overwriting an existing
file. It does not start an agent, make a network request or change the report format or CI
thresholds. The prompt contains the advisory, scan findings and coverage, with separate
locations for dependency evidence and project import references. It may contain sensitive
metadata such as paths and package versions: keep it out of version control and review it
before giving it to an agent or service.

Open the scanned checkout in your approved coding agent, give it the prompt, and authorize
read-only access to the matching Python environment if you scanned one. Restrict the agent's
actual permissions too; the prompt is not a sandbox. It asks for a source-backed report that
separates **fix**, **verify** and **deprioritize**, and proposes changes and regression tests
without applying them. A static import, an unclassified asset or a crypto match alone is not
proof of a vulnerability in the deployed service.

The built-in detector does not install dependencies, run project code, or write to the
scanned tree. Write outputs outside the scanned tree. The envelope strips supported key
material and snippet fields before export.

Test certificates are generated with `scripts/gen-fixture-certs.sh` (OpenSSL ≥ 3.5);
private keys are discarded.

## License

Apache-2.0. Bundles the CycloneDX schemas (Apache-2.0) and CBOM examples (CC0); see
[NOTICE](NOTICE).
