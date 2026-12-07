from __future__ import annotations

import json
import stat
import subprocess
from pathlib import Path

import pytest
from conftest import FIXTURES

from crypto_impact import cbom, collector, envelope
from crypto_impact.advisory import builtin_scenarios
from crypto_impact.impact import Status, evaluate
from crypto_impact.owners import owners_for, rules_from_records


def _bom(root: Path, name: str, *, extra: list | None = None) -> dict:
    """A scanner output whose refs collide with the other scanner's ('alg-1')."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "repo", "bom-ref": "root"}},
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-1",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "signature"},
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{root}/src/payments/sign.py",
                            "line": 7,
                            "additionalContext": "key = ec.generate_private_key(SECRET)",
                        }
                    ]
                },
            },
            *(extra or []),
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["alg-1"]}],
    }


def _fake(tmp: Path, name: str, doc: dict, *, stdout: bool, exit_code: int = 0) -> str:
    payload = tmp / f"{name}.payload.json"
    payload.write_text(json.dumps(doc))
    script = tmp / name
    write = f'cat "{payload}"' if stdout else f'cat "{payload}" > "$out"'
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo "' + name + ' 9.8.7"; exit 0; fi\n'
        'out=""; while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done\n'
        f"{write}\nexit {exit_code}\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


@pytest.fixture
def repo(tmp_path) -> Path:
    root = tmp_path / "payments-api"
    (root / "src" / "payments").mkdir(parents=True)
    (root / "src" / "payments" / "sign.py").write_text("# signing\n")
    (root / ".github").mkdir()
    (root / ".github" / "CODEOWNERS").write_text("* @org/all\n/src/payments/ @org/payments\n")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com",
         "add", "."],
        check=True,
    )  # fmt: skip
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com",
         "commit", "-q", "-m", "init"],
        check=True,
    )  # fmt: skip
    return root


EXTERNAL = ("cdxgen", "cbomkit-theia")


def test_builtin_detector_in_scan(repo):
    (repo / "src" / "payments" / "sign.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n"
    )
    (repo / "web").mkdir()
    (repo / "web" / "app.ts").write_text("export {}\n")
    before = _snapshot(repo)

    def no_external(name):
        pytest.fail(f"external scanner looked up by default: {name}")

    result = collector.scan_repository(str(repo), which=no_external)
    assert _snapshot(repo) == before
    src = result.envelope.sources[0]
    assert [(s.name, s.status) for s in src.scanners] == [("detector", "ok")]
    assert "detector: 1 TypeScript file(s): no crypto detector for this language yet" in (
        src.not_inspected
    )
    (asset,) = cbom.extract(result.envelope.cbom).assets
    assert (asset.name, asset.curve) == ("EC secp256r1", "secp256r1")
    assert (asset.occurrences[0].location, asset.occurrences[0].line) == ("src/payments/sign.py", 2)
    ecdlp = next(a for a in builtin_scenarios() if a.id == "SCN-ECDLP-BREAK")
    assert [r.status for r in evaluate(ecdlp, [asset])] == [Status.AFFECTED]


def test_builtin_scanner_failure_is_reported(repo, monkeypatch):
    def boom(root, options):
        raise RuntimeError("bug")

    monkeypatch.setitem(collector.SCANNERS, "detector", collector.Scanner("detector", builtin=boom))
    result = collector.scan_repository(str(repo), scanners=["detector"])
    (run,) = result.envelope.sources[0].scanners
    assert (run.status, run.message) == ("error", "failed (RuntimeError: bug)")
    assert result.scanners_ok == 0


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and ".git" not in p.parts
    }


def test_scan_local_repository(repo, tmp_path):
    bins = tmp_path / "bin"
    bins.mkdir()
    key = {
        "type": "cryptographic-asset",
        "bom-ref": "key-1",
        "name": "RSA-2048",
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "private-key", "value": "MIIEvQ..."},
        },
    }
    fakes = {
        "cdxgen": _fake(bins, "cdxgen", _bom(repo.resolve(), "ECDSA"), stdout=False),
        "cbomkit-theia": _fake(
            bins, "cbomkit-theia", _bom(repo.resolve(), "SHA256withRSA", extra=[key]), stdout=True
        ),
    }
    before = _snapshot(repo)
    result = collector.scan_repository(str(repo), scanners=EXTERNAL, which=fakes.get)
    assert _snapshot(repo) == before  # read-only

    env = result.envelope
    data = json.loads(env.model_dump_json(exclude_none=True))
    _, issues = envelope.validate_envelope(data)
    assert issues == []

    src = env.sources[0]
    assert (src.kind, src.ref, src.not_inspected) == ("path", "payments-api", [])
    assert src.revision and len(src.revision) >= 40
    assert [(s.name, s.status, s.version) for s in src.scanners] == [
        ("cdxgen", "ok", "9.8.7"),
        ("cbomkit-theia", "ok", "9.8.7"),
    ]
    assert src.codeowners and src.codeowners.file == ".github/CODEOWNERS"
    assert src.owners == ["@org/all", "@org/payments"]
    assert env.scope.id == "payments-api"
    assert env.redactions.snippets_removed is True
    assert result.notes == ["removed 1 key material value(s)"]

    text = json.dumps(env.cbom)
    assert str(repo.resolve()) not in text and "SECRET" not in text and "MIIEvQ" not in text
    inventory = cbom.extract(env.cbom)
    names = sorted(a.name for a in inventory.assets)
    assert names == ["ECDSA", "RSA-2048", "SHA256withRSA"]  # colliding refs kept apart
    refs = {a.ref for a in inventory.assets}
    assert {"cdxgen:alg-1", "cbomkit-theia:alg-1"} <= refs
    (ecdsa,) = [a for a in inventory.assets if a.name == "ECDSA"]
    assert ecdsa.occurrences[0].location == "src/payments/sign.py"
    rules = rules_from_records([(r.pattern, r.owners) for r in src.codeowners.rules])
    assert owners_for(ecdsa.occurrences[0].location, rules) == ("@org/payments",)
    root_dep = {d["ref"]: d for d in env.cbom["dependencies"]}["cdxgen:root"]
    assert root_dep["dependsOn"] == ["cdxgen:alg-1", "cbomkit-theia:alg-1"]

    ecdlp = next(a for a in builtin_scenarios() if a.id == "SCN-ECDLP-BREAK")
    by_name = {r.asset.name: r.status for r in evaluate(ecdlp, inventory.assets)}
    assert by_name["ECDSA"] is Status.AFFECTED
    assert by_name["SHA256withRSA"] is Status.NOT_AFFECTED


def test_missing_and_failing_scanners(repo, tmp_path):
    bins = tmp_path / "bin"
    bins.mkdir()
    failing = _fake(bins, "cdxgen", _bom(repo, "x"), stdout=False, exit_code=2)
    result = collector.scan_repository(
        str(repo), scanners=EXTERNAL, which={"cdxgen": failing, "cbomkit-theia": None}.get
    )
    src = result.envelope.sources[0]
    assert [(s.status, s.message) for s in src.scanners] == [
        ("error", "exited with status 2"),
        ("skipped", "not installed (not on PATH)"),
    ]
    assert src.not_inspected == [
        "cdxgen: exited with status 2",
        "cbomkit-theia: not installed (not on PATH)",
    ]
    assert result.scanners_ok == 0
    assert cbom.validate(result.envelope.cbom) == []


def test_invalid_scanner_output_is_rejected(repo, tmp_path):
    bins = tmp_path / "bin"
    bins.mkdir()
    bad = _fake(bins, "cdxgen", {"bomFormat": "CycloneDX", "specVersion": "1.6",
                                  "components": [{}]}, stdout=False)  # fmt: skip
    result = collector.scan_repository(str(repo), scanners=["cdxgen"], which={"cdxgen": bad}.get)
    (run,) = result.envelope.sources[0].scanners
    assert run.status == "error" and run.message.startswith("output is not valid CycloneDX")


def test_scanner_timeout(repo, tmp_path):
    slow = tmp_path / "cdxgen"
    slow.write_text('#!/bin/sh\n[ "$1" = "--version" ] && exit 1\nsleep 5\n')
    slow.chmod(0o755)
    result = collector.scan_repository(
        str(repo), scanners=["cdxgen"], timeout=1, which={"cdxgen": str(slow)}.get
    )
    assert result.envelope.sources[0].scanners[0].message == "timed out after 1 s"


def test_sources():
    assert collector.is_remote("git@github.com:org/repo.git")
    assert collector.is_remote("https://gitlab.com/org/repo")
    assert not collector.is_remote("/tmp/repo")
    assert not collector.is_remote("file:///tmp/repo")
    assert collector.public_ref("https://github.com/o/r.git?x=1#y") == "https://github.com/o/r.git"
    with pytest.raises(collector.ScanError, match="credentials"):
        collector.public_ref("https://user:token@github.com/o/r.git")
    assert collector.default_scope("git@github.com:org/Payments_API.git") == "payments_api"
    assert collector.default_scope("https://github.com/org/repo/") == "repo"


def test_errors(tmp_path):
    with pytest.raises(collector.ScanError, match="not a directory"):
        collector.scan_repository(str(tmp_path / "missing"))
    with pytest.raises(collector.ScanError, match="unknown scanner"):
        collector.scan_repository(str(tmp_path), scanners=["nope"])


def test_merge_keeps_single_document_valid():
    doc = json.loads((FIXTURES / "cbom" / "app-sample-1.7.json").read_text())
    merged = collector.merge_cboms([("cdxgen", doc)])
    assert cbom.validate(merged) == []
    assets = cbom.extract(merged).assets
    hybrid = next(a for a in assets if a.name == "X25519MLKEM768")
    assert hybrid.classification.rendered == "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))"


def test_clean_cbom_paths(tmp_path):
    doc = {
        "components": [
            {
                "properties": [{"name": "SrcFile", "value": "../checkout/test/key.pem"}],
                "evidence": {"occurrences": [{"location": f"{tmp_path}/src/a.py"}]},
                "description": f"found in {tmp_path}-other/x and ../checkout/y",
            }
        ]
    }
    collector.clean_cbom(doc, [tmp_path], ["../checkout"])
    comp = doc["components"][0]
    assert comp["properties"][0]["value"] == "test/key.pem"
    assert comp["evidence"]["occurrences"][0]["location"] == "src/a.py"
    # Only exact path prefixes are rewritten; relative roots only at the start of a value.
    assert comp["description"] == f"found in {tmp_path}-other/x and ../checkout/y"


def test_cdxgen_runs_with_command_allowlist(repo, tmp_path):
    """cdxgen must never be allowed to run the project's build (gradlew, mvn, npm...)."""
    script = tmp_path / "cdxgen"
    script.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "--version" ] && exit 1\n'
        '[ "$CDXGEN_ALLOWED_COMMANDS" = "git" ] || exit 9\n'
        "exit 4\n"
    )
    script.chmod(0o755)
    result = collector.scan_repository(
        str(repo), scanners=["cdxgen"], which={"cdxgen": str(script)}.get
    )
    assert result.envelope.sources[0].scanners[0].message == "exited with status 4"
