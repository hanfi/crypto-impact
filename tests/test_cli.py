from __future__ import annotations

import json

from conftest import FIXTURES, ROOT
from typer.testing import CliRunner

from crypto_impact import __version__
from crypto_impact.cli import app

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, [str(a) for a in args])


def test_version():
    result = run("version")
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_validate_cbom_ok_and_fail(tmp_path):
    ok = run("validate-cbom", FIXTURES / "cbom" / "app-sample-1.7.json")
    assert ok.exit_code == 0 and ok.output.startswith("ok")

    bad = tmp_path / "bad.json"
    bad.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{}]}')
    fail = run("validate-cbom", bad)
    assert fail.exit_code == 1 and "FAIL" in fail.output


def test_validate_advisory():
    scenarios = sorted((ROOT / "src" / "crypto_impact" / "data" / "scenarios").glob("*.yaml"))
    result = run("validate-advisory", *scenarios)
    assert result.exit_code == 0
    assert result.output.count("ok") == len(scenarios)


def test_validate_advisory_fail(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 0\nid: X\n")
    result = run("validate-advisory", bad)
    assert result.exit_code == 1 and "invalid advisory" in result.output


def test_validate_envelope():
    result = run("validate-envelope", FIXTURES / "envelope" / "sample.json")
    assert result.exit_code == 0 and "scope payments" in result.output


def test_classify_text():
    result = run(
        "classify",
        FIXTURES / "cbom" / "app-sample-1.7.json",
        FIXTURES / "certs" / "mldsa65.pem",
    )
    assert result.exit_code == 0
    assert "hybrid(ECDLP(ECDH), LAT-STRUCT(ML-KEM))" in result.output
    assert "at src/payments/signing.py:42 (+1)" in result.output
    assert "LAT-STRUCT(ML-DSA)" in result.output
    assert "could not classify 'MyCustomCipher'" in result.output


def test_classify_json():
    result = run("classify", "--format", "json", FIXTURES / "cbom" / "app-sample-1.7.json")
    assert result.exit_code == 0
    (doc,) = json.loads(result.output)
    by_ref = {a["ref"]: a for a in doc["assets"]}
    hybrid = by_ref["alg-hybrid-kex"]["classification"]
    assert hybrid["expression"] == {"any": ["ECDLP:ECDH", "LAT-STRUCT:ML-KEM"]}
    assert hybrid["families"] == ["ECDLP", "LAT-STRUCT"]


def test_scenarios_and_schema():
    listed = run("scenarios")
    assert listed.exit_code == 0 and "SCN-ECDLP-BREAK" in listed.output
    schema = run("schema", "advisory")
    assert schema.exit_code == 0
    assert json.loads(schema.output)["title"].startswith("crypto-impact advisory")
