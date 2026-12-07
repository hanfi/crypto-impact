from __future__ import annotations

import json

from conftest import FIXTURES
from typer.testing import CliRunner

from crypto_impact.cli import app

runner = CliRunner()
SAMPLE = FIXTURES / "cbom" / "app-sample-1.7.json"
ENVELOPE = FIXTURES / "envelope" / "sample.json"


def run(*args):
    return runner.invoke(app, [str(a) for a in args])


def test_markdown_report():
    result = run("impact", "SCN-ECDLP-BREAK", SAMPLE, ENVELOPE)
    assert result.exit_code == 0, result.output
    out = result.output
    assert out.startswith("# Impact of SCN-ECDLP-BREAK")
    assert "## Affected (4)" in out
    assert "`src/payments/signing.py:42`, `src/payments/webhooks.py:17`" in out
    assert "## Hybrids with an affected component (still protected) (1)" in out
    assert "not inspected: Rust sources (no scanner support)" in out
    assert "scanner sonar-cryptography: skipped (no SonarQube server configured)" in out
    assert "a missing finding is not proof of absence" in out


def test_json_report_and_owners(tmp_path):
    env = json.loads(ENVELOPE.read_text())
    env["sources"][0]["codeowners"] = {
        "file": ".github/CODEOWNERS",
        "rules": [
            {"pattern": "*", "owners": ["@example/all"]},
            {"pattern": "/src/payments/", "owners": ["@example/payments"]},
        ],
    }
    path = tmp_path / "env.json"
    path.write_text(json.dumps(env))
    result = run("impact", "SCN-ECDLP-BREAK", path, "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["summary"]["affected"] == 1
    (finding,) = data["findings"]
    assert finding["owners"] == ["@example/payments"]
    assert finding["locations"] == [
        {"path": "src/payments/signing.py", "line": 42, "owners": ["@example/payments"]}
    ]
    assert data["inputs"][0]["revision"] == "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def test_sarif_report(tmp_path):
    out = tmp_path / "r.sarif"
    result = run("impact", "SCN-ECDLP-BREAK", SAMPLE, "-f", "sarif", "-o", out)
    assert result.exit_code == 0, result.output
    assert (
        "3 affected, 0 to verify, 1 hybrid(s) partially affected, 1 unclassified" in result.output
    )
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
    (run_,) = sarif["runs"]
    assert run_["tool"]["driver"]["rules"][0]["id"] == "SCN-ECDLP-BREAK"
    levels = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["level"])
              for r in run_["results"]}  # fmt: skip
    assert ("src/payments/signing.py", "error") in levels
    assert ("deploy/nginx/tls.conf", "error") in levels
    first = run_["results"][0]["locations"][0]["physicalLocation"]
    assert first["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
    assert first["region"]["startLine"] >= 1


def test_fail_on():
    assert run("impact", "SCN-ECDLP-BREAK", SAMPLE, "--fail-on", "affected").exit_code == 3
    lattice = run("impact", "SCN-SHA1-DEPRECATED", SAMPLE, "--fail-on", "affected")
    assert lattice.exit_code == 0, lattice.output
    assert run("impact", "SCN-SHA1-DEPRECATED", SAMPLE, "--fail-on", "possibly").exit_code == 3


def test_certificates_and_advisory_file():
    adv = FIXTURES / "advisories" / "valid-rsa-below-3072.yaml"
    result = run("impact", adv, FIXTURES / "certs" / "rsa2048-sha256.pem", "-f", "json")
    assert result.exit_code == 0, result.output
    (finding,) = json.loads(result.output)["findings"]
    assert finding["status"] == "affected"


def test_impact_errors(tmp_path):
    assert run("impact", "SCN-NOPE", SAMPLE).exit_code == 1
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema_version": 0, "cbom": {}}')
    result = run("impact", "SCN-ECDLP-BREAK", bad)
    assert result.exit_code == 1 and "invalid scan envelope" in result.output


def test_unclassified_section_and_sarif(tmp_path):
    md = run("impact", "SCN-ECDLP-BREAK", SAMPLE)
    assert "## Unclassified (what they rest on is unknown) (1)" in md.output
    assert "could not classify 'MyCustomCipher'" in md.output
    out = tmp_path / "r.sarif"
    run("impact", "SCN-ECDLP-BREAK", SAMPLE, "-f", "sarif", "-o", out)
    messages = [r["message"]["text"] for r in json.loads(out.read_text())["runs"][0]["results"]]
    assert not any("MyCustomCipher" in m for m in messages)
