"""End-to-end Python regressions: collection, CBOM import, and the CLI report."""

from __future__ import annotations

import json

import pytest
from conftest import FIXTURES
from typer.testing import CliRunner

from crypto_impact import cbom
from crypto_impact.cli import app


def run(*args):
    return CliRunner().invoke(app, [str(arg) for arg in args])


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    return root


@pytest.mark.parametrize("command", ["detect", "scan"])
def test_runtime_defaults_remain_unresolved_through_impact(command, project):
    (project / "main.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "def make(bits=2048):\n"
        "    return rsa.generate_private_key(65537, bits)\n"
        "hashlib.new(opts.get('alg', 'sha1'))\n"
        "hashlib.new('sha1')\n"
        "hashlib.new(123)\n"
        "rsa.generate_private_key(65537, 3000)\n"
    )
    out = project.parent / "inventory.json"
    collected = run(command, project, "-o", out)
    assert collected.exit_code == 0, collected.output
    doc = json.loads(out.read_text())
    bom = doc["cbom"] if command == "scan" else doc
    assert cbom.validate(bom) == []
    assets = {a.occurrences[0].line: a for a in cbom.extract(bom).assets}
    assert assets[4].key_size is None
    assert assets[8].key_size == 3000
    size_scenario = FIXTURES / "advisories" / "valid-rsa-below-3072.yaml"
    result = run("impact", size_scenario, out, "-f", "json")
    assert result.exit_code == 0, result.output
    by_line = {f["locations"][0]["line"]: f for f in json.loads(result.output)["findings"]}
    assert by_line[4]["status"] == "possibly-affected"
    assert by_line[4]["runtime_defaults"] == {"key size": 2048}
    assert by_line[8]["status"] == "affected"
    result = run("impact", "SCN-SHA1-DEPRECATED", out, "-f", "json")
    assert result.exit_code == 0, result.output
    by_line = {f["locations"][0]["line"]: f for f in json.loads(result.output)["findings"]}
    assert by_line[5]["status"] == "unclassified"
    assert by_line[5]["unresolved"] == ["algorithm"]
    assert by_line[5]["runtime_defaults"] == {"algorithm": "sha1"}
    assert by_line[6]["status"] == "affected"
    assert by_line[7]["status"] == "unclassified"


@pytest.mark.parametrize("command", ["detect", "scan"])
def test_python_parse_gap_survives_into_reports_and_coverage_gate(command, project):
    (project / "broken.py").write_text("def broken(:\n")
    out = project.parent / "inventory.json"
    collected = run(command, project, "-o", out)
    assert collected.exit_code == 0, collected.output
    args = ("impact", "SCN-SHA1-DEPRECATED", out, "--fail-on", "possibly")
    for fmt in ("markdown", "json", "sarif"):
        result = run(*args, "-f", fmt, "--require-coverage")
        assert result.exit_code == 4, result.output
        assert "coverage incomplete or not reported" in result.stderr
        assert "1 Python file(s) could not be parsed" in result.stdout
        if fmt != "markdown":
            data = json.loads(result.stdout)
            inputs = data["inputs"] if fmt == "json" else data["runs"][0]["properties"]["coverage"]
            assert inputs[0]["coverage"] == "incomplete"
    assert run(*args).exit_code == 0  # the finding threshold is independent of the coverage gate


def test_coverage_gate_distinguishes_clean_python_scan_from_unreported_coverage(project):
    (project / "main.py").write_text("print('hello')\n")
    out = project.parent / "inventory.json"
    collected = run("scan", project, "-o", out)
    assert collected.exit_code == 0, collected.output
    (source,) = json.loads(out.read_text())["sources"]
    assert [scanner["name"] for scanner in source["scanners"]] == ["detector"]
    result = run("impact", "SCN-SHA1-DEPRECATED", out, "--require-coverage", "-f", "json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["inputs"][0]["coverage"] == "no-gaps-reported"
    external = FIXTURES / "cbom" / "app-sample-1.7.json"
    result = run("impact", "SCN-SHA1-DEPRECATED", external, "--require-coverage", "-f", "json")
    assert result.exit_code == 4
    assert json.loads(result.stdout)["inputs"][0]["coverage"] == "unknown"


def test_coverage_gate_rejects_empty_source_tree(project):
    out = project.parent / "inventory.json"
    assert run("detect", project, "-o", out).exit_code == 0
    result = run("impact", "SCN-SHA1-DEPRECATED", out, "--require-coverage")
    assert result.exit_code == 4
    assert "no supported source files were inspected" in result.stdout


@pytest.mark.parametrize("fmt", ["markdown", "json", "sarif"])
def test_implementation_advisory_is_rejected_without_an_empty_report(fmt, tmp_path):
    advisory = FIXTURES / "advisories" / "valid-implementation.yaml"
    inventory = FIXTURES / "cbom" / "app-sample-1.7.json"
    out = tmp_path / "report"
    assert run("validate-advisory", advisory).exit_code == 0
    result = run("impact", advisory, inventory, "-f", fmt, "-o", out, "--fail-on", "possibly")
    assert result.exit_code == 1
    assert "implementation advisories are not evaluated yet" in result.stderr
    assert not out.exists()


def test_withdrawn_advisory_is_not_evaluated(tmp_path):
    advisory = tmp_path / "withdrawn.yaml"
    advisory.write_text(
        (FIXTURES / "advisories" / "valid-rsa-below-3072.yaml")
        .read_text()
        .replace("status: scenario", "status: withdrawn")
    )
    result = run("impact", advisory, FIXTURES / "certs" / "rsa2048-sha256.pem")
    assert result.exit_code == 1
    assert "withdrawn advisories are not evaluated" in result.stderr
