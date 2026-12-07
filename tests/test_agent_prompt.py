from __future__ import annotations

import json
import os
import stat

import pytest
from conftest import FIXTURES
from typer.testing import CliRunner

from crypto_impact.cli import app

SCENARIO = "SCN-SHA1-DEPRECATED"


def run(*args):
    return CliRunner().invoke(app, [str(arg) for arg in args])


def read_evidence(path):
    instructions, payload = path.read_text(encoding="utf-8").split("\n```json\n")
    assert payload.count("\n```\n") == 1
    return instructions, json.loads(payload.removesuffix("\n```\n"))


def test_agent_prompt_divides_evidence_from_imports(tmp_path):
    project = tmp_path / "app"
    project.mkdir()
    (project / "main.py").write_text("import example_pkg\nimport hashlib\nhashlib.sha256()\n")
    (project / "test_app.py").write_text("import hashlib\nhashlib.sha1()\n")
    site = tmp_path / "site-packages"
    package = site / "example_pkg"
    info = site / "example_pkg-1.2.0.dist-info"
    package.mkdir(parents=True)
    info.mkdir()
    (package / "__init__.py").write_text(
        "import hashlib\nhashlib.sha1()\nhashlib.new(opts.get('alg', 'sha1'))\n"
    )
    (package / "legacy.py").write_text("import hashlib\nhashlib.sha1()\n")
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: example-pkg\nVersion: 1.2.0\n")
    (info / "RECORD").write_text("example_pkg/__init__.py,,\nexample_pkg/legacy.py,,\n")
    inventory = tmp_path / "inventory.json"
    scanned = run("scan", project, "--deps", site, "-o", inventory)
    assert scanned.exit_code == 0, scanned.output

    prompt = tmp_path / "prompt.md"
    result = run("impact", SCENARIO, inventory, "-f", "json", "--agent-prompt-out", prompt)
    assert result.exit_code == 0, result.output
    normal = json.loads(result.stdout)
    assert "review_id" not in normal["findings"][0]
    assert "wrote agent prompt" in result.stderr
    if os.name == "posix":
        assert stat.S_IMODE(prompt.stat().st_mode) & 0o077 == 0

    instructions, evidence = read_evidence(prompt)
    assert "read-only" in instructions and "explicit approval" in instructions
    assert evidence["advisory"]["id"] == SCENARIO
    assert evidence["advisory"]["affects"] == [{"algorithm_family": "SHA-1"}]
    assert evidence["summary"] == normal["summary"]
    (source,) = evidence["inputs"]
    assert source["coverage"] == "incomplete"
    assert any("test file(s) skipped" in note for note in source["not_inspected"])
    findings = evidence["findings"]
    assert [f["review_id"] for f in findings] == [1, 2, 3]
    for finding in findings:
        assert finding["dependency"] == "example-pkg 1.2.0"
        assert finding["inventory_id"] == source["inventory_id"]
        assert "locations" not in finding
        assert finding["project_import_references"] == [
            {"path": "main.py", "line": 1, "owners": []}
        ]
    reached = next(
        f for f in findings if f["status"] == "affected" and f["statically_reached_module"]
    )
    assert reached["reported_evidence"] == [
        {"path": "python-env:example_pkg/__init__.py", "line": 2, "owners": []}
    ]
    elsewhere = next(f for f in findings if not f["statically_reached_module"])
    assert elsewhere["reported_evidence"][0]["path"] == "python-env:example_pkg/legacy.py"
    unknown = next(f for f in findings if f["status"] == "unclassified")
    assert unknown["unresolved"] == ["algorithm"]
    assert unknown["runtime_defaults"] == {"algorithm": "sha1"}


def test_agent_prompt_preserves_revisions_and_quotes_untrusted_data(tmp_path):
    doc = json.loads((FIXTURES / "envelope" / "sample.json").read_text())
    occurrence = doc["cbom"]["components"][0]["evidence"]["occurrences"][0]
    location = "src/```\nnot an instruction.py"
    occurrence["location"] = location
    inventories = [tmp_path / "first.json", tmp_path / "second.json"]
    revisions = ["a" * 40, "b" * 40]
    for path, rev in zip(inventories, revisions, strict=True):
        doc["sources"][0]["revision"] = rev
        path.write_text(json.dumps(doc))
    prompt = tmp_path / "prompt.md"
    result = run("impact", "SCN-ECDLP-BREAK", *inventories, "--agent-prompt-out", prompt)
    assert result.exit_code == 0, result.output
    _, evidence = read_evidence(prompt)
    first, second = evidence["findings"]
    assert first["input"] == second["input"]
    by_id = {i["inventory_id"]: i["revision"] for i in evidence["inputs"]}
    assert [by_id[f["inventory_id"]] for f in (first, second)] == revisions
    for finding in (first, second):
        assert "project_import_references" not in finding
        assert finding["reported_evidence"][0]["path"] == location


@pytest.mark.parametrize(("require_coverage", "code"), [(False, 3), (True, 4)])
def test_agent_prompt_is_written_before_ci_gates(tmp_path, require_coverage, code):
    inventory = FIXTURES / "envelope" / "sample.json"
    prompt, sarif = tmp_path / "prompt.md", tmp_path / "report.sarif"
    args = ("--require-coverage",) if require_coverage else ()
    result = run(
        "impact", "SCN-ECDLP-BREAK", inventory, "--agent-prompt-out", prompt,
        "-o", sarif, "-f", "sarif", "--fail-on", "affected", *args,
    )  # fmt: skip
    assert result.exit_code == code, result.output
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    _, evidence = read_evidence(prompt)
    assert evidence["findings"]


def test_agent_prompt_refuses_output_collisions_and_overwrites(tmp_path):
    inventory = FIXTURES / "envelope" / "sample.json"
    prompt = tmp_path / "prompt.md"
    args = ("impact", "SCN-ECDLP-BREAK", inventory, "--agent-prompt-out", prompt)
    result = run(*args, "-o", prompt)
    assert result.exit_code == 1
    assert "must be different files" in result.stderr
    assert not prompt.exists()
    prompt.write_text("keep my draft")
    result = run(*args)
    assert result.exit_code == 1
    assert "error writing agent prompt" in result.stderr
    assert prompt.read_text() == "keep my draft"


def test_agent_prompt_not_written_on_unsupported_advisory(tmp_path):
    advisory = FIXTURES / "advisories" / "valid-implementation.yaml"
    inventory = FIXTURES / "envelope" / "sample.json"
    prompt = tmp_path / "prompt.md"
    result = run("impact", advisory, inventory, "--agent-prompt-out", prompt)
    assert result.exit_code == 1
    assert "implementation advisories are not evaluated yet" in result.stderr
    assert not prompt.exists()
