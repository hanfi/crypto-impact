from __future__ import annotations

from pathlib import Path

import pytest

from crypto_impact import cbom, report
from crypto_impact.advisory import builtin_scenarios
from crypto_impact.dependencies import DepsError, python_sites
from crypto_impact.detector import detect, to_cbom
from crypto_impact.impact import evaluate
from crypto_impact.owners import parse_codeowners


def _dist(site: Path, name: str, version: str, files: dict[str, str]) -> None:
    for rel, text in files.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(text)
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    (info / "RECORD").write_text("".join(f"{rel},,\n" for rel in files))


@pytest.fixture
def project(tmp_path) -> tuple[Path, Path]:
    root = tmp_path / "app"
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "main.py").write_text(
        "import os\nimport mycorp_auth\nimport devlib\nfrom mycorp.auth import login\n"
    )
    venv = tmp_path / "venv"
    site = venv / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    _dist(site, "mycorp-auth", "1.2.0", {
        "mycorp_auth/__init__.py": "from .impl import sign\n",  # relative import
        "mycorp_auth/impl.py": "from mycorp_crypto import keys\n\ndef sign(): ...\n",
    })  # fmt: skip
    _dist(site, "mycorp-crypto", "0.3", {
        "mycorp_crypto/__init__.py": "",
        "mycorp_crypto/keys.py": (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "def new():\n    return rsa.generate_private_key(65537, 2048)\n"
        ),
        "mycorp_crypto/legacy.py": (  # nothing imports it
            "from cryptography.hazmat.primitives.asymmetric import dsa\n"
            "dsa.generate_private_key(1024)\n"
        ),
        "mycorp_crypto/tests/test_keys.py": "import hashlib\nhashlib.md5()\n",
    })  # fmt: skip
    _dist(site, "unused", "1.0", {"unused/__init__.py": "import hashlib\nhashlib.md5()\n"})
    md5 = "import hashlib\nhashlib.md5()\n"
    _dist(site, "cryptography", "44.0", {"cryptography/__init__.py": md5})
    _dist(site, "app", "0.1", {"app/__init__.py": "", "app/main.py": "import unused\n"})
    _dist(site, "devlib", "0.1", {"__editable__.devlib-0.1.pth": "/elsewhere\n"})
    # namespace package shared by two distributions
    _dist(site, "mycorp-login", "2.0", {"mycorp/auth/login.py": "import hashlib\nhashlib.sha1()\n"})
    _dist(site, "mycorp-other", "2.0", {"mycorp/other/x.py": "import hashlib\nhashlib.md5()\n"})
    return root, venv


def test_dependencies_are_read_transitively(project):
    root, venv = project
    result = detect(root, deps=[venv])
    reads = {r.label: r for r in result.dependencies}
    # stdlib, cryptography (its API is what we look for), the project's own installed copy,
    # and packages nobody imports are not read.
    assert sorted(reads) == [
        "devlib 0.1",
        "mycorp-auth 1.2.0",
        "mycorp-crypto 0.3",
        "mycorp-login 2.0",
    ]
    found = sorted((d.dependency, d.path, d.line, d.name, d.reachable) for d in result.detections)
    assert found == [
        ("mycorp-crypto 0.3", "python-env:mycorp_crypto/keys.py", 3, "RSA-2048", True),
        ("mycorp-crypto 0.3", "python-env:mycorp_crypto/legacy.py", 2, "DSA-1024", False),
        ("mycorp-login 2.0", "python-env:mycorp/auth/login.py", 2, "SHA-1", True),
    ]
    sites = [(s.path, s.line, s.module) for s in reads["mycorp-crypto 0.3"].imported_at]
    assert sites == [("app/main.py", 2, "mycorp_auth")]  # reached through mycorp-auth
    assert reads["mycorp-crypto 0.3"].path == ["mycorp-auth 1.2.0"]
    assert reads["mycorp-auth 1.2.0"].path == []
    assert reads["mycorp-crypto 0.3"].files == 3  # its tests are skipped
    assert result.providers == ["cryptography 44.0"]  # imported by mycorp-crypto
    assert "devlib 0.1: editable install, its sources are outside the environment" in (
        result.coverage()
    )


def test_dep_patterns_restrict_what_is_read(project):
    root, venv = project
    result = detect(root, deps=[venv], dep_patterns=["MyCorp_Crypto", "mycorp-a*"])
    assert sorted(r.label for r in result.dependencies) == [
        "mycorp-auth 1.2.0",
        "mycorp-crypto 0.3",
    ]
    assert {d.dependency for d in result.detections} == {"mycorp-crypto 0.3"}
    assert detect(root, deps=[venv], dep_patterns=["nothing*"]).dependencies == []


def test_dep_filter_keeps_import_path_through_unselected_packages(project, tmp_path):
    import json

    from typer.testing import CliRunner

    from crypto_impact.cli import app

    root, venv = project
    runner = CliRunner()
    out = tmp_path / "inventory.json"
    collected = runner.invoke(app, [
        "scan", str(root), "-o", str(out), "--deps", str(venv), "--dep", "mycorp-crypto",
    ])  # fmt: skip
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["impact", "SCN-CLASSICAL-PK-BREAK", str(out), "-f", "json"])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)["findings"]
    assert {f["dependency"] for f in findings} == {"mycorp-crypto 0.3"}
    rsa = next(f for f in findings if f["name"] == "RSA-2048")
    assert rsa["reachable"] is True
    assert rsa["dependency_path"] == "mycorp-auth 1.2.0 > mycorp-crypto 0.3"
    assert {loc["path"] for loc in rsa["locations"]} == {
        "app/main.py",
        "python-env:mycorp_crypto/keys.py",
    }


def test_dependency_findings_in_cbom_and_report(project):
    root, venv = project
    doc = to_cbom(detect(root, deps=[venv]), name="app")
    assert cbom.validate(doc) == []
    (comp,) = [c for c in doc["components"] if c["name"] == "RSA-2048"]
    assert {"name": "crypto-impact:dependency", "value": "mycorp-crypto 0.3"} in comp["properties"]
    assert [(o["location"], o["line"]) for o in comp["evidence"]["occurrences"]] == [
        ("python-env:mycorp_crypto/keys.py", 3),
        ("app/main.py", 2),
    ]

    assets = cbom.extract(doc).assets
    rules = parse_codeowners("* @org/all\n/app/ @org/app\n")
    pk = next(a for a in builtin_scenarios() if a.id == "SCN-CLASSICAL-PK-BREAK")
    inventory = report.Inventory("app", assets, rules)
    rep = report.build_report(pk, [(inventory, evaluate(pk, assets))])
    by_name = {f.name: f for f in rep.findings}
    finding = by_name["RSA-2048"]
    assert finding.dependency == "mycorp-crypto 0.3"
    assert (finding.reachable, by_name["DSA-1024"].reachable) == (True, False)
    assert finding.owners == ["@org/app"]  # the import site's owners, not the venv path's
    md = report.to_markdown(rep)
    assert "RSA-2048 (algorithm) · in dependency **mycorp-crypto 0.3** |" in md
    assert (
        "DSA-1024 (algorithm) · in dependency **mycorp-crypto 0.3** "
        "(not reached by the project's imports)"
    ) in md
    assert (
        "| **mycorp-crypto 0.3** | RSA-2048 (affected) | DSA-1024 (affected) | mycorp-auth 1.2.0 "
        "| `app/main.py:2` | @org/app |"
    ) in md
    assert finding.dependency_path == "mycorp-auth 1.2.0 > mycorp-crypto 0.3"
    sarif = report.to_sarif(rep)
    results = sarif["runs"][0]["results"]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris == ["app/main.py", "app/main.py"]  # code scanning: only the repository
    assert {f["dependency"] for f in report.to_json(rep)["findings"]} == {"mycorp-crypto 0.3"}


def test_python_sites(tmp_path):
    site = tmp_path / "site-packages"
    site.mkdir()
    assert python_sites(site) == [site]
    (tmp_path / ".m2" / "repository").mkdir(parents=True)
    with pytest.raises(DepsError, match="Maven repository is not supported yet"):
        python_sites(tmp_path / ".m2")
    (tmp_path / "gradle" / "caches" / "modules-2").mkdir(parents=True)
    with pytest.raises(DepsError, match="Gradle cache is not supported yet"):
        python_sites(tmp_path / "gradle")
    with pytest.raises(DepsError, match="not a Python environment"):
        python_sites(tmp_path / "gradle" / "caches")
    with pytest.raises(DepsError, match="not a directory"):
        python_sites(tmp_path / "missing")
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "pyvenv.cfg").write_text("")
    with pytest.raises(DepsError, match="venv without site-packages"):
        python_sites(tmp_path / "venv")


def test_cli_rejects_bad_deps(tmp_path):
    from typer.testing import CliRunner

    from crypto_impact.cli import app

    done = CliRunner().invoke(
        app, ["detect", str(tmp_path), "-o", str(tmp_path / "x.json"), "--deps", str(tmp_path)]
    )
    assert done.exit_code == 1
    assert "not a Python environment" in done.output


@pytest.mark.parametrize(
    ("name", "module", "is_package", "expected"),
    [
        ("a.b", "x.y", False, "a.b"),
        (".impl", "pkg", True, "pkg.impl"),
        (".impl", "pkg.mod", False, "pkg.impl"),
        ("..up", "pkg.sub.mod", False, "pkg.up"),
        (".", "pkg.mod", False, "pkg"),
        ("..x", "top", False, None),
    ],
)
def test_absolute_import(name, module, is_package, expected):
    from crypto_impact.dependencies import absolute_import

    assert absolute_import(name, module, is_package) == expected
