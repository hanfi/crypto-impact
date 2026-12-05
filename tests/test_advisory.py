from __future__ import annotations

import json

import pytest
import yaml
from conftest import FIXTURES, ROOT

from crypto_impact import advisory

ADVISORIES = FIXTURES / "advisories"


def test_builtin_scenarios_are_valid():
    scenarios = advisory.builtin_scenarios()
    ids = [s.id for s in scenarios]
    assert ids == [
        "SCN-CLASSICAL-PK-BREAK",
        "SCN-ECDLP-BREAK",
        "SCN-SHA1-DEPRECATED",
        "SCN-STRUCTURED-LATTICE-WEAKENED",
    ]
    assert len(set(ids)) == len(ids)


def test_builtin_classical_scenario_content():
    (classical,) = [s for s in advisory.builtin_scenarios() if s.id == "SCN-CLASSICAL-PK-BREAK"]
    assert {m.family for m in classical.affects} == {"IFP", "DLP-FF", "ECDLP"}
    assert classical.impact.confidentiality == "retroactive"
    assert classical.hybrid_policy == "all-components"


@pytest.mark.parametrize("name", ["valid-implementation.yaml", "valid-rsa-below-3072.yaml"])
def test_valid_examples(name):
    adv = advisory.load_advisory(ADVISORIES / name)
    assert adv.schema_version == 0


def test_key_size_range():
    adv = advisory.load_advisory(ADVISORIES / "valid-rsa-below-3072.yaml")
    (matcher,) = adv.affects
    assert matcher.algorithm_family == "RSA"
    assert matcher.key_size.lt == 3072


CASES = yaml.safe_load((ADVISORIES / "invalid-cases.yaml").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["advisory"]["id"] for c in CASES])
def test_invalid_advisories_are_rejected(case):
    with pytest.raises(advisory.AdvisoryError) as err:
        advisory.parse_advisory(case["advisory"], source="case")
    assert case["error"] in str(err.value)


def test_unreadable_yaml(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: [unclosed")
    with pytest.raises(advisory.AdvisoryError, match="cannot read YAML"):
        advisory.load_advisory(bad)


def test_committed_json_schema_is_up_to_date():
    """Regenerate with: uv run crypto-impact schema advisory > schemas/advisory-v0.schema.json"""
    committed = json.loads((ROOT / "schemas" / "advisory-v0.schema.json").read_text())
    assert committed == advisory.json_schema()


def test_json_schema_lists_family_codes():
    schema = advisory.json_schema()
    family = schema["$defs"]["Matcher"]["properties"]["family"]
    enum = next(v["enum"] for v in family["anyOf"] if "enum" in v)
    assert "LAT-STRUCT" in enum
