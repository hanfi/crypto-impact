from __future__ import annotations

import copy
import json

from conftest import FIXTURES, ROOT

from crypto_impact import envelope

SAMPLE = FIXTURES / "envelope" / "sample.json"


def sample() -> dict:
    return json.loads(SAMPLE.read_text())


def test_sample_envelope_is_valid():
    env, issues = envelope.load_envelope(SAMPLE)
    assert issues == []
    assert env.scope.id == "payments"
    assert env.sources[0].not_inspected == ["Rust sources (no scanner support)"]
    assert env.redactions.snippets_removed is True


def test_embedded_cbom_is_validated():
    data = sample()
    data["cbom"]["components"][0]["cryptoProperties"]["assetType"] = "spaceship"
    env, issues = envelope.validate_envelope(data)
    assert env is not None
    assert issues and issues[0].path.startswith("cbom/components/0")


def test_key_material_is_refused():
    data = sample()
    data["cbom"]["components"].append(
        {
            "type": "cryptographic-asset",
            "bom-ref": "leaked-key",
            "name": "RSA-2048",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "private-key",
                    "value": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...",
                },
            },
        }
    )
    _, issues = envelope.validate_envelope(data)
    assert [i.message for i in issues] == ["key material must not be sent; remove the value"]
    assert issues[0].path.endswith("relatedCryptoMaterialProperties/value")


def test_envelope_errors():
    data = sample()
    bad = copy.deepcopy(data)
    bad["created_at"] = "2026-12-05T10:15:00"  # no timezone
    bad["scope"]["id"] = "Payments Team"
    bad["sources"] = []
    bad["unexpected"] = True
    env, issues = envelope.validate_envelope(bad)
    assert env is None
    paths = {i.path for i in issues}
    assert {"created_at", "scope.id", "sources", "unexpected"} <= paths


def test_committed_json_schema_is_up_to_date():
    """Regenerate with:
    uv run crypto-impact schema envelope > schemas/scan-envelope-v0.schema.json
    """
    committed = json.loads((ROOT / "schemas" / "scan-envelope-v0.schema.json").read_text())
    assert committed == envelope.json_schema()
