from __future__ import annotations

from pathlib import Path

import pytest

from crypto_impact.taxonomy import Taxonomy, default_taxonomy

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture(scope="session")
def tax() -> Taxonomy:
    return default_taxonomy()
