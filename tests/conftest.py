from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_REPO = ROOT / "examples" / "demo-app"
EXAMPLE_SARIF = ROOT / "examples" / "semgrep.sarif"


@pytest.fixture
def example_repo() -> Path:
    return EXAMPLE_REPO


@pytest.fixture
def example_sarif() -> Path:
    return EXAMPLE_SARIF
