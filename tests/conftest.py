import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own ~/.agentguard so ledger totals never leak between tests."""
    home = tmp_path / "agentguard-home"
    monkeypatch.setenv("AGENTGUARD_HOME", str(home))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("AGENTGUARD_SESSION_ID", raising=False)
    return home


@pytest.fixture
def engine():
    from agentguard import GuardEngine

    return GuardEngine()


@pytest.fixture
def ledger():
    from agentguard.ledger import AuditLedger

    return AuditLedger()
