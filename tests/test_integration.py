"""Run the GitHub Action integration contract as part of the normal developer suite.

The same scenarios are executed by .github/workflows/integration.yml against the composite Action.
Keeping them here means a local `pytest` notices a broken scenario before it reaches a pull request.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SPEC = importlib.util.spec_from_file_location("integration_scenarios", ROOT / "integration" / "run_scenarios.py")
scenarios = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scenarios
SPEC.loader.exec_module(scenarios)


@pytest.mark.parametrize("name", sorted(scenarios.SCENARIOS))
def test_action_integration_scenario(name):
    assert scenarios.main(["--scenario", name]) == 0
