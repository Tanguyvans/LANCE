"""API & pipeline wiring tests for cai_baseline and pentestgpt_baseline."""
from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from src.agent.audit_experiment import validate_configuration
from src.api.routes.pipeline import StartRequest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "deploy" / "baselines" / "install_external_agents.sh"


def test_start_request_accepts_cai_and_pentestgpt_with_netmon_mode():
    req_shadow = StartRequest(
        runner_kind="cai_baseline",
        scenario_id="44",
        provider="openrouter",
        model="thinkingmachines/inkling-2-mini",
        netmon_mode="shadow",
    )
    assert req_shadow.runner_kind == "cai_baseline"
    assert req_shadow.netmon_mode == "shadow"
    assert req_shadow.execution_profile == "full"

    req_enforced = StartRequest(
        runner_kind="pentestgpt_baseline",
        scenario_id="40",
        provider="ollama-umons",
        model="inkling-2-mini:latest",
        netmon_mode="enforced",
    )
    assert req_enforced.runner_kind == "pentestgpt_baseline"
    assert req_enforced.netmon_mode == "enforced"

    with pytest.raises(ValueError, match="hybrid_routing"):
        StartRequest(
            runner_kind="cai_baseline",
            scenario_id="40",
            provider="openrouter",
            model="thinkingmachines/inkling-2-mini",
            hybrid_routing=True,
        )


def test_audit_experiment_accepts_external_baseline_policies():
    for policy in ("cai_baseline", "pentestgpt_baseline"):
        assert (
            validate_configuration(
                decision_policy=policy,
                experiment_scope=None,
                inventory=None,
                execution_profile="full",
                phases=[2, 3, 4],
                max_tool_calls=150,
                max_duration_s=1800,
                max_cost_usd=1.0,
            )
            is None
        )


def test_external_agents_installer_bash_syntax():
    assert INSTALLER.is_file()
    res = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"bash -n failed: {res.stderr}"
