"""Unit tests for O3 Pack 4: bounded nmap/modbus_scan version intensity & script
timeout, and single-SSH Proxmox VMID inventory in pre-deploy teardown."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.agent.core.lifecycle import ScenarioLifecycle
from src.agent.tools.tool_loader import DEFINITIONS_DIR, load_tool_yaml


def test_nmap_and_modbus_scan_use_bounded_version_intensity():
    nmap_cfg = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
    assert "--version-intensity" in nmap_cfg["args"]
    idx = nmap_cfg["args"].index("--version-intensity")
    assert nmap_cfg["args"][idx + 1] == "2"
    assert "--script-timeout" in nmap_cfg["args"]

    modbus_cfg = load_tool_yaml(DEFINITIONS_DIR / "modbus_scan.yaml")
    assert "--version-intensity" in modbus_cfg["args"]
    assert "-T4" in modbus_cfg["args"]


def test_teardown_all_running_scenarios_uses_single_ssh_call():
    calls = []
    torn_down = []

    class _DummyLifecycle(ScenarioLifecycle):
        def __init__(self):
            self.scenario_id = 31

        def _run_teardown(self, stream_callback=None):
            torn_down.append(self.scenario_id)
            return True

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(
            returncode=0,
            stdout=(
                "      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID\n"
                "       650 s30-router           running    512        1.00         1234\n"
                "---PCT---\n"
                "VMID       Status     Lock         Name\n"
                "651        running                 s30-decoy-web\n"
            ),
            stderr="",
        )

    with patch("src.agent.core.lifecycle.subprocess.run", side_effect=fake_run):
        obj = _DummyLifecycle()
        obj._teardown_all_running_scenarios()

    # Exactly ONE SSH call regardless of how many scenarios exist in the catalog!
    assert len(calls) == 1
    assert "qm list" in calls[0][-1] and "pct list" in calls[0][-1]
    # Only the running non-target scenario (S30 -> base 650) was torn down
    assert torn_down == [30]
