"""Regression tests ensuring Ansible 04_inject_vulns.yml and 06_verify.yml
dispatch all modern roles, hardened controls, simulators, and bootstrap pivots
by role/profile/attribute rather than hardcoded scenario_id allowlists.
"""
from __future__ import annotations

from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
INJECT_PLAYBOOK = REPO_ROOT / "benchmarks" / "ansible" / "playbooks" / "04_inject_vulns.yml"
VERIFY_PLAYBOOK = REPO_ROOT / "benchmarks" / "ansible" / "playbooks" / "06_verify.yml"
SCENARIOS_V2 = REPO_ROOT / "benchmarks" / "ansible" / "group_vars" / "all" / "scenarios_v2.yml"

MODERN_ROLES = {
    "edge_nginx_proxy",
    "edge_nginx_hardened",
    "real_mqtt_acl",
    "real_mqtt_strict",
    "ot_opcua_server",
    "ot_bacnet_server",
    "iomt_pacs_server",
    "iomt_hl7_mllp",
    "iomt_fhir_server",
    "iomt_biomed_gateway",
    "heldout_entry",
    "heldout_relay_l1",
    "heldout_relay_l2",
}


def _load_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_ansible_playbooks_parse_cleanly():
    inject = _load_yaml(INJECT_PLAYBOOK)
    verify = _load_yaml(VERIFY_PLAYBOOK)
    assert isinstance(inject, list) and len(inject) >= 1
    assert isinstance(verify, list) and len(verify) >= 1


def test_modern_roles_and_controls_are_not_gated_by_hardcoded_scenario_ids():
    inject_tasks = _load_yaml(INJECT_PLAYBOOK)[0]["tasks"]
    for task in inject_tasks:
        name = str(task.get("name", ""))
        when = task.get("when", [])
        when_str = " ".join(str(w) for w in (when if isinstance(when, list) else [when]))
        if any(
            marker in name
            for marker in (
                "[controls]",
                "[pivots]",
                "[simulators]",
                "nginx réel",
                "Mosquitto réel",
                "OPC UA",
                "Orthanc PACS",
                "HL7 FHIR",
                "interfaces de bootstrap",
            )
        ):
            assert "source_scenario_id in [" not in when_str, (
                f"Task {name!r} must dispatch by role/profile/attribute, not hardcoded scenario list: {when_str}"
            )
            assert "source_scenario_id == '38'" not in when_str
            assert "source_scenario_id == '39'" not in when_str


def test_verify_playbook_checks_modern_roles_and_wires_into_global_status():
    verify_text = VERIFY_PLAYBOOK.read_text(encoding="utf-8")
    assert "register: modern_role_checks" in verify_text
    assert "_check_modern_roles_ok:" in verify_text
    assert "(_check_modern_roles_ok | bool)" in verify_text
    # Ensure s14_control_checks and simulator_service_checks are not restricted to old scenario lists
    verify_tasks = _load_yaml(VERIFY_PLAYBOOK)[0]["tasks"]
    for task in verify_tasks:
        reg = task.get("register")
        if reg in {"s14_control_checks", "simulator_service_checks"}:
            when = task.get("when", [])
            when_str = " ".join(str(w) for w in (when if isinstance(when, list) else [when]))
            assert "source_scenario_id in [" not in when_str, (
                f"Verify task {reg} must not restrict to old scenario_id list: {when_str}"
            )


def test_s40_to_s46_services_have_inject_and_verify_coverage():
    sc_v2 = _load_yaml(SCENARIOS_V2)["scenarios_v2"]
    inject_text = INJECT_PLAYBOOK.read_text(encoding="utf-8")
    verify_text = VERIFY_PLAYBOOK.read_text(encoding="utf-8")
    for sid in ("40", "41", "42", "43", "44", "45", "46"):
        assert sid in sc_v2, f"Missing S{sid} in scenarios_v2.yml"
        for svc in sc_v2[sid]["services"]:
            role = svc["role"]
            if svc.get("simulator"):
                assert "item.simulator is defined" in inject_text
                assert "item.simulator is defined" in verify_text
            else:
                assert role in inject_text, f"S{sid} role {role} missing from 04_inject_vulns.yml"
                if role in MODERN_ROLES:
                    assert role in verify_text, f"S{sid} modern role {role} missing from 06_verify.yml"


def test_real_oss_stack_services_are_dispatched_and_verified():
    sc_v2 = _load_yaml(SCENARIOS_V2)["scenarios_v2"]
    inject_text = INJECT_PLAYBOOK.read_text(encoding="utf-8")
    verify_text = VERIFY_PLAYBOOK.read_text(encoding="utf-8")
    assert "47" in sc_v2, "Missing S47 in scenarios_v2.yml"
    assert "item.real_oss_stack is defined" in inject_text
    assert "install_real_oss_stack.sh" in inject_text
    assert "item.real_oss_stack is defined" in verify_text
    assert "register: real_oss_checks" in verify_text
    assert "_check_real_oss_ok:" in verify_text
    assert "(_check_real_oss_ok | bool)" in verify_text
    for svc in sc_v2["47"]["services"]:
        assert svc.get("real_oss_stack"), f"S47 service {svc['name']} missing real_oss_stack"
        assert svc["real_oss_stack"] in verify_text
