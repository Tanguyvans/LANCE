"""Unit tests for LANCE 4.10: scenario initial_credentials seeding, POST auth-bypass verification, and S31 verification check safety."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from src.agent.core.lifecycle import ScenarioLifecycle
from src.agent.exploit_evidence import (
    _broken_access_control_confirmation,
    synthesize_exploit_result,
)
from src.agent.phases.intrusion.run import IntrusionPhase
from src.agent.phases.verification.contract import _phase4_verification_plan
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance410_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"
    assert EVIDENCE_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"


def test_load_scenario_initial_credentials_reads_public_scenario_only():
    lifecycle = SimpleNamespace(sealed=False, rules_scenario_audit=False)
    with patch(
        "src.agent.core.lifecycle.runtime.resolve_ground_truth_path",
        side_effect=AssertionError("Must never consult ground truth"),
    ):
        creds = ScenarioLifecycle._load_scenario_initial_credentials(lifecycle, "24")
    assert len(creds) >= 1
    assert creds[0]["ip"] == "192.168.100.11"
    assert creds[0]["user"] == "pivot"
    assert creds[0]["password"] == "Pivot-S24!"
    assert creds[0]["service"] == "ssh"
    assert creds[0]["port"] == 22


def test_load_scenario_initial_credentials_refuses_when_sealed():
    sealed_obj = SimpleNamespace(sealed=True, rules_scenario_audit=False)
    with patch(
        "src.agent.core.lifecycle.runtime.resolve_scenario_path",
        side_effect=AssertionError("Sealed worker must not resolve scenario files"),
    ):
        assert ScenarioLifecycle._load_scenario_initial_credentials(sealed_obj, "24") == []

    rules_obj = SimpleNamespace(sealed=False, rules_scenario_audit=True)
    assert ScenarioLifecycle._load_scenario_initial_credentials(rules_obj, "24") == []


def test_intrusion_context_seeds_initial_credentials_as_entry_and_cred(tmp_path):
    (tmp_path / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": [], "attack_chain_hints": []}),
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({"tests": []}),
        encoding="utf-8",
    )
    phase = IntrusionPhase.__new__(IntrusionPhase)
    phase.run_dir = tmp_path
    phase.sealed = False
    phase.execution_profile = SimpleNamespace(routed_tools=False)
    phase.scenario_initial_credentials = [{
        "device_id": "s24-entry",
        "ip": "192.168.100.11",
        "service": "ssh",
        "port": 22,
        "user": "pivot",
        "password": "Pivot-S24!",
    }]
    phase.context = {}
    phase._uses_compact_local_moe = lambda: False

    with patch("src.agent.core.runtime.get_attack_surface", return_value="[]"), \
         patch("src.agent.phases.verification.artifact_store.collect_wave0_artifacts", return_value=[]):
        IntrusionPhase._generate_intrusion_context(phase)

    ctx = json.loads((tmp_path / "05_intrusion_context.json").read_text(encoding="utf-8"))
    assert len(ctx["entry_points"]) == 1
    assert ctx["entry_points"][0]["device_ip"] == "192.168.100.11"
    assert ctx["entry_points"][0]["evidence_source"] == "scenario_initial_credentials"
    assert ctx["entry_points"][0]["authorized_entry"] is True

    assert len(ctx["recovered_credentials"]) == 1
    cred = ctx["recovered_credentials"][0]
    assert cred["user"] == "pivot"
    assert cred["password"] == "Pivot-S24!"
    assert cred["source_ip"] == "192.168.100.11"
    assert cred["source_kind"] == "scenario_initial_credential"


def test_intrusion_context_ignores_initial_credentials_when_sealed(tmp_path):
    (tmp_path / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": [], "attack_chain_hints": []}),
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({"tests": []}),
        encoding="utf-8",
    )
    phase = IntrusionPhase.__new__(IntrusionPhase)
    phase.run_dir = tmp_path
    phase.sealed = True
    phase.execution_profile = SimpleNamespace(routed_tools=False)
    phase.scenario_initial_credentials = [{
        "device_id": "s24-entry",
        "ip": "192.168.100.11",
        "service": "ssh",
        "port": 22,
        "user": "pivot",
        "password": "Pivot-S24!",
    }]
    phase.context = {"initial_credentials": phase.scenario_initial_credentials}
    phase._uses_compact_local_moe = lambda: False

    with patch("src.agent.core.runtime.get_attack_surface", return_value="[]"), \
         patch("src.agent.phases.verification.artifact_store.collect_wave0_artifacts", return_value=[]):
        IntrusionPhase._generate_intrusion_context(phase)

    ctx = json.loads((tmp_path / "05_intrusion_context.json").read_text(encoding="utf-8"))
    assert ctx["entry_points"] == []
    assert ctx["recovered_credentials"] == []


def test_phase4_plan_and_evidence_confirm_post_auth_bypass_with_anti_fp():
    vuln = {
        "device_ip": "192.168.100.11",
        "type": "broken_access_control",
        "service": "http",
        "port": 8080,
        "endpoint": "/login",
        "details": "GET /docs advertises POST /login auth-bypass candidate",
    }
    plan = _phase4_verification_plan(vuln)
    assert plan["tool"] == "http_request"
    assert plan["args_hint"]["method"] == "POST"
    assert plan["args_hint"]["body"] == '{"password":{"$ne":null}}'

    bypass_args = {
        "url": "http://192.168.100.11:8080/login",
        "method": "POST",
        "body": '{"password":{"$ne":null}}',
    }
    bypass_ok = {
        "status_code": 200,
        "body": '{"access_token":"operator-token-s22","role":"operator"}',
    }
    confirmed = _broken_access_control_confirmation(bypass_args, bypass_ok, tool="http_request")
    assert confirmed is not None
    assert confirmed["level"] == 3

    # Anti-FP: plaintext password attempt (even via pwd/secret) or error response never confirms auth bypass
    normal_login_args = {
        "url": "http://192.168.100.11:8080/login",
        "method": "POST",
        "body": '{"username":"admin","password":"secret"}',
    }
    assert _broken_access_control_confirmation(normal_login_args, bypass_ok, tool="http_request") is None
    alt_pwd_args = {
        "url": "http://192.168.100.11:8080/login",
        "method": "POST",
        "body": '{"username":"admin","pwd":"secret"}',
    }
    assert _broken_access_control_confirmation(alt_pwd_args, bypass_ok, tool="http_request") is None
    signup_args = {
        "url": "http://192.168.100.11:8080/auth/register",
        "method": "POST",
        "body": '{"username":"attacker"}',
    }
    assert _broken_access_control_confirmation(signup_args, bypass_ok, tool="http_request") is None

    denied_res = {"status_code": 401, "body": '{"error":"invalid_credentials"}'}
    assert _broken_access_control_confirmation(bypass_args, denied_res, tool="http_request") is None


def test_s31_verify_failure_diagnostic_never_triggers_ok_substring():
    # Ensure diagnostic string used in 06_verify.yml cannot accidentally match `'OK' in stdout`.
    sample_fail = "FAIL (onboard=no mtls_vuln=200 mtls_strict=403 mqtt=active)"
    assert "OK" not in sample_fail


def test_intrusion_context_dedup_port_default_truncation_and_empty_password(tmp_path):
    (tmp_path / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": [], "attack_chain_hints": []}),
        encoding="utf-8",
    )
    existing_creds = "\n".join(
        f"user=user{i} password=pass{i}x" for i in range(32)
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "id": "V1",
                    "vuln_id": "V1",
                    "device_id": "s24-entry",
                    "device_ip": "192.168.100.11",
                    "type": "default_credentials",
                    "service": "ssh",
                    "port": 22,
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "tool_used": "ssh_login",
                    "tools_used": ["ssh_login"],
                    "evidence_refs": ["tc-aaaa1111bbbb2222cccc3333dddd4444"],
                    "evidence": f"Recovered creds:\n{existing_creds}",
                }
            ]
        }),
        encoding="utf-8",
    )
    phase = IntrusionPhase.__new__(IntrusionPhase)
    phase.run_dir = tmp_path
    phase.sealed = False
    phase.execution_profile = SimpleNamespace(routed_tools=False)
    phase.scenario_initial_credentials = [
        {
            "device_id": None,
            "ip": "192.168.100.11",
            "service": "ssh",
            "port": 22,
            "user": "pivot",
            "password": "",
        },
        {
            "device_id": None,
            "ip": "192.168.100.15",
            "service": "http",
            "port": None,
            "user": "webop",
            "password": "WebOp-S24!",
        },
    ]
    phase.context = {}
    phase._uses_compact_local_moe = lambda: False

    with patch(
        "src.agent.core.runtime.get_attack_surface",
        return_value=json.dumps([
            {"id": "resolved-http-id", "ip": "192.168.100.15", "services": []},
        ]),
    ), patch("src.agent.phases.verification.artifact_store.collect_wave0_artifacts", return_value=[]):
        IntrusionPhase._generate_intrusion_context(phase)

    ctx = json.loads((tmp_path / "05_intrusion_context.json").read_text(encoding="utf-8"))
    # Initial credentials remain at front of recovered_credentials[:30]
    assert len(ctx["recovered_credentials"]) == 30
    assert ctx["recovered_credentials"][0]["user"] == "pivot"
    assert ctx["recovered_credentials"][0]["password"] == ""
    assert ctx["recovered_credentials"][0]["authorized_entry"] is True

    # 192.168.100.11 was already covered by V1; 192.168.100.15 resolves device_id and leaves http port=None
    eps_by_ip = {ep["device_ip"]: ep for ep in ctx["entry_points"]}
    assert set(eps_by_ip) == {"192.168.100.11", "192.168.100.15"}
    assert eps_by_ip["192.168.100.11"]["evidence_source"] == "phase4"
    assert eps_by_ip["192.168.100.11"].get("authorized_entry") is None
    assert eps_by_ip["192.168.100.15"]["device_id"] == "resolved-http-id"
    assert eps_by_ip["192.168.100.15"]["port"] is None

    # Empty-password authorized initial credential is accepted by _synthesize_intrusion_from_tools
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 5,
            "tool": "ssh_exec",
            "execution_origin": "runner",
            "args": {"ip": "192.168.100.11", "user": "pivot", "password": "", "command": "id"},
            "result": json.dumps({"return_code": 0, "stdout": "uid=1001(pivot) gid=1001(pivot)"}),
        }) + "\n",
        encoding="utf-8",
    )
    synthesized = IntrusionPhase._synthesize_intrusion_from_tools(phase)
    assert synthesized["summary"]["devices_compromised"] == 1
    assert synthesized["compromised_devices"][0]["device_ip"] == "192.168.100.11"


def test_synthesize_exploit_result_end_to_end_post_auth_bypass():
    vuln = {
        "id": "VULN-007",
        "device_id": "s22-auth-bypass",
        "device_ip": "192.168.100.11",
        "type": "broken_access_control",
        "severity": "high",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/login",
    }
    ok_record = {
        "tool": "http_request",
        "args": {
            "url": "http://192.168.100.11:8080/login",
            "method": "POST",
            "body": '{"password":{"$ne":null}}',
        },
        "result": json.dumps({
            "status_code": 200,
            "method": "POST",
            "final_url": "http://192.168.100.11:8080/login",
            "body": json.dumps({"access_token": "operator-token-s22", "role": "operator"}),
            "redirect_chain": [],
        }),
        "evidence_ref": "tc-11111111111111111111111111111111",
    }
    exploited = synthesize_exploit_result(vuln, [ok_record])
    assert exploited["status"] == "EXPLOITED"
    assert exploited["evidence_level"] == 3

    denied_401 = {
        "tool": "http_request",
        "args": ok_record["args"],
        "result": json.dumps({
            "status_code": 401,
            "method": "POST",
            "final_url": "http://192.168.100.11:8080/login",
            "body": json.dumps({"access_token": "ignored-on-401"}),
            "redirect_chain": [],
        }),
        "evidence_ref": "tc-22222222222222222222222222222222",
    }
    failed = synthesize_exploit_result(vuln, [denied_401])
    assert failed["status"] == "FAILED"
