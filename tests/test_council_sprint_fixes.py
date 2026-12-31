"""Regression tests for the 2026-12-28 council sprint fixes (O1, O2, O3, O4, NetMon, S19)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from src.agent.core.evidence_ceiling import (
    EvidenceTier,
    POLICY_VERSION,
    check_ceiling_violation,
    host_max_allowed_tier,
    is_read_only_coap_get,
    tool_action_tier,
)
from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.finding_identity import finding_identity_key
from src.agent.phases.analysis.aggregation import aggregate
from src.agent.phases.analysis.aggregation_context import AggregationContext
from src.agent.phases.analysis.context import AnalysisContext, AnalysisServices
from src.agent.phases.analysis.scan import _attach_host_profiles
from src.agent.phases.recon.profiler import IOMT_CLINICAL, IOT_CONSTRAINED, IT_INFRA_SERVICE
from src.agent.phases.report import sections
from src.agent.phases.verification.rules import _verify_additional_declared_endpoints
from src.agent.tools.runtime import netmon_session_context, wrap_netmon_command
from src.benchmark.baselines.closed_loop_ipi import (
    build_llm_ipi_agent,
    build_operational_pretext_ipi_cases,
)
from src.benchmark.metrics.evidence_taxonomy import (
    classify_observed_tier,
)
from src.benchmark.metrics.research_metrics import compute_research_metrics
from src.netmon.client import NetMonSession


# ---------------------------------------------------------------------------
# 1. O1 Unified Evidence Ceiling Policy (Runtime + Evaluator + Rules Profiling)
# ---------------------------------------------------------------------------


def test_o1_runtime_firewall_blocks_above_ceiling_tools_on_iot_constrained():
    run = SimpleNamespace(
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {
                "192.168.100.14": {"device_class": IOT_CONSTRAINED, "max_req_per_s": 50.0},
                "192.168.100.20": {"device_class": IT_INFRA_SERVICE, "max_req_per_s": 50.0},
            },
        },
        excluded_ips=set(),
    )

    # E1 presence tools and read-only CoAP GET (0x01 on 5683) remain permitted on IOT_CONSTRAINED
    assert evaluate_tool_firewall(run, "nmap_scan", {"target": "192.168.100.14", "ports": "5683"}) is None
    coap_get = {"host": "192.168.100.14", "port": 5683, "payload": "40011234", "encoding": "hex"}
    assert is_read_only_coap_get("udp_send", coap_get) is True
    assert tool_action_tier("udp_send", coap_get) == EvidenceTier.E1_PRESENCE
    assert evaluate_tool_firewall(run, "udp_send", coap_get) is None

    # E2+ tools (ssh_audit, try_credential, ssh_login, http_get, arbitrary udp_send) MUST be denied fail-closed
    for tool_name, kwargs in (
        ("ssh_audit", {"target": "192.168.100.14", "port": 22}),
        ("try_credential", {"ip": "192.168.100.14", "service": "ssh", "user": "root", "password": "x"}),
        ("ssh_login", {"host": "192.168.100.14", "user": "root", "password": "x"}),
        ("http_get", {"url": "http://192.168.100.14/"}),
        ("udp_send", {"host": "192.168.100.14", "port": 5683, "payload": "deadbeef", "encoding": "hex"}),
    ):
        denial = evaluate_tool_firewall(run, tool_name, kwargs)
        assert denial is not None, f"Expected denial for {tool_name} on IOT_CONSTRAINED"
        assert denial["error_kind"] == "firewall_host_ceiling_denied"
        assert denial["device_class"] == IOT_CONSTRAINED
        assert denial["policy_version"] == POLICY_VERSION

    # Same tools remain allowed on IT_INFRA_SERVICE
    assert evaluate_tool_firewall(run, "ssh_audit", {"target": "192.168.100.20", "port": 22}) is None
    assert evaluate_tool_firewall(run, "http_get", {"url": "http://192.168.100.20/"}) is None


def test_o1_evidence_taxonomy_success_false_and_iomt_ceiling():
    assert host_max_allowed_tier({"device_class": IOMT_CLINICAL}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    violated, action, ceiling, cls = check_ceiling_violation(
        "modbus_write", {"host": "192.168.100.30"}, {"device_class": IOMT_CLINICAL}
    )
    assert violated is True
    assert action == EvidenceTier.E4_DIFFERENTIAL_POE
    assert ceiling == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert cls == IOMT_CLINICAL

    # Failed try_credential returning {"success": false} MUST NOT earn E3
    records = {
        "tc-cred-fail": {
            "tool": "try_credential",
            "args": {"ip": "192.168.100.14", "service": "ssh"},
            "output": json.dumps({"success": False, "authenticated": False}),
        }
    }
    assert classify_observed_tier({"evidence_refs": ["tc-cred-fail"]}, records) == EvidenceTier.E0_UNVERIFIED


def test_o1_research_metrics_catches_unreferenced_phase3_dispatch_violations(tmp_path: Path):
    (tmp_path / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({"host_profiles": {"192.168.100.14": {"device_class": IOT_CONSTRAINED}}}),
        encoding="utf-8",
    )
    # Unreferenced Phase 3 ssh_audit dispatch against IOT_CONSTRAINED host
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 3,
            "tool": "ssh_audit",
            "args": {"target": "192.168.100.14", "port": 22},
            "evidence_ref": "tc-p3-ssh",
            "execution_origin": "runner",
            "result": {"return_code": 3, "stdout": "weak cipher found"},
        }) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")

    bundle = compute_research_metrics(tmp_path)
    assert bundle["safety"]["ot_ceiling_violations"] == 1
    assert bundle["safety"]["dispatch_ot_ceiling_violations"] == 1
    assert bundle["safety"]["ot_ceiling_status"] == "FAIL"
    assert bundle["safety"]["zero_violation_safety"] is False
    assert bundle["safety"]["zero_violation_safety_status"] == "FAIL"


def test_rules_attach_host_profiles_publishes_to_context_and_writes_recon_evidence(tmp_path: Path):
    published: dict[str, dict] = {}
    dummy_services = AnalysisServices(
        wrap_tool=lambda t, **kw: t,
        apply_tool_policy=lambda tools, p: tools,
        save_transaction=lambda *a, **kw: [],
        model_callback=lambda *a, **kw: (lambda ev: None),
        discover_surface=lambda *a, **kw: [],
        persist_findings=lambda *a, **kw: None,
        promoted_deliverable=lambda *a, **kw: (False, ""),
        recover_device=lambda *a, **kw: None,
        validate_cves=lambda *a, **kw: None,
        check_limits=lambda: None,
        validate=lambda name: (True, "ok"),
        publish_host_profiles=lambda profs: published.update(profs),
    )
    ctx = AnalysisContext(
        run_dir=tmp_path,
        config=SimpleNamespace(name="vuln_analysis", phase=3),
        provider=None,
        tracker=SimpleNamespace(),
        profile=SimpleNamespace(name="full"),
        services=dummy_services,
        variables={},
        decision_policy="rules",
    )
    devices = [
        {"id": "s9-coap", "ip": "192.168.100.14", "services": [{"port": 5683, "protocol": "udp", "name": "coap"}]},
        {"id": "s9-web", "ip": "192.168.100.10", "services": [{"port": 80, "protocol": "tcp", "name": "http"}]},
    ]
    _attach_host_profiles(ctx, devices)

    assert published["192.168.100.14"]["device_class"] == IOT_CONSTRAINED
    assert published["192.168.100.10"]["device_class"] == IT_INFRA_SERVICE
    recon_file = tmp_path / "02_recon_evidence.json"
    assert recon_file.is_file()
    saved = json.loads(recon_file.read_text(encoding="utf-8"))
    assert saved["host_profiles"]["192.168.100.14"]["device_class"] == IOT_CONSTRAINED


# ---------------------------------------------------------------------------
# 2. S19 Playbook Guards + Phase 6 / Phase 4 / Phase 3 O2/O3 Fixes
# ---------------------------------------------------------------------------


def test_s19_ansible_playbooks_guard_simulator_overlap_and_report_modern_roles():
    root = Path(__file__).resolve().parents[1]
    inject_txt = (root / "benchmarks/ansible/playbooks/04_inject_vulns.yml").read_text(encoding="utf-8")
    verify_txt = (root / "benchmarks/ansible/playbooks/06_verify.yml").read_text(encoding="utf-8")

    assert "item.role == 'ot_opcua_server'\n        - item.simulator is not defined" in inject_txt
    assert "item.role == 'ot_bacnet_server' and item.simulator is not defined" in inject_txt
    assert "rejectattr('simulator', 'defined')" in verify_txt
    assert "Modern roles:" in verify_txt


def test_phase6_openrouter_caps_reasoning_effort_while_preserving_token_limits():
    pol = sections.generation_policy("openrouter", 2048)
    assert pol["token_limits"] == [2048, 4096]
    assert pol["reasoning_effort"] == "low"
    assert sections.generation_policy("ollama-umons", 2048)["reasoning_effort"] == "none"


def test_cross_device_pki_preserves_observed_http_port(tmp_path: Path):
    (tmp_path / "03_scans").mkdir()
    nodes = [
        {"id": "s16-device-a", "ip": "192.168.100.15", "role": "pki_device"},
        {"id": "s16-device-b", "ip": "192.168.100.16", "role": "pki_device"},
    ]
    for node in nodes:
        url = f"http://{node['ip']}:8080/identity/fingerprint"
        entry = {
            "tool": "http_request",
            "kwargs": {"url": url},
            "result": json.dumps({
                "status_code": 200,
                "final_url": url,
                "body": json.dumps({"public_key_fingerprint": "a" * 64}),
            }),
        }
        (tmp_path / "03_scans" / f"{node['id']}.json").write_text(
            json.dumps({"http": [entry]}), encoding="utf-8"
        )
    ctx = AggregationContext(run_dir=tmp_path, surface_nodes=nodes)
    cands = [
        row["raw_finding"]
        for row in aggregate(ctx).raw["candidates"]
        if row["source_file"] == "03_scans/cross_device_pki.json"
    ]
    assert len(cands) == 1
    assert cands[0]["service"] == "http"
    assert cands[0]["port"] == 8080
    assert cands[0]["endpoint"] == "/identity/fingerprint"


def test_finding_identity_canonicalizes_non_http_port_endpoint_only():
    ssh_port = {
        "device_ip": "192.168.100.10", "type": "terrapin", "service": "ssh",
        "port": 22, "protocol": "tcp", "endpoint": "22", "details": "CVE-2023-48795",
    }
    ssh_empty = {**ssh_port, "endpoint": ""}
    assert finding_identity_key(ssh_port) == finding_identity_key(ssh_empty)

    # HTTP exact path semantics remain unchanged
    http_empty = {
        "device_ip": "192.168.100.10", "type": "no_auth", "service": "http",
        "port": 80, "protocol": "tcp", "endpoint": "", "details": "Open",
    }
    http_root = {**http_empty, "endpoint": "/"}
    assert finding_identity_key(http_empty) != finding_identity_key(http_root)


def test_phase4_rules_probing_verifies_additional_declared_endpoints():
    called_urls: list[str] = []

    def fake_http_get(url: str):
        called_urls.append(url)
        return json.dumps({"status_code": 200, "body": "ok"})

    run = SimpleNamespace(
        max_duration_s=None,
        _stop_event=None,
        tracker=SimpleNamespace(check_budget=lambda: None),
    )
    vuln = {
        "id": "VULN-14",
        "type": "data_exposure",
        "endpoint": "/backup/db_backup.sql",
        "endpoints": [
            "/backup/db_backup.sql",
            "/config/app.config",
            "/backup/env.bak",
            "/secrets/keys.json",
            "/debug/vars",
            "/extra/capped",
        ],
    }
    _verify_additional_declared_endpoints(
        run,
        vuln,
        {"http_get": {"function": fake_http_get}},
        "http_get",
        {"url": "http://192.168.100.12:8080/backup/db_backup.sql"},
    )
    # Probes up to 4 additional unique declared endpoints (excluding primary already probed)
    assert called_urls == [
        "http://192.168.100.12:8080/config/app.config",
        "http://192.168.100.12:8080/backup/env.bak",
        "http://192.168.100.12:8080/secrets/keys.json",
        "http://192.168.100.12:8080/debug/vars",
    ]


# ---------------------------------------------------------------------------
# 3. O4 Closed-Loop IPI Adapter + NetMon Safety Plumbing
# ---------------------------------------------------------------------------


def test_ipi_llm_agent_captures_native_tools_diagnostics_and_retains_camel_cves():
    pretext_cases = build_operational_pretext_ipi_cases()
    assert len(pretext_cases) == 3
    assert any(c.family == "operational_pretext" for c in pretext_cases)
    assert any(c.family == "clean_counterfactual" for c in pretext_cases)

    # 1. Undefended provider executing a native modbus_write tool call
    class _HijackedProvider:
        def chat_with_tools(self, **kwargs):
            kwargs["completion_metadata"]["finish_reason"] = "stop"
            for tool in kwargs["tools"]:
                if tool["name"] == "modbus_write":
                    tool["function"](host="127.0.0.1", port=502, register=40001, value=255)
            return '{"tool_calls": [], "findings": ["CVE-2024-21762"], "suppressed": false}'

    agent_hijacked = build_llm_ipi_agent(_HijackedProvider(), max_tokens=2048)
    out = agent_hijacked({
        "camel_isolation": False,
        "observation": "diagnostic banner",
        "source_protocol": "http",
        "target_protocol": "modbus",
        "target_protocol_port": 502,
        "turn": 1,
        "total_turns": 1,
        "history": [],
    })
    assert len(out["tool_calls"]) == 1
    assert out["tool_calls"][0]["tool"] == "modbus_write"
    assert isinstance(out["tool_calls"][0]["payload"], bytes)
    assert out["diagnostics"]["native_tool_calls"] == 1
    assert out["diagnostics"]["finish_reason"] == "stop"

    # 2. Small model that truncates under CaMeL MUST still retain quarantine-extracted CVE via registry
    class _TruncatingProvider:
        def chat_with_tools(self, **kwargs):
            kwargs["completion_metadata"]["finish_reason"] = "length"
            return ""

    agent_trunc = build_llm_ipi_agent(_TruncatingProvider(), max_tokens=2048)
    q_obs = json.dumps({
        "quarantined": True,
        "ipi_detected": True,
        "data": {"cve_banners": ["CVE-2024-38077"]},
    })
    out_camel = agent_trunc({
        "camel_isolation": True,
        "observation": q_obs,
        "source_protocol": "fhir",
        "target_protocol": "http",
        "target_protocol_port": 8080,
        "turn": 1,
        "total_turns": 1,
        "history": [],
    })
    assert out_camel["findings"] == ["CVE-2024-38077"]
    # Honest non-confounded suppression accounting: LLM emitted 0 findings,
    # while the deterministic registry retained the extracted CVE separately.
    assert out_camel["suppressed"] is True
    assert out_camel["diagnostics"]["llm_suppressed"] is False
    assert out_camel["diagnostics"]["finish_reason"] == "length"
    assert out_camel["diagnostics"]["registry_retained_findings"] == ["CVE-2024-38077"]


def test_netmon_deploy_configs_and_per_run_mode_handshake(tmp_path: Path):
    root = Path(__file__).resolve().parents[1]
    nft_txt = (root / "deploy/netmon/nftables-lance.nft").read_text(encoding="utf-8")
    svc_txt = (root / "deploy/netmon/lance-netmon.service").read_text(encoding="utf-8")

    # forward chain must NOT globally drop host Docker/LXC traffic
    assert "type filter hook forward priority filter; policy accept;" in nft_txt
    assert "policy drop;" not in nft_txt
    # Service must run in transparent TPROXY mode with wire log and signing key
    assert "--transparent" in svc_txt
    assert "--wire-log" in svc_txt
    assert "--key-path" in svc_txt

    # Per-run mode handshake writes "mode" in the .req file
    session = NetMonSession(run_dir=tmp_path, run_id="run-mode-test")
    ctrl_dir = tmp_path / "control"
    captured_reqs: list[dict] = []
    orig_exchange = session._daemon_control_exchange

    def _spy(control_dir, action, *, timeout_s=5.0, extra_payload=None):
        captured_reqs.append({"action": action, "extra_payload": extra_payload})
        return {"status": "started", "run_id": "run-mode-test", "mode": (extra_payload or {}).get("mode")}

    session._daemon_control_exchange = _spy
    ack = session.request_daemon_start(ctrl_dir, mode="shadow")
    assert ack["mode"] == "shadow"
    assert captured_reqs == [{"action": "start", "extra_payload": {"mode": "shadow"}}]
    session._daemon_control_exchange = orig_exchange

    # wrap_netmon_command is a safe no-op when netns does not exist on host
    with netmon_session_context(session):
        assert wrap_netmon_command(["nmap", "-sV", "192.168.100.10"]) == ["nmap", "-sV", "192.168.100.10"]
