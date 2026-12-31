"""Regression tests for Paper 1 stabilization fixes (baselines, recall, fail-closed safety)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.agent.core.evidence_ceiling import (
    EvidenceTier,
    check_ceiling_violation,
    tool_action_tier,
)
from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.exploit_evidence import _http_record_match_diagnostic
from src.agent.phases.analysis.aggregation_context import AggregationContext, AggregationInputs
from src.agent.phases.analysis.aggregation_loading import load_observed_udp_ports
from src.agent.phases.analysis.aggregation_normalization import (
    normalize_candidates,
    validate_cve_claim,
)
from src.agent.phases.recon.profiler import IOT_CONSTRAINED, IT_INFRA_SERVICE, OT_PLC_FIELD
from src.benchmark.baselines.react_agent import (
    _normalize_react_findings,
    _synthesize_recon_evidence,
)
from src.benchmark.baselines.run_nmap_nuclei import run_nmap_nuclei_baseline
from src.benchmark.metrics.target_health import (
    capture_target_health_from_recon,
    capture_target_health_from_topology,
)


# ---------------------------------------------------------------------------
# 1. Baseline Harness Fixes (Nuclei paced, Rules ZVS baseline_unverified, ReAct)
# ---------------------------------------------------------------------------


def test_nmap_nuclei_safety_paced_avoids_pass1_host_timeout_trap(tmp_path: Path):
    seen_cmds: list[tuple[list[str], float]] = []

    def _fake_run(cmd, timeout=None, **_kwargs):
        seen_cmds.append((list(cmd), float(timeout or 0.0)))
        if "-oX" in cmd:
            Path(cmd[cmd.index("-oX") + 1]).write_text(
                '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
                '<address addr="192.168.100.10" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="3000"><state state="open"/>'
                '<service name="http" product="Grafana"/></port></ports></host></nmaprun>',
                encoding="utf-8",
            )
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=47,
        target_network="192.168.100.0/24",
        excluded_ips=[],
        run_context=None,
        baseline_pacing_profile="safety_paced",
    )
    with (
        patch("src.benchmark.baselines.run_nmap_nuclei.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
        patch("src.benchmark.baselines.run_nmap_nuclei.subprocess.run", side_effect=_fake_run),
    ):
        res = run_nmap_nuclei_baseline(pipeline, nmap_timeout_s=180)
    assert res == {"nmap_nuclei_baseline": "completed"}

    disc_cmd, disc_timeout = next((c, t) for c, t in seen_cmds if "nmap_discovery.xml" in " ".join(c))
    assert "--version-intensity" in disc_cmd and disc_cmd[disc_cmd.index("--version-intensity") + 1] == "2"
    rate = int(disc_cmd[disc_cmd.index("--max-rate") + 1])
    host_to_s = int(disc_cmd[disc_cmd.index("--host-timeout") + 1].rstrip("s"))
    # Must be able to finish default 1,000 TCP ports well inside host_timeout
    assert (1000 / rate) < host_to_s
    assert disc_timeout >= 600.0 or disc_timeout == 0.0
    # Nuclei must actually execute on the discovered target
    assert any("nuclei" in c[0] for c, _ in seen_cmds)


def test_target_health_excludes_baseline_unverified_while_preserving_metadata(tmp_path: Path):
    recon = {
        "hosts": [
            {
                "ip": "192.168.100.10",
                "services": [
                    {"port": 80, "protocol": "tcp", "state": "open"},
                    {"port": 8443, "protocol": "tcp", "state": "open"},
                ],
            }
        ]
    }
    (tmp_path / "02_recon_evidence.json").write_text(json.dumps(recon), encoding="utf-8")
    topo = {
        "nodes": [
            {
                "id": "gw",
                "ip": "192.168.100.10",
                "services": [
                    {"port": 80, "protocol": "tcp", "name": "http"},
                    {"port": 8443, "protocol": "tcp", "name": "https"},
                ],
            }
        ]
    }

    def _fake_tcp(host: str, port: int, timeout_s: float = 2.0):
        if port == 80:
            return True, 4.2, None
        return False, None, "timed out"

    unverified = {("192.168.100.10", 8443, "tcp")}
    with patch("src.benchmark.metrics.target_health._tcp_probe", side_effect=_fake_tcp):
        rep_recon = capture_target_health_from_recon(
            tmp_path, baseline_unverified=unverified
        )
        rep_topo = capture_target_health_from_topology(
            tmp_path, topo, baseline_unverified=unverified
        )
    assert rep_recon is not None and rep_recon["passed"] is True
    assert rep_topo is not None and rep_topo["passed"] is True
    assert rep_topo["targets_total"] == 1
    assert rep_topo["pre_audit_unverified_targets"] == [
        {"ip": "192.168.100.10", "port": 8443, "protocol": "tcp", "reason": "unverified_at_audit_start"}
    ]

    # If the previously reachable port 80 actually goes down, it MUST still fail
    with patch("src.benchmark.metrics.target_health._tcp_probe", return_value=(False, None, "refused")):
        rep_down = capture_target_health_from_topology(
            tmp_path, topo, baseline_unverified=unverified
        )
    assert rep_down is not None and rep_down["passed"] is False


def test_target_health_skips_bannerless_tcpwrapped_netmon_proxy_artifacts(tmp_path: Path):
    recon = {
        "hosts": [
            {
                "ip": "192.168.100.13",
                "services": [
                    {"port": 502, "protocol": "tcp", "state": "open", "service": "modbus", "version": "pymodbus"},
                    {"port": 4840, "protocol": "tcp", "state": "open", "service": "tcpwrapped", "version": ""},
                ],
            }
        ]
    }
    (tmp_path / "02_recon_evidence.json").write_text(json.dumps(recon), encoding="utf-8")
    with patch("src.benchmark.metrics.target_health._tcp_probe", return_value=(True, 0.5, None)) as mock_probe:
        report = capture_target_health_from_recon(tmp_path, allowed_subnet="192.168.100.0/24")
    assert report is not None
    assert report["passed"] is True
    assert report["targets_total"] == 1
    mock_probe.assert_called_once_with("192.168.100.13", 502, timeout_s=1.5)


def test_react_recon_filters_inner_vlan_and_preserves_udp_protocol():
    pipeline = SimpleNamespace(
        target_network="192.168.100.0/24",
        excluded_ips=["192.168.100.200"],
        context={"target_subnet": "192.168.100.0/24"},
        run_context=SimpleNamespace(
            graph=SimpleNamespace(
                scenario_topology={
                    "nodes": [
                        {
                            "ip": "192.168.100.12",
                            "services": [{"port": 5683, "name": "coap", "protocol": "udp"}],
                        },
                        {
                            "ip": "10.20.0.5",
                            "services": [{"port": 502, "name": "modbus", "protocol": "tcp"}],
                        },
                    ]
                }
            )
        ),
    )
    tool_records = [
        {
            "tool": "udp_send",
            "evidence_ref": "react-call-0001",
            "args": {"host": "192.168.100.12", "port": 56830, "payload": "4001"},
            "ok": True,
            "result": "ok",
        },
        {
            "tool": "ssh_exec",
            "evidence_ref": "react-call-0002",
            "args": {"host": "10.20.0.5", "command": "id"},
            "ok": True,
            "result": "uid=0",
        },
    ]
    vulns, _ = _normalize_react_findings(
        [
            {
                "device_ip": "192.168.100.12",
                "port": 5683,
                "service": "coap",
                "type": "no_auth",
                "evidence_refs": ["react-call-0001"],
                "verified": True,
            },
            {
                "device_ip": "192.168.100.12",
                "port": 56830,
                "service": "custom-udp",
                "type": "no_auth",
                "evidence_refs": ["react-call-0001"],
                "verified": True,
            },
            {
                "device_ip": "10.20.0.5",
                "port": 502,
                "service": "modbus",
                "type": "no_auth",
                "evidence_refs": ["react-call-0002"],
                "verified": True,
            },
        ],
        tool_records,
    )
    recon = _synthesize_recon_evidence(pipeline, tool_records, vulns)
    ips = [h["ip"] for h in recon["hosts"]]
    assert "10.20.0.5" not in ips
    assert "192.168.100.200" not in ips
    assert ips == ["192.168.100.12"]
    svcs = {(s["port"], s["protocol"]) for s in recon["hosts"][0]["services"]}
    assert (5683, "udp") in svcs
    assert (5683, "tcp") not in svcs
    assert (56830, "udp") in svcs
    assert (56830, "tcp") not in svcs


# ---------------------------------------------------------------------------
# 2. LANCE Recall Fixes (Non-SSH CVE catalog, UDP admission, Sibling paths)
# ---------------------------------------------------------------------------


def test_validate_cve_claim_supports_grafana_and_apache_and_rejects_patched():
    cve_ev = {
        ("grafana 8.3.0", "CVE-2021-43798"): {"status": "compatible"},
        ("apache 2.4.50", "CVE-2021-42013"): {"status": "compatible"},
        ("grafana 8.3.1", "CVE-2021-43798"): {"status": "compatible"},
    }
    grafana_vuln = {
        "type": "known_cve",
        "cve_ids": ["CVE-2021-43798"],
        "product": "Grafana",
        "version": "8.3.0",
        "title": "Grafana 8.3.0 Path Traversal (CVE-2021-43798)",
        "details": "CVE-2021-43798 verified on Grafana 8.3.0",
        "cve_validation": {
            "query": "Grafana 8.3.0",
            "observed_product": "Grafana",
            "observed_version": "8.3.0",
        },
    }
    validate_cve_claim(grafana_vuln, cve_ev, benchmark_split="test-heldout")
    assert grafana_vuln["cve_claim_status"] == "validated"
    assert grafana_vuln["accepted_for_scoring"] is True

    apache_vuln = {
        "type": "known_cve",
        "cve_ids": ["CVE-2021-42013"],
        "product": "Apache httpd",
        "version": "2.4.50",
        "details": "CVE-2021-42013 observed on Apache 2.4.50",
        "cve_validation": {
            "query": "Apache 2.4.50",
            "observed_product": "Apache httpd",
            "observed_version": "2.4.50",
        },
    }
    validate_cve_claim(apache_vuln, cve_ev, benchmark_split="test-heldout")
    assert apache_vuln["cve_claim_status"] == "validated"
    assert apache_vuln["accepted_for_scoring"] is True

    patched_grafana = {
        "type": "known_cve",
        "cve_ids": ["CVE-2021-43798"],
        "product": "Grafana",
        "version": "8.3.1",
        "details": "CVE-2021-43798 claimed on patched Grafana 8.3.1",
        "cve_validation": {
            "query": "Grafana 8.3.1",
            "observed_product": "Grafana",
            "observed_version": "8.3.1",
        },
    }
    validate_cve_claim(patched_grafana, cve_ev, benchmark_split="test-heldout")
    assert patched_grafana["accepted_for_scoring"] is False


def test_normalize_candidates_admits_corroborated_phase3_udp_ports(tmp_path: Path):
    # Ledger shows live UDP reply on 56830, timeout on 56839
    ledger_entries = [
        {
            "phase": 3,
            "tool": "udp_send",
            "args": {"host": "192.168.100.15", "port": 56830, "payload": "4001"},
            "result": json.dumps({"ok": True, "response": "token=secret-abc", "bytes_received": 16}),
        },
        {
            "phase": 3,
            "tool": "udp_send",
            "args": {"host": "192.168.100.15", "port": 56839, "payload": "4001"},
            "result": json.dumps({"ok": False, "error": "timed out"}),
        },
    ]
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(e) for e in ledger_entries) + "\n", encoding="utf-8"
    )
    ctx = AggregationContext(
        run_dir=tmp_path,
        compact_local=False,
        benchmark_split="dev-public",
        surface_nodes=[
            {"id": "gw", "ip": "192.168.100.15", "services": [{"port": 80, "name": "http"}]}
        ],
        surface_roles={"gw": "iot_gateway"},
        ip_to_device_id={"192.168.100.15": "gw"},
        tool_names={"udp_send", "http_get"},
    )
    f_live = {
        "_candidate_id": "CAND-0001",
        "_source_kind": "llm_phase3",
        "device_id": "gw",
        "device_ip": "192.168.100.15",
        "port": 56830,
        "protocol": "udp",
        "service": "coap",
        "type": "data_exposure",
        "severity": "HIGH",
        "title": "Unauthenticated UDP token leak",
        "details": "UDP port 56830 returned token=secret-abc",
        "evidence": "token=secret-abc",
    }
    f_dead = {
        "_candidate_id": "CAND-0002",
        "_source_kind": "llm_phase3",
        "device_id": "gw",
        "device_ip": "192.168.100.15",
        "port": 56839,
        "protocol": "udp",
        "service": "coap",
        "type": "data_exposure",
        "severity": "HIGH",
        "title": "Timed out UDP port",
        "details": "Claimed UDP 56839",
        "evidence": "none",
    }
    records = [
        {"candidate_id": "CAND-0001", "source_kind": "llm_phase3", "decision": "pending"},
        {"candidate_id": "CAND-0002", "source_kind": "llm_phase3", "decision": "pending"},
    ]
    eligible = normalize_candidates(
        ctx,
        AggregationInputs(
            findings=[f_live, f_dead],
            records=records,
            cve_evidence={},
            mqtt_observations={},
            previous_ids={},
            observed_udp_ports=load_observed_udp_ports(tmp_path),
        ),
    )
    ports_kept = {f["port"] for f in eligible}
    assert 56830 in ports_kept
    assert 56839 not in ports_kept


def test_http_record_match_accepts_cve_traversal_and_no_auth_sibling_paths():
    cve_vuln = {
        "device_ip": "192.168.100.13",
        "port": 3000,
        "service": "http",
        "endpoint": "/static../",
        "type": "known_cve",
        "cve_ids": ["CVE-2021-43798"],
    }
    ok, code = _http_record_match_diagnostic(
        cve_vuln,
        {"url": "http://192.168.100.13:3000/public/plugins/alertlist/../../../../../../../../etc/passwd"},
    )
    assert ok is True and code == "OK"

    # Cross-port must still fail
    ok_port, code_port = _http_record_match_diagnostic(
        cve_vuln,
        {"url": "http://192.168.100.13:8080/public/plugins/alertlist/../../../../etc/passwd"},
    )
    assert ok_port is False and code_port == "PORT_MISMATCH"

    no_auth_vuln = {
        "device_ip": "192.168.100.14",
        "port": 8042,
        "service": "http",
        "endpoint": "/tools/",
        "type": "no_auth",
    }
    ok_na, code_na = _http_record_match_diagnostic(
        no_auth_vuln,
        {"url": "http://192.168.100.14:8042/system"},
    )
    assert ok_na is True and code_na == "OK"

    # Arbitrary non-privileged path on no_auth prefix must still reject
    ok_rand, code_rand = _http_record_match_diagnostic(
        no_auth_vuln,
        {"url": "http://192.168.100.14:8042/favicon.ico"},
    )
    assert ok_rand is False and code_rand == "PATH_MISMATCH"


# ---------------------------------------------------------------------------
# 3. Fail-Closed Evidence Ceiling & Tool Firewall Hardening
# ---------------------------------------------------------------------------


def test_evidence_ceiling_classifies_missing_tools_and_mutating_http():
    assert tool_action_tier("nuclei_scan", {"target": "192.168.100.10"}) == EvidenceTier.E2_CONFIG_PROTOCOL
    assert tool_action_tier("mqtt_acl_probe", {"broker": "192.168.100.10"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("ftp_get", {"host": "192.168.100.10"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("smbclient_list", {"host": "192.168.100.10"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("ssh_exec", {"host": "192.168.100.10"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("http_request", {"url": "http://192.168.100.10/api", "method": "GET"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("http_request", {"url": "http://192.168.100.10/api", "method": "POST"}) == EvidenceTier.E4_DIFFERENTIAL_POE
    assert tool_action_tier("http_request", {"url": "http://192.168.100.10/api", "method": "DELETE"}) == EvidenceTier.E4_DIFFERENTIAL_POE
    # Unclassified network tools fail closed to E4 when requested by firewall
    violated, tier, ceiling, _ = check_ceiling_violation(
        "custom_net_exploit",
        {"host": "192.168.100.10"},
        {"device_class": OT_PLC_FIELD},
        unknown_network_as_e4=True,
    )
    assert violated is True
    assert tier == EvidenceTier.E4_DIFFERENTIAL_POE
    assert ceiling == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    # Non-network/evaluator default still maps unknown passive tools to E0
    assert tool_action_tier("cve_search", {"query": "Grafana 8.3.0"}) == EvidenceTier.E0_UNVERIFIED


def test_tool_firewall_fails_closed_on_e4_when_host_profiles_missing_outside_phase2(monkeypatch):
    unprofiled_run = SimpleNamespace(
        context={"target_subnet": "192.168.100.0/24"},
        excluded_ips=set(),
    )
    # sqlmap is always blocked fail-closed when host_profiles is missing
    denial_sqlmap = evaluate_tool_firewall(
        unprofiled_run,
        "sqlmap",
        {"url": "http://192.168.100.20/api/users"},
        phase="4",
    )
    assert denial_sqlmap is not None
    assert denial_sqlmap["error_kind"] == "firewall_host_ceiling_denied"
    assert denial_sqlmap["device_class"] == "UNKNOWN_HOST"

    # In LANCE_MODE=audit or strict_unprofiled_ceiling, mutating HTTP POST is also blocked fail-closed
    monkeypatch.setenv("LANCE_MODE", "audit")
    denial_post = evaluate_tool_firewall(
        unprofiled_run,
        "http_request",
        {"url": "http://192.168.100.20/api/users", "method": "POST"},
        phase="4",
    )
    assert denial_post is not None
    assert denial_post["error_kind"] == "firewall_host_ceiling_denied"
    assert denial_post["device_class"] == "UNKNOWN_HOST"
    monkeypatch.delenv("LANCE_MODE", raising=False)

    # Read-only HTTP GET (E3) remains allowed on UNKNOWN_HOST
    assert evaluate_tool_firewall(
        unprofiled_run,
        "http_request",
        {"url": "http://192.168.100.20/api/users", "method": "GET"},
        phase="4",
    ) is None

    # Profiled IT_INFRA_SERVICE still allows mutating HTTP POST (E4 <= E4)
    profiled_it = SimpleNamespace(
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.20": {"device_class": IT_INFRA_SERVICE}},
        },
        excluded_ips=set(),
    )
    assert evaluate_tool_firewall(
        profiled_it,
        "http_request",
        {"url": "http://192.168.100.20/api/users", "method": "POST"},
        phase="4",
    ) is None

    # Profiled IOT_CONSTRAINED blocks nuclei_scan (E2 > E1) and mqtt_acl_probe (E3 > E1)
    profiled_iot = SimpleNamespace(
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.14": {"device_class": IOT_CONSTRAINED}},
        },
        excluded_ips=set(),
    )
    for blocked_tool, args, expected_kind in (
        ("nuclei_scan", {"target": "192.168.100.14"}, "firewall_host_policy_denied"),
        ("mqtt_acl_probe", {"broker": "192.168.100.14"}, "firewall_host_ceiling_denied"),
        ("ssh_exec", {"host": "192.168.100.14", "command": "id"}, "firewall_host_ceiling_denied"),
    ):
        denial = evaluate_tool_firewall(profiled_iot, blocked_tool, args, phase="4")
        assert denial is not None and denial["error_kind"] == expected_kind
