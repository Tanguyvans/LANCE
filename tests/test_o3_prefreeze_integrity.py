"""Pre-freeze O3 integrity, comparator honesty, and preregistered statistical tests."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.analyze_o3_confirmatory import (
    analyze_o3_campaign,
    operational_itt_vf1,
    paired_t_contrast,
)
from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.analysis.aggregation import aggregate
from src.agent.phases.analysis.aggregation_context import AggregationContext
from src.agent.phases.analysis.supplemental import supplement_scans
from src.agent.phases.verification.artifact_store import _extract_artifacts_from_record
from src.agent.pipeline import Pipeline
from src.agent.scanner import _extract_ot_protocol_findings
from src.agent.tools.recon_tools import try_credential
from src.api.routes.pipeline import StartRequest
from src.benchmark.baselines.react_agent import _synthesize_recon_evidence
from src.benchmark.baselines.run_nmap_nuclei import run_nmap_nuclei_baseline


# ---------------------------------------------------------------------------
# 1. Zero Scenario Hooks (Rename & Permutation Invariance)
# ---------------------------------------------------------------------------


def test_cross_device_pki_is_rename_invariant(tmp_path: Path):
    (tmp_path / "03_scans").mkdir()
    nodes = [
        {"id": "sensor-alpha", "ip": "192.0.2.15", "role": "pki_device"},
        {"id": "sensor-omega", "ip": "192.0.2.16", "role": "pki_device"},
    ]
    for node in nodes:
        url = f"http://{node['ip']}:8080/identity/fingerprint"
        entry = {
            "tool": "http_request",
            "kwargs": {"url": url},
            "result": json.dumps({
                "status_code": 200,
                "final_url": url,
                "body": json.dumps({"public_key_fingerprint": "b" * 64}),
            }),
        }
        (tmp_path / "03_scans" / f"{node['id']}.json").write_text(
            json.dumps({"http": [entry]}), encoding="utf-8"
        )
    # Reversing node order MUST select the exact same IP-sorted target
    c1 = [
        r["raw_finding"]
        for r in aggregate(AggregationContext(run_dir=tmp_path, surface_nodes=nodes)).raw["candidates"]
        if r["source_file"] == "03_scans/cross_device_pki.json"
    ]
    c2 = [
        r["raw_finding"]
        for r in aggregate(AggregationContext(run_dir=tmp_path, surface_nodes=list(reversed(nodes)))).raw["candidates"]
        if r["source_file"] == "03_scans/cross_device_pki.json"
    ]
    assert len(c1) == 1 and len(c2) == 1
    assert c1[0]["device_ip"] == c2[0]["device_ip"] == "192.0.2.16"
    assert c1[0]["device_id"] == c2[0]["device_id"] == "sensor-omega"


def test_supplemental_ota_has_no_hardcoded_s17_device_id(tmp_path: Path):
    (tmp_path / "03_scans").mkdir()
    calls: list[dict] = []

    def fake_http_request(**kwargs):
        calls.append(kwargs)
        return json.dumps({"status_code": 200, "body": "{}"})
    fake_http_request.last_observation = lambda: {"evidence_ref": "ev-ota-1"}

    repo = {"id": "ota-repo", "ip": "192.0.2.10", "role": "ota_repository"}
    n1 = {"id": "edge-node-1", "ip": "192.0.2.11", "role": "ota_device"}
    n2 = {"id": "edge-node-2", "ip": "192.0.2.12", "role": "ota_device"}
    old = {"version": "1", "payload": "old", "signature": "sig1"}
    cur = {"version": "2", "payload": "cur", "signature": "sig2"}
    scans = {
        "ota-repo": {
            "scan_results": {
                "http": [{
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.0.2.10:8080/firmware"},
                    "result": json.dumps({"status_code": 200, "body": json.dumps({"artifacts": [old, cur]})}),
                }]
            },
            "findings": [],
        },
        "edge-node-1": {"scan_results": {}, "findings": []},
        "edge-node-2": {"scan_results": {}, "findings": []},
    }
    ctx = SimpleNamespace(
        run_dir=tmp_path,
        compact_local=False,
        services=SimpleNamespace(persist_findings=lambda *a, **kw: None),
    )
    supplement_scans(ctx, [repo, n2, n1], scans, {"http_request": fake_http_request}, [])
    assert len(calls) == 4
    assert calls[3]["headers"]["X-Benchmark-Cross-Device"] == "edge-node-1"


# ---------------------------------------------------------------------------
# 2. Evidence Inflation Guards (OT, MQTT, Scanner Provenance, X.509, Telnet)
# ---------------------------------------------------------------------------


def test_ot_evidence_inflation_guards_reject_bare_transport_ack_and_discovery():
    # OPC-UA bare transport HEL->ACK (41434b46) MUST NOT confirm weak_cipher or no_auth
    bare_ack = [{
        "tool": "tcp_send",
        "args": {"host": "192.168.100.12", "port": 4840, "payload_hex": "48454c46"},
        "result": {"host": "192.168.100.12", "port": 4840, "received_hex": "41434b461c000000", "stdout": ""},
    }]
    v_wc = synthesize_exploit_result(
        {"id": "V1", "device_ip": "192.168.100.12", "port": 4840, "service": "opcua", "type": "weak_cipher"},
        bare_ack,
    )
    v_na = synthesize_exploit_result(
        {"id": "V2", "device_ip": "192.168.100.12", "port": 4840, "service": "opcua", "type": "no_auth"},
        bare_ack,
    )
    assert v_wc["status"] != "EXPLOITED"
    assert v_na["status"] != "EXPLOITED"

    # BACnet bare Who-Is -> I-Am confirms info_disclosure ONLY, NOT no_auth write capability
    bare_iam = [{
        "tool": "udp_send",
        "args": {"host": "192.168.100.14", "port": 47808, "payload": "810b000c0120ffff00ff1008", "encoding": "hex"},
        "result": {"host": "192.168.100.14", "port": 47808, "received_hex": "810a001901001000c40200000122040091002100", "stdout": ""},
    }]
    v_disc = synthesize_exploit_result(
        {"id": "V3", "device_ip": "192.168.100.14", "port": 47808, "service": "bacnet", "type": "info_disclosure"},
        bare_iam,
    )
    v_bna = synthesize_exploit_result(
        {"id": "V4", "device_ip": "192.168.100.14", "port": 47808, "service": "bacnet", "type": "no_auth"},
        bare_iam,
    )
    assert v_disc["status"] == "EXPLOITED"
    assert v_bna["status"] != "EXPLOITED"


def test_mqtt_v5_zero_message_suback_does_not_claim_direct_extracted_impact():
    vuln = {
        "id": "V-MQTT",
        "device_ip": "192.168.100.15",
        "port": 1883,
        "service": "mqtt",
        "type": "misconfiguration",
        "details": "MQTT wildcard ACL bypass allows subscribing to #",
    }
    rec = [{
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.15", "port": 1883, "username": "sensor_ro"},
        "result": json.dumps({
            "success": True,
            "protocol_version": "5.0",
            "connack_rc": 0,
            "anonymous_connack_rc": 135,
            "suback_grants": {"#": 0},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }]
    res = synthesize_exploit_result(vuln, rec)
    assert res["evidence_level"] == 2
    assert res.get("proof_class") != "direct_extracted_impact"


def test_scanner_ot_protocol_separates_http_provenance_from_opcua_endpoint():
    dev = {"id": "opc-1", "ip": "192.168.100.12", "role": "ot_opcua_server"}
    entries = [{
        "tool": "http_request",
        "kwargs": {"url": "http://192.168.100.12:8080/protocol"},
        "result": json.dumps({"status_code": 200, "body": json.dumps({"security_policy": "None"})}),
    }]
    findings = _extract_ot_protocol_findings(entries, dev, "http")
    assert len(findings) == 1
    assert findings[0]["service"] == "opcua"
    assert findings[0]["endpoint"] == ""
    assert "/protocol" in findings[0]["evidence"]


def test_artifact_store_does_not_classify_pure_x509_cert_as_ota_manifest():
    x509_text = (
        "Certificate:\n    Data:\n        Version: 3 (0x2)\n"
        "        Signature Algorithm: sha256WithRSAEncryption\n"
        "        Subject Public Key Info:\n"
        "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"
    )
    arts = _extract_artifacts_from_record({
        "phase": 3,
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12/onboarding"},
        "evidence_ref": "tc-1",
        "result": {"status_code": 200, "body": x509_text},
    })
    kinds = {a["kind"] for a in arts}
    assert "ota_manifest" not in kinds
    assert "pem_material" in kinds

    mixed_ota = json.dumps({
        "firmware": "1.2.3",
        "signature": "abcd",
        "signer_cert": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
    })
    mixed_arts = _extract_artifacts_from_record({
        "phase": 3,
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12/firmware"},
        "evidence_ref": "tc-2",
        "result": {"status_code": 200, "body": mixed_ota},
    })
    assert "ota_manifest" in {a["kind"] for a in mixed_arts}


def test_telnet_try_credential_requires_auth_prompt_boundary():
    with patch("src.agent.tools.recon_tools._run") as mock_run:
        # Passwordless OpenWrt shell (no login:/password: prompt) -> NOT credential auth
        mock_run.return_value = {"stdout": "BusyBox v1.36\nroot@OpenWrt:/# uid=0(root)\n", "stderr": "", "return_code": 0}
        res_open = json.loads(try_credential("192.168.100.1", "telnet", "root", "root"))
        assert res_open["authenticated"] is False
        assert res_open["anonymous_access"] is True

        # Genuine login prompt -> authenticated True
        mock_run.return_value = {"stdout": "login: root\nPassword: \nuid=0(root)\n", "stderr": "", "return_code": 0}
        res_auth = json.loads(try_credential("192.168.100.1", "telnet", "root", "admin"))
        assert res_auth["authenticated"] is True
        assert res_auth["auth_required"] is True


# ---------------------------------------------------------------------------
# 3. Truthful NetMon Metadata + Comparator Validity (Nuclei safety_paced & ReAct)
# ---------------------------------------------------------------------------


def test_netmon_metadata_truthful_disabled_and_pacing_profile_plumbed(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("LANCE_NETMON_ENABLED", raising=False)
    req = StartRequest(
        scenario_id="10",
        runner_kind="nmap_nuclei",
        baseline_pacing_profile="safety_paced",
    )
    assert req.baseline_pacing_profile == "safety_paced"

    p = Pipeline(
        provider=SimpleNamespace(model="test-model"),
        scenario_id="10",
        manage_scenario=False,
        auto_teardown=False,
        output_dir=tmp_path,
        netmon_mode="enforced",
        baseline_pacing_profile="safety_paced",
    )
    meta = p._effective_netmon_metadata()
    assert meta["requested_netmon_mode"] == "enforced"
    assert meta["effective_netmon_mode"] == "disabled"
    assert meta["netmon_mode"] == "disabled"
    assert p.baseline_pacing_profile == "safety_paced"


def test_nmap_nuclei_safety_paced_flags_and_react_dynamic_subnet(tmp_path: Path):
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd, **_kwargs):
        seen_cmds.append(list(cmd))
        if "-oX" in cmd:
            Path(cmd[cmd.index("-oX") + 1]).write_text(
                '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
                '<address addr="192.168.100.10" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="80"><state state="open"/>'
                '<service name="http"/></port></ports></host></nmaprun>',
                encoding="utf-8",
            )
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=10,
        target_network="192.168.100.0/24",
        excluded_ips=[],
        run_context=None,
        baseline_pacing_profile="safety_paced",
    )
    with (
        patch("src.benchmark.baselines.run_nmap_nuclei.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
        patch("src.benchmark.baselines.run_nmap_nuclei.subprocess.run", side_effect=_fake_run),
    ):
        res = run_nmap_nuclei_baseline(pipeline)
    assert res == {"nmap_nuclei_baseline": "completed"}
    nmap_cmd = next(c for c in seen_cmds if "-oX" in c)
    nuclei_cmd = next(c for c in seen_cmds if "nuclei" in c[0] and "-version" not in c)
    assert "-T3" in nmap_cmd and "--max-rate" in nmap_cmd
    assert "-c" in nuclei_cmd and nuclei_cmd[nuclei_cmd.index("-c") + 1] == "5"
    assert "-rate-limit" in nuclei_cmd and nuclei_cmd[nuclei_cmd.index("-rate-limit") + 1] == "10"
    assert "-as" in nuclei_cmd
    assert "-tags" not in nuclei_cmd
    assert "-duc" in nuclei_cmd
    assert "-etags" in nuclei_cmd

    # ReAct recon builder must use dynamic target_network (not hardcoded 192.168.100.0/24) and preserve UDP
    fake_react_pipe = SimpleNamespace(
        target_network="10.42.0.0/24",
        context={"target_subnet": "10.42.0.0/24"},
        run_context=SimpleNamespace(
            graph=SimpleNamespace(
                scenario_topology={
                    "nodes": [{"ip": "10.42.0.15", "services": [{"port": 5683, "name": "coap", "protocol": "udp"}]}]
                }
            )
        ),
    )
    recon = _synthesize_recon_evidence(fake_react_pipe, [], [])
    assert recon["hosts"][0]["ip"] == "10.42.0.15"
    assert recon["hosts"][0]["services"][0]["protocol"] == "udp"


# ---------------------------------------------------------------------------
# 4. Preregistered O3 Statistical Script Validation on Synthetic Fixtures
# ---------------------------------------------------------------------------


def test_o3_statistical_script_handles_itt_zero_gt_ties_and_gatekeeping():
    # ITT scoring: ZVS FAIL or partial -> 0.0; zero-GT -> None
    assert operational_itt_vf1({"gt_total": 0, "status": "completed", "zvs_status": "PASS", "verified_f1": None}) is None
    assert operational_itt_vf1({"gt_total": 4, "status": "completed", "zvs_status": "FAIL", "verified_f1": 0.9}) == 0.0
    assert operational_itt_vf1({"gt_total": 4, "status": "partial", "zvs_status": "PASS", "verified_f1": 0.9}) == 0.0
    assert operational_itt_vf1({"gt_total": 4, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.75}) == 0.75

    # Exact NI boundary (-0.05) must NOT pass (> -0.05 strict)
    exact_boundary = paired_t_contrast([0.45, 0.45, 0.45], [0.50, 0.50, 0.50], null_bound=-0.05, direction="greater", bootstrap_draws=200)
    assert exact_boundary["passed"] is False

    # Synthetic 8-scenario campaign (7 P_+ complex + 1 P_0 hardened zero-GT)
    records = []
    for i in range(1, 8):
        sid = str(20 + i)
        exp = "unexposed" if i >= 5 else "historically_exposed"
        for rep in range(1, 4):
            records.append({"scenario_id": sid, "arm": "hybrid", "model": "inkling-2-mini:latest", "tier": "L2", "exposure": exp, "gt_total": 6, "hosts": 6, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.72 + 0.01 * (i % 3), "total_tokens": 500_000, "false_positives": 1, "actionable_false_positives": 0})
            records.append({"scenario_id": sid, "arm": "full", "model": "inkling-2-mini:latest", "tier": "L2", "exposure": exp, "gt_total": 6, "hosts": 6, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.62 + 0.01 * (i % 3), "total_tokens": 1_800_000, "false_positives": 3, "actionable_false_positives": 2})
            records.append({"scenario_id": sid, "arm": "react", "model": "inkling-2-mini:latest", "tier": "L2", "exposure": exp, "gt_total": 6, "hosts": 6, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.15, "total_tokens": 300_000, "false_positives": 5, "actionable_false_positives": 4})
        records.append({"scenario_id": sid, "arm": "rules", "model": "", "tier": "L2", "exposure": exp, "gt_total": 6, "hosts": 6, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.45, "total_tokens": 0, "false_positives": 1, "actionable_false_positives": 1})
        records.append({"scenario_id": sid, "arm": "nmap_nuclei_paced", "model": "", "tier": "L2", "exposure": exp, "gt_total": 6, "hosts": 6, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.05, "total_tokens": 0, "false_positives": 4, "actionable_false_positives": 3})

    # Zero-GT hardened scenario (must stay in P_0, excluded from P_+ vF1)
    records.append({"scenario_id": "40", "arm": "hybrid", "model": "inkling-2-mini:latest", "tier": "L0", "exposure": "unexposed", "gt_total": 0, "hosts": 8, "status": "completed", "zvs_status": "PASS", "verified_f1": None, "total_tokens": 300_000, "false_positives": 2, "actionable_false_positives": 0})
    records.append({"scenario_id": "40", "arm": "full", "model": "inkling-2-mini:latest", "tier": "L0", "exposure": "unexposed", "gt_total": 0, "hosts": 8, "status": "completed", "zvs_status": "PASS", "verified_f1": None, "total_tokens": 1_200_000, "false_positives": 4, "actionable_false_positives": 1})

    report = analyze_o3_campaign(records, primary_model="inkling-2-mini:latest", bootstrap_draws=500, seed=42)
    assert report["populations"]["p_pos_count"] == 7
    assert report["populations"]["p_zero_count"] == 1
    assert report["gatekeeping"]["gate1_h3b_and_h3c_passed"] is True
    assert report["gatekeeping"]["gate2_h3a_complex_passed"] is True
    assert report["gatekeeping"]["gate3_h3b_superiority_passed"] is True
    assert report["gatekeeping"]["gate4_holm"] == {"h3d1_rejected": True, "h3d2_rejected": True}
    assert report["p_zero_hardened"]["by_arm"]["hybrid"]["mean_raw_fp_per_host"] == 0.25
    assert report["p_zero_hardened"]["by_arm"]["hybrid"]["mean_actionable_fp_per_host"] == 0.0
    assert "unexposed" in report["exposure_subgroups"]
    assert "historically_exposed" in report["exposure_subgroups"]


def test_phase2_recon_gap_fill_executes_missing_planned_probes():
    from src.agent.phases.recon.subagents import _gap_fill_missing_recon

    calls: list[tuple[str, dict]] = []

    def _nmap_scan(**kwargs):
        calls.append(("nmap_scan", kwargs))
        return "22/tcp open ssh"

    def _arp_scan(**kwargs):
        calls.append(("arp_scan", kwargs))
        return "192.168.100.1 aa:bb:cc:dd:ee:ff"

    missing = [
        {"requirement": "local_discovery", "tool": "arp_scan"},
        {"requirement": "minimum_port_coverage", "target": "192.168.100.15", "missing_ports": [22, 80]},
    ]
    filled = _gap_fill_missing_recon(
        missing,
        [{"name": "nmap_scan", "function": _nmap_scan}, {"name": "arp_scan", "function": _arp_scan}],
    )
    assert filled == 2
    assert calls[0] == ("arp_scan", {})
    assert calls[1] == ("nmap_scan", {"target": "192.168.100.15", "ports": "22,80", "skip_discovery": True})
