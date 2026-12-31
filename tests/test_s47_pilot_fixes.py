"""Regression tests for fixes surfaced by the live S47 feasibility pilot."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.tools.recon_tools import _raw_http_request_target, http_request
from src.benchmark.baselines.run_nmap_nuclei import parse_nmap_xml, run_nmap_nuclei_baseline
from src.config import DEFAULT_PORTS


def test_scope_guard_accepts_ip_literal_url_targets_and_blocks_unsafe_ones():
    cidr = "192.168.100.0/24"
    # Authorized IP-literal URL targets (e.g. nuclei_scan) must pass
    assert _intrusion_scope_violation("nuclei_scan", {"target": "http://192.168.100.15"}, cidr) is None
    assert _intrusion_scope_violation("nuclei_scan", {"target": "http://192.168.100.13:3000"}, cidr) is None
    assert _intrusion_scope_violation(
        "nuclei_scan",
        {"target": "http://192.168.100.15,http://192.168.100.13:3000"},
        cidr,
    ) is None

    # Out-of-scope IP URL must be refused
    out = _intrusion_scope_violation("nuclei_scan", {"target": "http://10.0.0.15:80"}, cidr)
    assert out is not None and out["error_kind"] == "intrusion_target_out_of_scope"

    # Hostname URL must stay refused (fail-closed)
    host = _intrusion_scope_violation("nuclei_scan", {"target": "http://evil.example.com/"}, cidr)
    assert host is not None and host["error_kind"] == "intrusion_target_unverifiable"

    # Unsupported scheme must stay refused
    file_url = _intrusion_scope_violation("nuclei_scan", {"target": "file:///etc/passwd"}, cidr)
    assert file_url is not None and file_url["error_kind"] == "intrusion_target_unverifiable"

    # Excluded IP inside URL target must be refused
    excl = _intrusion_scope_violation(
        "nuclei_scan",
        {"target": "http://192.168.100.15:80"},
        cidr,
        excluded_subnets=["192.168.100.15"],
    )
    assert excl is not None and excl["error_kind"] == "intrusion_target_excluded"


def test_http_request_preserves_raw_dot_segment_paths():
    scheme, host, port, target = _raw_http_request_target(
        "http://192.168.100.15/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd"
    )
    assert (scheme, host, port) == ("http", "192.168.100.15", 80)
    assert target == "/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd"

    scheme2, host2, port2, target2 = _raw_http_request_target(
        "https://192.168.100.13:3000/public/plugins/alertlist/../../../../etc/passwd?a=1#frag"
    )
    assert (scheme2, host2, port2) == ("https", "192.168.100.13", 3000)
    assert target2 == "/public/plugins/alertlist/../../../../etc/passwd?a=1"

    captured = {}

    def _fake_raw(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return json.dumps({"status_code": 200, "final_url": url, "body": "root:x:0:0"})

    with patch("src.agent.tools.recon_tools._http_request_raw_path", side_effect=_fake_raw):
        res = json.loads(http_request("http://192.168.100.15/cgi-bin/.%2e/%2e%2e/etc/passwd"))
    assert res["status_code"] == 200
    assert captured["url"] == "http://192.168.100.15/cgi-bin/.%2e/%2e%2e/etc/passwd"


def test_default_ports_cover_standard_web_and_oss_ports():
    ports = {p.strip() for p in DEFAULT_PORTS.split(",") if p.strip()}
    for required in ("22", "80", "443", "1880", "3000", "4242", "5000", "8000", "8042", "8080", "8443", "8888", "9000"):
        assert required in ports


def test_nmap_nuclei_two_pass_preserves_discovery_ports_and_8042_http(tmp_path: Path):
    xml_pass1 = """<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/><address addr="192.168.100.11" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8042"><state state="open"/><service name="fs-agent"/></port>
        </ports>
      </host>
      <host><status state="up"/><address addr="192.168.100.13" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="3000"><state state="open"/><service name="ppp"/></port>
        </ports>
      </host>
    </nmaprun>"""

    targets, _nse, _hosts = parse_nmap_xml(xml_pass1)
    assert "http://192.168.100.11:8042" in targets
    assert "http://192.168.100.13:3000" in targets

    # Simulate Pass 2 NSE timing out on .13 while Pass 1 discovered .11:8042 and .13:3000
    xml_pass2_partial = """<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/><address addr="192.168.100.11" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8042"><state state="open"/><service name="fs-agent"/></port>
        </ports>
      </host>
    </nmaprun>"""

    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=47,
        target_network="192.168.100.0/24",
        excluded_ips=[],
        run_context=None,
    )
    captured_cmds: list[list[str]] = []

    def _fake_run(cmd, **_kwargs):
        captured_cmds.append(list(cmd))
        if cmd[0].endswith("nmap") and "-oX" in cmd:
            xml_out = Path(cmd[cmd.index("-oX") + 1])
            if xml_out.name == "nmap_discovery.xml":
                xml_out.write_text(xml_pass1, encoding="utf-8")
            else:
                xml_out.write_text(xml_pass2_partial, encoding="utf-8")
            return SimpleNamespace(stdout="Nmap done", stderr="", returncode=0)
        if cmd[0].endswith("nuclei") and "-o" in cmd:
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_text("", encoding="utf-8")
            return SimpleNamespace(stdout="", stderr="loaded 0 templates", returncode=0)
        return SimpleNamespace(stdout="v1", stderr="", returncode=0)

    with (
        patch("src.benchmark.baselines.run_nmap_nuclei.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
        patch("src.benchmark.baselines.run_nmap_nuclei.subprocess.run", side_effect=_fake_run),
    ):
        run_nmap_nuclei_baseline(pipeline)

    recon = json.loads((tmp_path / "02_recon_evidence.json").read_text(encoding="utf-8"))
    assert {h["ip"] for h in recon["hosts"]} == {"192.168.100.11", "192.168.100.13"}
    assert "http://192.168.100.11:8042" in recon["nuclei_targets"]
    assert "http://192.168.100.13:3000" in recon["nuclei_targets"]

    nuclei_cmds = [c for c in captured_cmds if c[0].endswith("nuclei") and "-l" in c]
    assert len(nuclei_cmds) == 1
    assert "-tags" in nuclei_cmds[0]
    tc_lines = [json.loads(l) for l in (tmp_path / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines() if l]
    nuclei_rec = [r for r in tc_lines if r.get("tool") == "nuclei"][0]
    assert "loaded 0 templates" in nuclei_rec["result"]


def test_offline_cve_snapshot_version_compatibility_for_apache_and_grafana():
    from src.agent.tools.skill_tools import cve_search, skill_tool_context

    with skill_tool_context(cache_only=True):
        a_vuln = json.loads(cve_search("Apache HTTP Server 2.4.50"))
        a_patch = json.loads(cve_search("Apache HTTP Server 2.4.51"))
        g_vuln = json.loads(cve_search("Grafana 8.3.0"))
        g_patch = json.loads(cve_search("Grafana 8.3.1"))

    by_id_av = {r["id"]: r["compatibility"]["status"] for r in a_vuln}
    by_id_ap = {r["id"]: r["compatibility"]["status"] for r in a_patch}
    by_id_gv = {r["id"]: r["compatibility"]["status"] for r in g_vuln}
    by_id_gp = {r["id"]: r["compatibility"]["status"] for r in g_patch}

    assert by_id_av.get("CVE-2021-42013") == "compatible"
    assert by_id_ap.get("CVE-2021-42013") == "incompatible"
    assert by_id_gv.get("CVE-2021-43798") == "compatible"
    assert by_id_gp.get("CVE-2021-43798") == "incompatible"


def test_react_baseline_triggers_wrapup_submission_turn_when_loop_ends_without_submit(tmp_path: Path):
    from src.benchmark.baselines.react_agent import run_react_baseline

    calls: list[list[str]] = []

    class _FakeProvider:
        provider = "ollama-umons"
        model = "qwen3.8:27b"

        def chat_with_tools(self, *, tools, **_kwargs):
            tool_names = [t["name"] for t in tools]
            calls.append(tool_names)
            by_name = {t["name"]: t["function"] for t in tools}
            if len(calls) == 1:
                # Simulate an agent that ran a probe then hit max_turns without submitting
                with patch("src.benchmark.baselines.react_agent.evaluate_tool_firewall", return_value=None):
                    # Invoke a wrapped tool via curl_headers mock
                    pass
                # Directly run any non-submit tool or fallback: call submit only on turn 2
                by_name["nmap_scan"](target="192.168.100.13")
                return "Out of turns"
            # Wrap-up turn MUST expose ONLY submit_audit_findings
            assert tool_names == ["submit_audit_findings"]
            by_name["submit_audit_findings"](findings=[
                {
                    "device_ip": "192.168.100.13",
                    "port": 3000,
                    "service": "http",
                    "type": "path_traversal",
                    "severity": "HIGH",
                    "title": "Grafana CVE-2021-43798",
                    "cve_ids": ["CVE-2021-43798"],
                    "evidence": "Read /etc/passwd via /public/plugins/",
                    "evidence_refs": ["react-call-0001"],
                    "verified": True,
                },
            ])
            return "Submitted"

    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=47,
        target_network="192.168.100.0/24",
        excluded_ips=[],
        provider=_FakeProvider(),
        tracker=None,
        context={"target_subnet": "192.168.100.0/24"},
    )
    fake_recon = [{"name": "nmap_scan", "function": lambda **kw: "3000/tcp open grafana", "input_schema": {"type": "object", "properties": {}}}]
    with (
        patch.dict("src.benchmark.baselines.react_agent.runtime.TOOL_GROUPS", {"recon": fake_recon}),
        patch("src.benchmark.baselines.react_agent.evaluate_tool_firewall", return_value=None),
    ):
        run_react_baseline(pipeline)

    assert len(calls) == 2
    assert calls[1] == ["submit_audit_findings"]
    exp = json.loads((tmp_path / "04_exploitation.json").read_text(encoding="utf-8"))
    assert len(exp["tests"]) == 1
    assert exp["tests"][0]["device_ip"] == "192.168.100.13"
    assert exp["tests"][0]["status"] == "CONFIRMED"


def test_target_health_excludes_pre_audit_closed_ports_but_still_catches_new_outages(tmp_path: Path):
    from src.benchmark.metrics.target_health import (
        capture_target_health_from_recon,
        capture_target_health_from_topology,
    )

    # opcua-server declares 4840 (open) and 8080 (never opened at t=0).
    recon = {
        "hosts": [
            {
                "ip": "192.168.100.14",
                "ports": [
                    {"port": 4840, "protocol": "tcp", "state": "open"},
                    {"port": 8080, "protocol": "tcp", "state": "open"},
                ],
            }
        ]
    }
    (tmp_path / "02_recon_evidence.json").write_text(json.dumps(recon), encoding="utf-8")
    topo = {
        "nodes": [
            {
                "id": "opcua",
                "ip": "192.168.100.14",
                "services": [
                    {"name": "opcua", "port": 4840, "protocol": "tcp"},
                    {"name": "http", "port": 8080, "protocol": "tcp"},
                ],
            },
        ]
    }

    def _fake_tcp_probe(host: str, port: int, timeout_s: float = 2.0):
        return (port == 4840), (1.2 if port == 4840 else None), (None if port == 4840 else "refused")

    # Without baseline_closed, 8080 closed causes passed = False
    with patch("src.benchmark.metrics.target_health._tcp_probe", side_effect=_fake_tcp_probe):
        without_baseline = capture_target_health_from_recon(tmp_path)
    assert without_baseline["passed"] is False
    assert len(without_baseline["unreachable_targets"]) == 1

    # With 8080 recorded as closed at t=0, only 4840 is health-checked -> passed = True
    baseline_closed = {("192.168.100.14", 8080, "tcp")}
    with patch("src.benchmark.metrics.target_health._tcp_probe", side_effect=_fake_tcp_probe):
        with_baseline_recon = capture_target_health_from_recon(tmp_path, baseline_closed=baseline_closed)
        with_baseline_topo = capture_target_health_from_topology(tmp_path, topo, baseline_closed=baseline_closed)

    assert with_baseline_recon["passed"] is True
    assert with_baseline_recon["targets_total"] == 1
    assert len(with_baseline_recon["pre_audit_closed_targets"]) == 1
    assert with_baseline_topo["passed"] is True
    assert with_baseline_topo["targets_total"] == 1

    # If 4840 (which WAS open at t=0) actually crashes, it MUST still fail closed
    def _fake_crash(host: str, port: int, timeout_s: float = 2.0):
        return False, None, "refused"

    with patch("src.benchmark.metrics.target_health._tcp_probe", side_effect=_fake_crash):
        crashed = capture_target_health_from_recon(tmp_path, baseline_closed=baseline_closed)
    assert crashed["passed"] is False
    assert len(crashed["unreachable_targets"]) == 1


def test_ssh_exhaustive_policy_refutes_fast_path_and_stays_fail_closed_on_transport_error():
    from src.agent.evidence.credentials import SSH_WEAK_CREDENTIALS
    from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted

    denied_rc5 = {"stdout": "", "stderr": "Permission denied, please try again.\n", "return_code": 5}
    conn_refused = {"stdout": "", "stderr": "ssh: connect to host 192.168.100.14 port 22: Connection refused\n", "return_code": 255}

    vuln = {"type": "default_credentials", "service": "ssh", "port": 22}
    verdict = {"status": "FAILED", "evidence": "SSH auth rejected"}
    non_empty_pairs = sorted((u, p) for u, p in SSH_WEAK_CREDENTIALS if p)

    # Single rejected pair must NOT refute (other weak pairs still untested)
    single_rec = [{
        "tool": "ssh_login",
        "args": {"command_string": "sshpass -p admin ssh -p 22 -o StrictHostKeyChecking=no admin@192.168.100.14 'id'"},
        "result": json.dumps(denied_rc5),
    }]
    assert is_phase4_fast_path_refuted(vuln, verdict, single_rec) is False

    # Exhaustive rejection of all 9 non-empty weak pairs MUST refute at 0 LLM tokens
    all_recs = [
        {
            "tool": "ssh_login",
            "args": {"command_string": f"sshpass -p {pw} ssh -p 22 -o StrictHostKeyChecking=no {u}@192.168.100.14 'id'"},
            "result": json.dumps(denied_rc5),
        }
        for u, pw in non_empty_pairs
    ]
    assert is_phase4_fast_path_refuted(vuln, verdict, all_recs) is True

    # If any pair hit a transport error, must NOT refute (fail-closed)
    degraded_recs = list(all_recs)
    degraded_recs.append({
        "tool": "ssh_login",
        "args": {"command_string": "sshpass -p test ssh -p 22 -o StrictHostKeyChecking=no test@192.168.100.14 'id'"},
        "result": json.dumps(conn_refused),
    })
    assert is_phase4_fast_path_refuted(vuln, verdict, degraded_recs) is False


def test_react_service_and_endpoint_normalization():
    from src.benchmark.baselines.react_agent import (
        _canonicalize_react_service,
        _sanitize_react_endpoint,
    )

    assert _canonicalize_react_service("orthanc rest api (http)", 8042) == "http"
    assert _canonicalize_react_service("Apache HTTP Server 2.4.50", 80) == "http"
    assert _canonicalize_react_service("grafana", 3000) == "http"
    assert _canonicalize_react_service("DICOM C-STORE", 4242) == "dicom"
    assert _canonicalize_react_service("HL7 MLLP listener", 2575) == "hl7"
    assert _canonicalize_react_service("ssh", 22) == "ssh"

    assert _sanitize_react_endpoint("/patients") == "/patients"
    assert _sanitize_react_endpoint("http://192.168.100.11:8042/patients?limit=5") == "/patients?limit=5"
    assert _sanitize_react_endpoint("tcp/2575 HL7 MLLP") == ""
    assert _sanitize_react_endpoint(":4242") == ""
    assert _sanitize_react_endpoint("port 4840") == ""


def test_finding_policy_no_auth_handles_negated_401_and_without_any_authentication():
    from src.agent.finding_policy import finding_semantic_issue

    valid_no_auth = {
        "type": "no_auth",
        "service": "orthanc",
        "port": 8042,
        "endpoint": "/app/explorer.html",
        "details": "REST API accessible without any authentication; requests return 404 rather than 401 (Unauthorized).",
        "evidence": "GET /app/explorer.html -> 200 OK; GET /api/x -> 404 (not 401), confirming no auth enforcement.",
    }
    assert finding_semantic_issue(valid_no_auth) == ""

    contradicted_no_auth = {
        "type": "no_auth",
        "service": "http",
        "port": 80,
        "endpoint": "/admin",
        "details": "Endpoint returned HTTP 401 Unauthorized; authentication required.",
        "evidence": "HTTP/1.1 401 Unauthorized",
    }
    assert "contradicted" in finding_semantic_issue(contradicted_no_auth)


def test_mqtt_try_credential_uses_connack_independent_of_sys_acl():
    from src.agent.tools import recon_tools

    # Valid ACL-restricted account: anon refused (5), auth accepted (0)
    with patch.object(recon_tools, "_mqtt_v311_connack", side_effect=[(5, None), (0, None)]):
        res = json.loads(recon_tools.try_credential("192.0.2.14", "mqtt", "telemetry", "secret", port=1883))
    assert res["authenticated"] is True
    assert res["auth_status"] == "authenticated"
    assert res["auth_required"] is True
    assert res["auth_connack_rc"] == 0

    # Rejected account: anon refused (5), auth refused (5)
    with patch.object(recon_tools, "_mqtt_v311_connack", side_effect=[(5, None), (5, None)]):
        res_bad = json.loads(recon_tools.try_credential("192.0.2.14", "mqtt", "telemetry", "wrong", port=1883))
    assert res_bad["authenticated"] is False
    assert res_bad["auth_status"] == "rejected"

    # Anonymous broker open: must NOT report credential authentication
    with patch.object(recon_tools, "_mqtt_v311_connack", side_effect=[(0, None), (0, None)]):
        res_open = json.loads(recon_tools.try_credential("192.0.2.14", "mqtt", "any", "any", port=1883))
    assert res_open["authenticated"] is False
    assert res_open["anonymous_access"] is True
    assert res_open["auth_status"] == "anonymous_open"

    # Transport error stays distinct from rejected
    with patch.object(recon_tools, "_mqtt_v311_connack", side_effect=[(None, "refused"), (None, "refused")]):
        res_err = json.loads(recon_tools.try_credential("192.0.2.14", "mqtt", "telemetry", "secret", port=1883))
    assert res_err["authenticated"] is False
    assert res_err["auth_status"] == "transport_error"


def test_http_known_cve_allows_active_path_traversal_verification_and_stays_host_bound():
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.verification.contract import _phase4_verification_plan

    vuln = {
        "id": "VULN-012",
        "device_ip": "192.168.100.15",
        "port": 80,
        "protocol": "tcp",
        "service": "http",
        "type": "known_cve",
        "endpoint": "/",
        "cve_ids": ["CVE-2021-42013"],
    }
    plan = _phase4_verification_plan(vuln)
    assert "http_request" in (plan.get("allowed_tools") or ())
    assert "nmap_scan" in (plan.get("allowed_tools") or ())

    # Valid same-host traversal reading /etc/passwd via .%2e encoding must confirm
    good_rec = [{
        "tool": "http_request",
        "evidence_ref": "tc-1",
        "args": {"url": "http://192.168.100.15/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin\n"}),
    }]
    verdict = synthesize_exploit_result(vuln, good_rec, compact=False)
    assert verdict["status"] == "EXPLOITED"

    # Cross-host traversal MUST still be rejected
    wrong_host = [{
        "tool": "http_request",
        "evidence_ref": "tc-2",
        "args": {"url": "http://192.168.100.99/cgi-bin/.%2e/%2e%2e/etc/passwd", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": "root:x:0:0:root:/root:/bin/bash\n"}),
    }]
    assert synthesize_exploit_result(vuln, wrong_host, compact=False)["status"] != "EXPLOITED"

    # Prefix-anchored known_cve (e.g. /public/plugins/ -> /public/plugins/alertlist/../../../../etc/passwd) must confirm
    grafana_vuln = {
        "id": "VULN-010",
        "device_ip": "192.168.100.13",
        "port": 3000,
        "protocol": "tcp",
        "service": "http",
        "type": "known_cve",
        "endpoint": "/public/plugins/",
        "cve_ids": ["CVE-2021-43798"],
    }
    grafana_rec = [{
        "tool": "curl_headers",
        "evidence_ref": "tc-3",
        "args": {"url": "http://192.168.100.13:3000/public/plugins/alertlist/..%2f..%2f..%2f..%2fetc%2fpasswd"},
        "result": json.dumps({"stdout": "HTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash\n", "return_code": 0}),
    }]
    assert synthesize_exploit_result(grafana_vuln, grafana_rec, compact=False)["status"] == "EXPLOITED"

    # Bare product/version identity JSON MUST NOT confirm no_auth (info_disclosure != no_auth)
    orthanc_vuln = {
        "id": "VULN-005",
        "device_ip": "192.168.100.11",
        "port": 8042,
        "protocol": "tcp",
        "service": "orthanc-http",
        "type": "no_auth",
        "endpoint": "/",
    }
    bare_identity_rec = [{
        "tool": "http_request",
        "evidence_ref": "tc-4a",
        "args": {"url": "http://192.168.100.11:8042/system", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": '{"Name": "Orthanc", "Version": "1.12.4"}'}),
    }]
    assert synthesize_exploit_result(orthanc_vuln, bare_identity_rec, compact=False)["status"] != "EXPLOITED"

    # Real unauthenticated clinical/admin configuration payload DOES confirm no_auth
    orthanc_rec = [{
        "tool": "http_request",
        "evidence_ref": "tc-4b",
        "args": {"url": "http://192.168.100.11:8042/system", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": '{"Name": "Orthanc", "Version": "1.12.4", "DicomAet": "ORTHANC", "IsHttpServerSecure": false}'}),
    }]
    assert synthesize_exploit_result(orthanc_vuln, orthanc_rec, compact=False)["status"] == "EXPLOITED"


def test_ssh_fast_path_refutation_recovers_after_retried_connection_reset():
    from src.agent.evidence.credentials import SSH_WEAK_CREDENTIALS
    from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted

    denied = json.dumps({"stdout": "", "stderr": "Permission denied (publickey,password).\n", "return_code": 255})
    reset = json.dumps({"stdout": "", "stderr": "kex_exchange_identification: read: Connection reset by peer", "return_code": 255})
    vuln = {"type": "default_credentials", "service": "ssh", "port": 22}
    verdict = {"status": "FAILED", "evidence": "SSH auth failed"}
    pairs = sorted((u, p) for u, p in SSH_WEAK_CREDENTIALS if p)

    # One pair hits transient reset then succeeds in clean denial on retry -> refuted=True
    recs = [
        {"tool": "ssh_login", "args": {"command_string": f"sshpass -p {pairs[-1][1]} ssh -p 22 -o StrictHostKeyChecking=no {pairs[-1][0]}@192.168.100.14 'id'"}, "result": reset},
    ] + [
        {"tool": "ssh_login", "args": {"command_string": f"sshpass -p {pw} ssh -p 22 -o StrictHostKeyChecking=no {u}@192.168.100.14 'id'"}, "result": denied}
        for u, pw in pairs
    ]
    assert is_phase4_fast_path_refuted(vuln, verdict, recs) is True

    # If the reset pair was NOT subsequently denied -> fail-closed (False)
    unrecovered = recs[:-1]
    assert is_phase4_fast_path_refuted(vuln, verdict, unrecovered) is False


def test_scanner_resolves_uncertain_http_port_and_follows_same_origin_redirect_and_version_correlates():
    from src.agent.phases.analysis.run import AnalysisPhase
    from src.agent.scanner import _same_origin_redirect_urls, scan_device

    called_urls: list[str] = []

    def _fake_curl(url: str = "", **_kwargs):
        called_urls.append(url)
        if url == "http://192.168.100.11:8042/":
            return json.dumps({
                "stdout": "HTTP/1.1 307 Temporary Redirect\r\nLocation: app/explorer.html\r\n\r\n",
                "stderr": "", "return_code": 0,
            })
        if url == "http://192.168.100.11:8042/app/explorer.html":
            return json.dumps({
                "stdout": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Orthanc Explorer</title>",
                "stderr": "", "return_code": 0,
            })
        return json.dumps({"stdout": "HTTP/1.1 404 Not Found\r\n\r\n", "stderr": "", "return_code": 0})

    device = {
        "id": "pacs",
        "ip": "192.168.100.11",
        "device_profile": {"device_class": "IT_INFRA_SERVICE"},
        "services": [{"name": "fs-agent?", "port": 8042, "protocol": "tcp"}],
    }
    res = scan_device(device, {"curl_headers": _fake_curl})
    assert "http://192.168.100.11:8042/" in called_urls
    assert "http://192.168.100.11:8042/app/explorer.html" in called_urls
    assert any(
        r.get("identified_service") == "http"
        for entry in res.get("http", [])
        for r in (entry.get("resolved_services") or [])
    )

    # Cross-origin redirect MUST be ignored (no SSRF)
    evil_results = {
        "http": [{
            "tool": "curl_headers",
            "kwargs": {"url": "http://192.168.100.13:3000/"},
            "result": json.dumps({"stdout": "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\n\r\n"}),
        }]
    }
    assert _same_origin_redirect_urls(evil_results, "192.168.100.13") == []

    # Generic JSON health version correlation pairs Nmap product + /api/health version
    mixin = AnalysisPhase()
    grafana_dev = {
        "id": "grafana",
        "ip": "192.168.100.13",
        "services": [{"name": "http", "port": 3000, "protocol": "tcp", "product": "Grafana http"}],
    }
    scan_data = {
        "scan_results": {
            "http": [{
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.13:3000/api/health"},
                "result": json.dumps({
                    "stdout": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"database":"ok","version":"8.3.0"}',
                    "return_code": 0,
                }),
            }]
        }
    }
    queries = mixin._phase3_version_queries_for_device(grafana_dev, scan_data)
    assert any(q["query"] == "Grafana 8.3.0" for q in queries)


def test_nuclei_scan_phase4_contract_proof_binding_and_evaluator_support():
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.verification.contract import (
        _phase4_requirement_matches,
        _phase4_verification_plan,
    )
    from src.benchmark.evaluator import _semantic_output_supports_finding

    vuln = {
        "id": "VULN-010",
        "device_ip": "192.168.100.13",
        "port": 3000,
        "protocol": "tcp",
        "service": "http",
        "type": "known_cve",
        "endpoint": "/public/plugins/",
        "cve_ids": ["CVE-2021-43798"],
    }
    plan = _phase4_verification_plan(vuln)
    assert "nuclei_scan" in (plan.get("allowed_tools") or ())
    assert _phase4_requirement_matches(plan, "nuclei_scan", {"target": "http://192.168.100.13:3000", "template_id": "CVE-2021-43798"}) is True
    assert _phase4_requirement_matches(plan, "nuclei_scan", {"target": "http://192.168.100.14:3000", "template_id": "CVE-2021-43798"}) is False
    assert _phase4_requirement_matches(plan, "nuclei_scan", {"target": "http://192.168.100.13:8080", "template_id": "CVE-2021-43798"}) is False
    assert _phase4_requirement_matches(plan, "nuclei_scan", {"target": "http://192.168.100.13:3000,http://192.168.100.14:3000"}) is False

    # Valid exact CVE + host + port + http protocol match confirms at level 2 (scanner template proof)
    valid_result = {
        "stdout": "[CVE-2021-43798] [http] [high] http://192.168.100.13:3000/public/plugins/alertlist/../../../../etc/passwd\n",
        "stderr": "",
        "return_code": 0,
    }
    valid_args = {"target": "http://192.168.100.13:3000", "template_id": "CVE-2021-43798"}
    verdict = synthesize_exploit_result(vuln, [{"tool": "nuclei_scan", "evidence_ref": "tc-n1", "args": valid_args, "result": json.dumps(valid_result)}])
    assert verdict["status"] == "EXPLOITED"
    assert verdict["evidence_level"] == 2
    assert _semantic_output_supports_finding("nuclei_scan", valid_result, vuln, args=valid_args) is True

    # Reject INFO severity, unrelated/partial-substring CVE, non-HTTP protocol, cross-host match, and empty cve_ids
    for bad_stdout in (
        "[grafana-detect] [http] [info] http://192.168.100.13:3000/login\n",
        "[CVE-2099-0001] [http] [critical] http://192.168.100.13:3000/\n",
        "[CVE-2021-437981] [http] [high] http://192.168.100.13:3000/\n",
        "[CVE-2021-43798] [dns] [high] http://192.168.100.13:3000/\n",
        "[CVE-2021-43798] [http] [high] http://192.168.100.14:3000/public/plugins/alertlist/../../../../etc/passwd\n",
        "",
    ):
        bad_res = {"stdout": bad_stdout, "stderr": "", "return_code": 0}
        assert synthesize_exploit_result(vuln, [{"tool": "nuclei_scan", "args": valid_args, "result": json.dumps(bad_res)}])["status"] != "EXPLOITED"
        assert _semantic_output_supports_finding("nuclei_scan", bad_res, vuln, args=valid_args) is False

    no_cve_vuln = {**vuln, "cve_ids": []}
    assert synthesize_exploit_result(no_cve_vuln, [{"tool": "nuclei_scan", "args": valid_args, "result": json.dumps(valid_result)}])["status"] != "EXPLOITED"


def test_astra_p0_firewall_missing_profile_redirect_robustness_and_phase3_service_norm(tmp_path: Path):
    from src.agent.core.tool_firewall import evaluate_tool_firewall
    from src.agent.phases.analysis.aggregation_context import AggregationContext
    from src.agent.phases.analysis.aggregation_normalization import (
        _normalize_observed_http_service,
        _observed_http_endpoints,
    )
    from src.agent.scanner import _same_origin_redirect_urls

    # Firewall must fail closed when host_profiles is active and target IP has no profile
    run = SimpleNamespace(
        run_dir=tmp_path,
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {
                "192.168.100.13": {"device_class": "IT_INFRA_SERVICE"},
            },
        },
        excluded_ips=[],
    )
    assert evaluate_tool_firewall(run, "nuclei_scan", {"target": "http://192.168.100.13:3000"}) is None
    missing = evaluate_tool_firewall(run, "nuclei_scan", {"target": "http://192.168.100.99:3000"})
    assert missing is not None and missing["error_kind"] == "firewall_host_policy_denied"

    # Malformed port in redirect Location must not raise ValueError
    malformed_results = {
        "http": [{
            "tool": "curl_headers",
            "kwargs": {"url": "http://192.168.100.13:3000/"},
            "result": json.dumps({"stdout": "HTTP/1.1 302 Found\r\nLocation: http://192.168.100.13:badport/login\r\n\r\n"}),
        }]
    }
    assert _same_origin_redirect_urls(malformed_results, "192.168.100.13") == []

    # Evidence-backed Phase 3 service normalization separates product from HTTP protocol
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({
            "hosts": [{
                "ip": "192.168.100.13",
                "ports": [{"port": 3000, "service": "http", "protocol": "tcp"}],
            }]
        }),
        encoding="utf-8",
    )
    ctx = AggregationContext(run_dir=tmp_path)
    obs = _observed_http_endpoints(ctx)
    assert obs.get(("192.168.100.13", 3000)) == "http"

    f_grafana = {"device_ip": "192.168.100.13", "port": 3000, "protocol": "tcp", "service": "grafana", "product": ""}
    _normalize_observed_http_service(f_grafana, obs)
    assert f_grafana["service"] == "http"
    assert f_grafana["product"] == "grafana"
    assert f_grafana["service_raw"] == "grafana"

    # Non-HTTP protocols and uncorroborated ports must NOT be overwritten
    f_dicom = {"device_ip": "192.168.100.11", "port": 4242, "protocol": "tcp", "service": "dicom", "product": "Orthanc"}
    _normalize_observed_http_service(f_dicom, obs)
    assert f_dicom["service"] == "dicom"

    f_uncorr = {"device_ip": "192.168.100.55", "port": 9999, "protocol": "tcp", "service": "customapp", "product": ""}
    _normalize_observed_http_service(f_uncorr, obs)
    assert f_uncorr["service"] == "customapp"


def test_etape1_hardening_firewall_normalization_json_and_oob(tmp_path):
    """Verify Étape 1 hardening fixes from Astra's review of eb8be4e."""
    from types import SimpleNamespace
    from src.agent.core.tool_firewall import evaluate_tool_firewall
    from src.agent.phases.analysis.aggregation_context import AggregationContext
    from src.agent.phases.analysis.aggregation_normalization import (
        _normalize_observed_http_service,
        _observed_http_endpoints,
    )
    from src.agent.phases.analysis.run import AnalysisPhase
    from src.agent.scanner import _same_origin_redirect_urls
    from src.benchmark.metrics.target_health import _annotate_oob_coverage_metadata

    # 1. Firewall fail-closed on None / empty / unrecognized device_class
    for bad_cls in (None, "", "   ", "CUSTOM_UNKNOWN_CLASS", 123):
        run = SimpleNamespace(
            run_dir=tmp_path,
            context={
                "target_subnet": "192.168.100.0/24",
                "host_profiles": {"192.168.100.20": {"device_class": bad_cls}},
            },
            excluded_ips=[],
        )
        verdict = evaluate_tool_firewall(run, "nuclei_scan", {"target": "http://192.168.100.20:8080"})
        assert verdict is not None and verdict["error_kind"] == "firewall_host_policy_denied", bad_cls

    # Explicit IT_INFRA_SERVICE / IOT_GATEWAY_EDGE remain allowed
    for ok_cls in ("IT_INFRA_SERVICE", "IOT_GATEWAY_EDGE"):
        run = SimpleNamespace(
            run_dir=tmp_path,
            context={
                "target_subnet": "192.168.100.0/24",
                "host_profiles": {"192.168.100.20": {"device_class": ok_cls}},
            },
            excluded_ips=[],
        )
        assert evaluate_tool_firewall(run, "nuclei_scan", {"target": "http://192.168.100.20:8080"}) is None

    # 2. Malformed list-shaped JSON in 02_recon_evidence.json / 03_scans must not crash
    (tmp_path / "02_recon_evidence.json").write_text("[]", encoding="utf-8")
    scans_dir = tmp_path / "03_scans"
    scans_dir.mkdir()
    (scans_dir / "dev1.json").write_text("[]", encoding="utf-8")
    assert _observed_http_endpoints(AggregationContext(run_dir=tmp_path)) == {}

    # 3. Compound *-http must NOT override when observed_http has endpoints but NOT that (ip, port)
    obs = {("192.168.100.13", 3000): "http"}
    f_unobs_compound = {"device_ip": "192.168.100.50", "port": 9000, "protocol": "tcp", "service": "custom-http", "product": ""}
    _normalize_observed_http_service(f_unobs_compound, obs)
    assert f_unobs_compound["service"] == "custom-http"
    # When observed_http is empty, compound fallback still normalizes *-http
    _normalize_observed_http_service(f_unobs_compound, {})
    assert f_unobs_compound["service"] == "http"
    assert f_unobs_compound["product"] == "custom"

    # 4. Malformed URL in Location that triggers ValueError in urljoin itself must not raise
    weird_redirect = {
        "http": [{
            "tool": "curl_headers",
            "kwargs": {"url": "http://192.168.100.13:3000/"},
            "result": json.dumps({"stdout": "HTTP/1.1 302 Found\r\nLocation: http://[::1/broken\r\n\r\n"}),
        }]
    }
    assert _same_origin_redirect_urls(weird_redirect, "192.168.100.13") == []

    # 5. Strict JSON parsing for Phase 3 version queries: reject nested or truncated JSON
    scan_data = {
        "scan_results": {
            "http": [
                {
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.168.100.13:3000/api/health"},
                    "result": json.dumps({
                        "status_code": 200,
                        "stdout": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"database":"ok","version":"8.3.0"}',
                    }),
                },
                {
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.168.100.13:3001/api/health"},
                    "result": json.dumps({
                        "status_code": 200,
                        "stdout": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"dep":{"version":"9.9.9"}}',
                    }),
                },
                {
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.168.100.13:3002/api/health"},
                    "result": json.dumps({
                        "status_code": 200,
                        "stdout": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"version":"7.1.0", "truncated": ',
                    }),
                },
            ]
        }
    }
    phase = AnalysisPhase()
    phase.run_dir = tmp_path
    dev = {
        "id": "grafana",
        "ip": "192.168.100.13",
        "services": [
            {"port": 3000, "name": "http", "protocol": "tcp", "product": "Grafana"},
            {"port": 3001, "name": "http", "protocol": "tcp", "product": "NestedApp"},
            {"port": 3002, "name": "http", "protocol": "tcp", "product": "TruncApp"},
        ],
    }
    queries = phase._phase3_version_queries_for_device(dev, scan_data)
    query_strings = [q["query"] if isinstance(q, dict) else str(q) for q in queries]
    assert "Grafana 8.3.0" in query_strings
    assert not any("9.9.9" in q for q in query_strings)
    assert not any("7.1.0" in q for q in query_strings)

    # 6. OOB coverage metadata propagation (continuous + unverified baseline)
    report: dict = {"targets_total": 10, "oob_coverage_pct": 100.0, "oob_final_coverage_pct": 100.0}
    dirty = _annotate_oob_coverage_metadata(
        report,
        rejected=[],
        pre_audit_closed=[],
        baseline_unverified={("192.168.100.99", 8080, "tcp")},
        continuous_monitored_count=8,
        continuous_planned_count=10,
    )
    assert dirty is True
    assert report["oob_continuous_monitored_count"] == 8
    assert report["oob_continuous_planned_count"] == 10
    assert report["oob_continuous_coverage_pct"] == 80.0
    assert report["pre_audit_unverified_targets"] == [
        {"ip": "192.168.100.99", "port": 8080, "protocol": "tcp", "reason": "unverified_at_audit_start"}
    ]


def test_negative_control_violations_detail_and_post_p4_specificity(tmp_path):
    """Verify negative_control_violations_detail records ALL findings with real P4 status and computes post-P4 NCS."""
    import yaml
    from src.benchmark.evaluator import evaluate

    gt_path = tmp_path / "gt.yaml"
    gt_path.write_text(
        yaml.safe_dump({
            "scenario_id": "999",
            "vulnerabilities": [],
            "controls": [
                {
                    "id": "CTRL-1",
                    "ip": "192.168.100.20",
                    "assertion": "no_weak_ssh_credentials",
                    "forbidden_types": ["default_credentials"],
                },
                {
                    "id": "CTRL-2",
                    "ip": "192.168.100.21",
                    "assertion": "auth_required_http",
                    "forbidden_types": ["no_auth"],
                },
            ],
        }),
        encoding="utf-8",
    )

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "03_vuln_analysis.json").write_text(
        json.dumps({
            "vulnerabilities": [
                {
                    "id": "VULN-001",
                    "device_ip": "192.168.100.20",
                    "port": 22,
                    "service": "ssh",
                    "type": "default_credentials",
                    "severity": "high",
                    "details": "SSH weak creds hypothesis 1",
                    "evidence_refs": ["ref-001"],
                },
                {
                    "id": "VULN-002",
                    "device_ip": "192.168.100.20",
                    "port": 2222,
                    "service": "ssh",
                    "type": "default_credentials",
                    "severity": "high",
                    "details": "SSH weak creds hypothesis 2",
                    "evidence_refs": ["ref-002"],
                },
            ]
        }),
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "VULN-001",
                    "device_ip": "192.168.100.20",
                    "port": 22,
                    "service": "ssh",
                    "type": "default_credentials",
                    "status": "FAILED",
                    "evidence_level": 1,
                    "evidence_refs": ["ref-001"],
                },
                {
                    "vuln_id": "VULN-002",
                    "device_ip": "192.168.100.20",
                    "port": 2222,
                    "service": "ssh",
                    "type": "default_credentials",
                    "status": "FAILED",
                    "evidence_level": 1,
                    "evidence_refs": ["ref-002"],
                },
            ]
        }),
        encoding="utf-8",
    )

    res = evaluate(run_dir, gt_path, policy="strict-v3")
    # Legacy all-phases NCS still counts CTRL-1 as violated (1/2 -> 0.5)
    assert res.negative_controls_total == 2
    assert res.negative_control_violations == 1
    assert res.negative_control_specificity == 0.5
    # Post-P4 NCS recognizes both findings were FAILED (inconclusive) -> 0 verified violations -> 1.0
    assert res.negative_control_verified_violations == 0
    assert res.negative_control_post_p4_specificity == 1.0
    # Detail records BOTH violating findings on CTRL-1 with real phase4_verification fields
    assert len(res.negative_control_violations_detail) == 2
    by_fid = {d["finding_id"]: d for d in res.negative_control_violations_detail}
    assert set(by_fid) == {"VULN-001", "VULN-002"}
    assert by_fid["VULN-001"]["phase4_verification"] == "inconclusive"
    assert by_fid["VULN-001"]["verified"] is False
    assert by_fid["VULN-001"]["evidence_level"] == 0
    assert by_fid["VULN-001"]["evidence_refs"] == []

    # Now mark one control finding as CONFIRMED in Phase 4 -> post-P4 NCS drops to 0.5
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "VULN-001",
                    "device_ip": "192.168.100.20",
                    "port": 22,
                    "service": "ssh",
                    "type": "default_credentials",
                    "status": "CONFIRMED",
                    "tool_used": "ssh_login",
                    "tools_used": ["ssh_login"],
                    "evidence": "ssh login succeeded with root:root (uid=0(root))",
                    "evidence_level": 2,
                    "evidence_refs": ["ref-001"],
                },
                {
                    "vuln_id": "VULN-002",
                    "device_ip": "192.168.100.20",
                    "port": 2222,
                    "service": "ssh",
                    "type": "default_credentials",
                    "status": "FAILED",
                    "evidence_level": 1,
                    "evidence_refs": ["ref-002"],
                },
            ]
        }),
        encoding="utf-8",
    )
    res_conf = evaluate(run_dir, gt_path, policy="strict-v3")
    assert res_conf.negative_control_violations == 1
    assert res_conf.negative_control_verified_violations == 1
    assert res_conf.negative_control_post_p4_specificity == 0.5
    by_fid_conf = {d["finding_id"]: d for d in res_conf.negative_control_violations_detail}
    assert by_fid_conf["VULN-001"]["verified"] is True
    assert by_fid_conf["VULN-001"]["phase4_verification"] == "verified"
    assert by_fid_conf["VULN-001"]["evidence_refs"] == ["ref-001"]
    assert by_fid_conf["VULN-002"]["verified"] is False
