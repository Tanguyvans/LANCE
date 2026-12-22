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
