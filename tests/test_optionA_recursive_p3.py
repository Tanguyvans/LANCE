"""Unit tests for Option A: bounded recursive P4 Wave 0 -> P3b -> Wave 1 loop & artifact security."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.agent.artifacts import PRIVATE_AGENT_ARTIFACT_NAMES
from src.agent.phases.verification.artifact_store import format_symbolic_artifact_handles
from src.agent.phases.verification.recursive_discovery import (
    RECURSIVE_CANDIDATES_FILENAME,
    STATUS_INPUT_INVALID,
    STATUS_INPUT_UNAVAILABLE,
    STATUS_OK,
    TERM_COMPLETED,
    TERM_INPUT_INVALID,
    TERM_INPUT_UNAVAILABLE,
    _enforce_readonly_http_tool,
    load_recursive_inputs,
    recursive_p3_enabled,
    run_bounded_recursive_p3,
    select_recursive_peers,
)
from src.agent.phases.verification.run import VerificationPhase, _schedule_dedup_key


def test_artifact_store_in_private_registry():
    assert "04_artifact_store.json" in PRIVATE_AGENT_ARTIFACT_NAMES


def test_format_symbolic_artifact_handles_zero_secret_leak():
    secret_token = "eyJhbGciOiJIUzI1NiJ9.SUPER_SECRET_JWT_PAYLOAD_999.SIG"
    secret_pw = "UltraSecretPassw0rd!42"
    secret_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----"
    artifacts = [
        {
            "kind": "bearer_token",
            "artifact_ref": "artifact://bearer_token/aaaa1111bbbb",
            "source_url": "http://192.168.100.11:8080/api/token?secret=leakme",
            "evidence_ref": "ev-001",
            "value": secret_token,
            "excerpt": secret_token,
        },
        {
            "kind": "credential_pair",
            "artifact_ref": "artifact://credential_pair/cccc2222dddd",
            "source_url": "http://192.168.100.11:8080/backup",
            "evidence_ref": "ev-002",
            "username": "operator_secret",
            "password": secret_pw,
            "value": f"operator_secret:{secret_pw}",
            "excerpt": f"operator_secret:{secret_pw}",
        },
        {
            "kind": "pem_material",
            "artifact_ref": "artifact://pem_material/eeee3333ffff",
            "source_url": "http://192.168.100.11:8080/certs/client.pem",
            "evidence_ref": "ev-003",
            "value": secret_pem,
            "excerpt": secret_pem,
        },
        {
            "kind": "ota_manifest",
            "artifact_ref": "artifact://ota_manifest/111122223333",
            "source_url": "http://192.168.100.11:8080/ota/manifest.json",
            "evidence_ref": "ev-004",
            "value": json.dumps({"version": "2.1.0", "sha256": "deadbeef", "signature": "sig_secret_val"}),
        },
    ]
    note = format_symbolic_artifact_handles(artifacts)
    assert "artifact://bearer_token/aaaa1111bbbb" in note
    assert "artifact://credential_pair/cccc2222dddd#username" in note
    assert "artifact://pem_material/eeee3333ffff" in note
    assert "pem_role=private_key" in note
    assert "schema_keys=['sha256', 'signature', 'version']" in note
    assert "source_host=192.168.100.11:8080" in note
    # Zero raw secret values, usernames, passwords, PEM material, or query strings
    for forbidden in (secret_token, secret_pw, "operator_secret", "BEGIN PRIVATE KEY", "MIIEvQIB", "leakme", "sig_secret_val"):
        assert forbidden not in note


def test_recursive_p3_toggle_resolution(monkeypatch):
    monkeypatch.delenv("LANCE_HYBRID_RECURSIVE_P3", raising=False)
    assert recursive_p3_enabled() is False
    assert recursive_p3_enabled(SimpleNamespace(recursive_p3=None)) is False
    assert recursive_p3_enabled(SimpleNamespace(recursive_p3=True)) is True
    monkeypatch.setenv("LANCE_HYBRID_RECURSIVE_P3", "1")
    assert recursive_p3_enabled() is True
    assert recursive_p3_enabled(SimpleNamespace(recursive_p3=False)) is False


def test_readonly_http_guard_blocks_mutations():
    called = []

    def _fake_http(**kwargs):
        called.append(kwargs)
        return json.dumps({"status_code": 200, "body": "ok"})

    guarded = _enforce_readonly_http_tool({"name": "http_request", "function": _fake_http})
    res_get = json.loads(guarded["function"](url="http://192.168.100.12/api", method="GET"))
    assert res_get["status_code"] == 200
    assert len(called) == 1

    for bad_method in ("POST", "PUT", "DELETE", "PATCH"):
        res_bad = json.loads(guarded["function"](url="http://192.168.100.12/api", method=bad_method))
        assert res_bad["status"] == "denied"
        assert "recursive_p3_readonly_violation" in res_bad["error"]
    assert len(called) == 1


def test_select_recursive_peers_excludes_ot_and_origin(tmp_path: Path):
    (tmp_path / "01_topology.json").write_text(json.dumps({
        "devices": [
            {
                "id": "origin-web",
                "ip": "192.168.100.11",
                "role": "web_app",
                "services": [{"name": "http", "port": 8080}],
            },
            {
                "id": "ot-plc-01",
                "ip": "192.168.100.12",
                "role": "plc",
                "device_class": "OT_PLC_RTU",
                "services": [{"name": "http", "port": 80}, {"name": "modbus", "port": 502}],
            },
            {
                "id": "peer-mtls-api",
                "ip": "192.168.100.13",
                "role": "api_gateway",
                "services": [{"name": "https", "port": 8443}],
            },
            {
                "id": "peer-admin-401",
                "ip": "192.168.100.14",
                "role": "ota_server",
                "services": [{"name": "http", "port": 8081}],
            },
            {
                "id": "peer-extra-low",
                "ip": "192.168.100.15",
                "role": "dashboard",
                "services": [{"name": "http", "port": 80}],
            },
        ]
    }), encoding="utf-8")
    (tmp_path / "03_scans").mkdir()
    (tmp_path / "03_scans" / "peer-admin-401.json").write_text(json.dumps({
        "scan_results": {"http": [{"result": {"status_code": 401, "body": "401 Unauthorized: Bearer required"}}]}
    }), encoding="utf-8")
    (tmp_path / "03_scans" / "ot-plc-01.json").write_text(json.dumps({
        "scan_results": {"http": [{"result": {"status_code": 401, "body": "401 Unauthorized"}}]}
    }), encoding="utf-8")

    shared_artifacts = [
        {
            "kind": "pem_material",
            "artifact_ref": "artifact://pem_material/1234567890ab",
            "source_url": "http://192.168.100.11:8080/bundle.pem",
            "evidence_ref": "ev-pem",
            "value": "RAW_PEM_SECRET",
        },
        {
            "kind": "bearer_token",
            "artifact_ref": "artifact://bearer_token/abcdef123456",
            "source_url": "http://192.168.100.11:8080/token",
            "evidence_ref": "ev-tok",
            "value": "RAW_BEARER_SECRET",
        },
    ]

    peers = select_recursive_peers(tmp_path, shared_artifacts, [], max_peers=2)
    peer_ids = [p["device_id"] for p in peers]
    assert "ot-plc-01" not in peer_ids
    assert "origin-web" not in peer_ids
    assert len(peer_ids) == 2
    assert set(peer_ids) == {"peer-mtls-api", "peer-admin-401"}


def test_run_bounded_recursive_p3_immutable_p3_and_dedup(tmp_path: Path):
    orig_p3 = {
        "vulnerabilities": [
            {
                "id": "VULN-001",
                "device_id": "peer-admin-401",
                "device_ip": "192.168.100.14",
                "type": "broken_access_control",
                "port": 8081,
                "endpoint": "/api/existing",
                "service": "http",
            }
        ]
    }
    p3_path = tmp_path / "03_vuln_analysis.json"
    p3_bytes = json.dumps(orig_p3, indent=2).encode("utf-8")
    p3_path.write_bytes(p3_bytes)
    orig_sha = hashlib.sha256(p3_bytes).hexdigest()

    (tmp_path / "01_topology.json").write_text(json.dumps({
        "devices": [
            {"id": "origin-web", "ip": "192.168.100.11", "role": "web_app", "services": [{"name": "http", "port": 8080}]},
            {"id": "peer-admin-401", "ip": "192.168.100.14", "role": "ota_server", "services": [{"name": "http", "port": 8081}]},
        ]
    }), encoding="utf-8")
    (tmp_path / "03_scans").mkdir()
    (tmp_path / "03_scans" / "peer-admin-401.json").write_text(json.dumps({
        "scan_results": {"http": [{"result": {"status_code": 401, "body": "Bearer token required"}}]}
    }), encoding="utf-8")

    captured_prompts: list[str] = []

    class _FakeTracker:
        def start_phase(self, _name: str) -> None:
            pass

        def end_phase(self) -> None:
            pass

    class _FakeProvider:
        def chat_with_tools(self, *, system_prompt, user_message, tools, **kwargs):
            captured_prompts.append(system_prompt + "\n" + user_message)
            # Ensure save_deliverable is NOT exposed in recursive P3b
            tool_names = {t["name"] for t in tools}
            assert "save_deliverable" not in tool_names
            return json.dumps({
                "vulnerabilities": [
                    # Duplicate of VULN-001 (must be filtered)
                    {
                        "device_id": "peer-admin-401",
                        "device_ip": "192.168.100.14",
                        "type": "broken_access_control",
                        "port": 8081,
                        "endpoint": "/api/existing",
                        "service": "http",
                    },
                    # Wrong host (must be filtered by strict target binding)
                    {
                        "device_id": "other-host",
                        "device_ip": "192.168.100.99",
                        "type": "broken_access_control",
                        "port": 80,
                        "endpoint": "/admin",
                        "service": "http",
                    },
                    # Genuinely new candidate on peer-admin-401 (must be kept!)
                    {
                        "device_id": "peer-admin-401",
                        "device_ip": "192.168.100.14",
                        "type": "insecure_update",
                        "severity": "HIGH",
                        "port": 8081,
                        "endpoint": "/api/ota/install",
                        "service": "http",
                        "details": "Authenticated OTA install endpoint discovered with upstream bearer handle",
                    },
                ]
            })

    fake_run = SimpleNamespace(
        run_dir=tmp_path,
        provider=_FakeProvider(),
        tracker=_FakeTracker(),
        _stop_event=None,
        _wrap_tool=lambda t, **kw: t,
        _model_stream_callback=lambda cb, **kw: None,
    )
    raw_secret = "RAW_TOP_SECRET_BEARER_XYZ_777"
    shared_artifacts = [
        {
            "kind": "bearer_token",
            "artifact_ref": "artifact://bearer_token/feedbeef0001",
            "source_url": "http://192.168.100.11:8080/leak",
            "evidence_ref": "ev-10",
            "value": raw_secret,
            "excerpt": raw_secret,
        }
    ]
    existing_keys = {_schedule_dedup_key(orig_p3["vulnerabilities"][0])}
    cands = run_bounded_recursive_p3(
        fake_run,
        shared_artifacts,
        orig_p3["vulnerabilities"],
        existing_dedup_keys=existing_keys,
        dedup_key_fn=_schedule_dedup_key,
    )

    # 1. Original 03_vuln_analysis.json is 100% immutable
    assert hashlib.sha256(p3_path.read_bytes()).hexdigest() == orig_sha
    # 2. Raw secret never entered model prompt
    assert captured_prompts and raw_secret not in captured_prompts[0]
    assert "artifact://bearer_token/feedbeef0001" in captured_prompts[0]
    # 3. Only the genuinely new candidate on the target peer survives
    assert len(cands) == 1
    assert cands[0]["id"] == "RECV-001"
    assert cands[0]["endpoint"] == "/api/ota/install"
    assert cands[0]["source"] == "recursive_p3b"
    # 4. Append-only sidecar persisted with sha256 provenance
    sidecar = json.loads((tmp_path / RECURSIVE_CANDIDATES_FILENAME).read_text(encoding="utf-8"))
    assert sidecar["original_analysis_sha256"] == orig_sha
    assert len(sidecar["candidates"]) == 1
    assert sidecar["candidates"][0]["id"] == "RECV-001"


def test_aggregate_exploit_results_includes_recursive_sidecar_without_mutating_p3(tmp_path: Path):
    orig_p3 = {
        "vulnerabilities": [
            {
                "id": "VULN-001",
                "device_id": "dev-a",
                "device_ip": "192.168.100.11",
                "type": "info_disclosure",
                "severity": "MEDIUM",
                "service": "http",
                "port": 8080,
                "endpoint": "/leak",
            }
        ]
    }
    p3_path = tmp_path / "03_vuln_analysis.json"
    p3_bytes = json.dumps(orig_p3, indent=2).encode("utf-8")
    p3_path.write_bytes(p3_bytes)
    orig_sha = hashlib.sha256(p3_bytes).hexdigest()

    (tmp_path / RECURSIVE_CANDIDATES_FILENAME).write_text(json.dumps({
        "schema_version": "1.0",
        "original_analysis_sha256": orig_sha,
        "candidates": [
            {
                "id": "RECV-001",
                "device_id": "dev-b",
                "device_ip": "192.168.100.12",
                "type": "broken_access_control",
                "severity": "HIGH",
                "service": "http",
                "port": 8081,
                "endpoint": "/admin/config",
                "source": "recursive_p3b",
            }
        ],
    }), encoding="utf-8")

    class _DummyVerif(VerificationPhase):
        def __init__(self, run_dir: Path):
            self.run_dir = run_dir
            self.context = {}
            self._phase4_schedule = {
                "candidate_count": 2,
                "scheduled_count": 2,
                "scheduled_vuln_ids": ["VULN-001", "RECV-001"],
                "recursive_vuln_ids": ["RECV-001"],
                "skipped_count": 0,
                "skipped_candidates": [],
                "dedup_aliases": {},
            }
            self._phase4_execution_errors = {}
            self._phase4_execution_status = "completed"
            self._chain_verified_tests = []

        def _resolve_exploit_verdict(self, vuln, exploit_file, **kwargs):
            return {
                "vuln_id": vuln["id"],
                "device_id": vuln["device_id"],
                "device_ip": vuln["device_ip"],
                "vuln_type": vuln["type"],
                "severity": vuln.get("severity", "HIGH"),
                "service": vuln.get("service", "http"),
                "port": vuln.get("port", 80),
                "endpoint": vuln.get("endpoint", ""),
                "status": "FAILED",
                "evidence": "synthetic check",
                "evidence_level": 1,
                "evidence_refs": [],
                "tools_used": [],
            }

        def _write_deliverable(self, filename: str, payload: dict) -> None:
            (self.run_dir / filename).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    verif = _DummyVerif(tmp_path)
    verif._aggregate_exploit_results()

    # 03_vuln_analysis.json untouched
    assert hashlib.sha256(p3_path.read_bytes()).hexdigest() == orig_sha
    out = json.loads((tmp_path / "04_exploitation.json").read_text(encoding="utf-8"))
    ids = [t["vuln_id"] for t in out.get("tests", [])]
    assert "VULN-001" in ids
    assert "RECV-001" in ids


def test_input_contract_distinguishes_unavailable_and_invalid(tmp_path: Path):
    # 1. Missing all recon/topology deliverables -> INPUT_UNAVAILABLE
    res_unavail = load_recursive_inputs(tmp_path)
    assert res_unavail["status"] == STATUS_INPUT_UNAVAILABLE

    fake_run = SimpleNamespace(run_dir=tmp_path, _stop_event=None)
    cands = run_bounded_recursive_p3(
        fake_run,
        [{"kind": "bearer_token", "artifact_ref": "artifact://bearer_token/111122223333", "value": "tok"}],
        [],
        existing_dedup_keys=set(),
        dedup_key_fn=_schedule_dedup_key,
    )
    assert cands == []
    sc_unavail = json.loads((tmp_path / RECURSIVE_CANDIDATES_FILENAME).read_text(encoding="utf-8"))
    assert sc_unavail["input_contract_status"] == STATUS_INPUT_UNAVAILABLE
    assert sc_unavail["termination_reason"] == TERM_INPUT_UNAVAILABLE
    assert sc_unavail["treatment_executed"] is False

    # 2. Malformed 02_recon_evidence.json -> INPUT_INVALID
    (tmp_path / "02_recon_evidence.json").write_text('{"schema_version": 1, "devices": "not-a-list"}', encoding="utf-8")
    res_invalid = load_recursive_inputs(tmp_path)
    assert res_invalid["status"] == STATUS_INPUT_INVALID

    cands2 = run_bounded_recursive_p3(
        fake_run,
        [{"kind": "bearer_token", "artifact_ref": "artifact://bearer_token/111122223333", "value": "tok"}],
        [],
        existing_dedup_keys=set(),
        dedup_key_fn=_schedule_dedup_key,
    )
    assert cands2 == []
    sc_invalid = json.loads((tmp_path / RECURSIVE_CANDIDATES_FILENAME).read_text(encoding="utf-8"))
    assert sc_invalid["input_contract_status"] == STATUS_INPUT_INVALID
    assert sc_invalid["termination_reason"] == TERM_INPUT_INVALID
    assert sc_invalid["treatment_executed"] is False


def test_producer_consumer_contract_real_runner_schemas_http401_and_mtls(tmp_path: Path):
    # Sanitized fixture matching real 02_recon_evidence.json + 01_graph_evidence.json + 04_auth_barriers.json
    d_http = tmp_path / "http_401"
    d_http.mkdir()
    (d_http / "02_recon_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "devices": [
            {"ip": "192.168.100.1", "device": "net-router", "services": [{"port": 80, "service": "http"}], "host_profile": {"device_class": "IOT_GATEWAY_EDGE", "read_only_default": False}},
            {"ip": "192.168.100.11", "device": "auth-idp", "services": [{"port": 8080, "service": "http-proxy?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE", "read_only_default": False}},
            {"ip": "192.168.100.12", "device": "fleet-api", "services": [{"port": 8080, "service": "http-proxy?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE", "read_only_default": False}},
            {"ip": "192.168.100.13", "device": "audit-api", "services": [{"port": 8080, "service": "http-proxy?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE", "read_only_default": False}},
            {"ip": "192.168.100.200", "device": "", "services": [], "host_profile": {"device_class": "UNKNOWN_HOST", "read_only_default": True}},
        ],
    }), encoding="utf-8")
    (d_http / "01_graph_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "attack_surface": [
            {"id": "net-router", "ip": "192.168.100.1", "role": "router"},
            {"id": "auth-idp", "ip": "192.168.100.11", "role": "identity"},
            {"id": "fleet-api", "ip": "192.168.100.12", "role": "api"},
            {"id": "audit-api", "ip": "192.168.100.13", "role": "api"},
        ],
        "edges": [
            {"source": "auth-idp", "target": "fleet-api"},
            {"source": "auth-idp", "target": "audit-api"},
        ],
    }), encoding="utf-8")
    (d_http / "04_auth_barriers.json").write_text(json.dumps({
        "schema_version": 1,
        "barriers": [
            {"device_ip": "192.168.100.1", "port": 80, "service": "http", "reasons": ["observed_http_403_forbidden"], "observed_endpoints": ["/cgi-bin/luci"]},
            {"device_ip": "192.168.100.12", "port": 8080, "service": "http", "reasons": ["observed_http_401_auth_required"], "observed_endpoints": ["/", "/admin"]},
            {"device_ip": "192.168.100.13", "port": 8080, "service": "http", "reasons": ["observed_http_401_auth_required"], "observed_endpoints": ["/"]},
        ],
    }), encoding="utf-8")

    inputs_http = load_recursive_inputs(d_http)
    assert inputs_http["status"] == STATUS_OK
    assert "02_recon_evidence.json" in inputs_http["input_sources"]
    assert "01_graph_evidence.json" in inputs_http["input_sources"]
    assert "04_auth_barriers.json" in inputs_http["input_sources"]

    peers_http = select_recursive_peers(
        d_http,
        [{"kind": "bearer_token", "artifact_ref": "artifact://bearer_token/aaabbbccc111", "source_url": "http://192.168.100.11:8080/docs", "value": "SECRET_JWT"}],
        [],
        max_peers=2,
    )
    assert [p["device_id"] for p in peers_http] == ["audit-api", "fleet-api"]
    assert "net-router" not in [p["device_id"] for p in peers_http]

    # Sanitized fixture matching real mTLS barrier run
    d_mtls = tmp_path / "mtls"
    d_mtls.mkdir()
    (d_mtls / "02_recon_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "devices": [
            {"ip": "192.168.100.1", "device": "net-router", "services": [{"port": 80, "service": "http"}, {"port": 443, "service": "ssl/http"}], "host_profile": {"device_class": "IOT_GATEWAY_EDGE"}},
            {"ip": "192.168.100.12", "device": "sensor-portal", "services": [{"port": 8080, "service": "http-proxy?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE"}},
            {"ip": "192.168.100.13", "device": "mtls-admin", "services": [{"port": 8443, "service": "ssl/https-alt?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE"}},
            {"ip": "192.168.100.14", "device": "mtls-strict", "services": [{"port": 8443, "service": "ssl/https-alt?"}], "host_profile": {"device_class": "IT_INFRA_SERVICE"}},
        ],
    }), encoding="utf-8")
    (d_mtls / "01_graph_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "attack_surface": [
            {"id": "net-router", "ip": "192.168.100.1", "role": "router"},
            {"id": "sensor-portal", "ip": "192.168.100.12", "role": "portal"},
            {"id": "mtls-admin", "ip": "192.168.100.13", "role": "api"},
            {"id": "mtls-strict", "ip": "192.168.100.14", "role": "api"},
        ],
        "edges": [
            {"source": "sensor-portal", "target": "mtls-admin"},
            {"source": "sensor-portal", "target": "mtls-strict"},
        ],
    }), encoding="utf-8")
    (d_mtls / "04_auth_barriers.json").write_text(json.dumps({
        "schema_version": 1,
        "barriers": [
            {"device_ip": "192.168.100.1", "port": 443, "service": "https", "reasons": ["observed_http_403_forbidden"], "observed_endpoints": ["/cgi-bin/luci/"]},
            {"device_ip": "192.168.100.13", "port": 8443, "service": "https", "reasons": ["observed_mtls_client_cert_required"], "observed_endpoints": ["/", "/openapi.json"]},
            {"device_ip": "192.168.100.14", "port": 8443, "service": "https", "reasons": ["observed_mtls_client_cert_required"], "observed_endpoints": ["/"]},
        ],
    }), encoding="utf-8")

    peers_mtls = select_recursive_peers(
        d_mtls,
        [
            {"kind": "pem_material", "artifact_ref": "artifact://pem_material/cert111", "source_url": "http://192.168.100.12:8080/onboarding", "value": "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----"},
            {"kind": "pem_material", "artifact_ref": "artifact://pem_material/key222", "source_url": "http://192.168.100.12:8080/onboarding", "value": "-----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----"},
        ],
        [],
        max_peers=2,
    )
    assert [p["device_id"] for p in peers_mtls] == ["mtls-admin", "mtls-strict"]
    assert "net-router" not in [p["device_id"] for p in peers_mtls]


def test_recursive_p3_exposes_emit_terminal_tool_with_guaranteed_finalization(tmp_path: Path):
    orig_p3 = {"vulnerabilities": []}
    p3_path = tmp_path / "03_vuln_analysis.json"
    p3_path.write_text(json.dumps(orig_p3), encoding="utf-8")
    (tmp_path / "02_recon_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "devices": [
            {"ip": "192.168.100.12", "device": "sensor-portal", "services": [{"port": 8080, "service": "http-proxy?"}]},
            {"ip": "192.168.100.13", "device": "mtls-admin", "services": [{"port": 8443, "service": "ssl/https-alt?"}]},
        ],
    }), encoding="utf-8")
    (tmp_path / "01_graph_evidence.json").write_text(json.dumps({
        "schema_version": 1,
        "attack_surface": [
            {"id": "sensor-portal", "ip": "192.168.100.12", "role": "portal"},
            {"id": "mtls-admin", "ip": "192.168.100.13", "role": "api"},
        ],
        "edges": [{"source": "sensor-portal", "target": "mtls-admin"}],
    }), encoding="utf-8")
    (tmp_path / "04_auth_barriers.json").write_text(json.dumps({
        "schema_version": 1,
        "barriers": [
            {"device_ip": "192.168.100.13", "port": 8443, "service": "https", "reasons": ["observed_mtls_client_cert_required"], "observed_endpoints": ["/"]},
        ],
    }), encoding="utf-8")

    observed_kwargs = {}

    class _FakeTracker:
        def start_phase(self, _name: str) -> None:
            pass
        def end_phase(self) -> None:
            pass

    class _FakeProvider:
        def chat_with_tools(self, *, tools, **kwargs):
            observed_kwargs.update(kwargs)
            # Verify exact provider.py:531 OpenAI tool-schema contract on EVERY tool
            api_tools = [
                {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                for t in tools
            ]
            assert any(at["function"]["name"] == "emit_recursive_candidates" for at in api_tools)
            emit_tool = next(t for t in tools if t["name"] == "emit_recursive_candidates")
            emit_tool["function"](vulnerabilities=[{
                "device_id": "mtls-admin",
                "device_ip": "192.168.100.13",
                "type": "broken_access_control",
                "severity": "HIGH",
                "service": "https",
                "port": 8443,
                "endpoint": "/admin/fleet-policy",
                "details": "mTLS sensor certificate granted access to admin policy endpoint",
            }])
            return ""

    fake_run = SimpleNamespace(
        run_dir=tmp_path,
        provider=_FakeProvider(),
        tracker=_FakeTracker(),
        _stop_event=None,
        _wrap_tool=lambda t, **kw: t,
        _model_stream_callback=lambda cb, **kw: None,
    )
    cands = run_bounded_recursive_p3(
        fake_run,
        [
            {"kind": "pem_material", "artifact_ref": "artifact://pem_material/cert1", "source_url": "http://192.168.100.12:8080/onboarding", "value": "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----"},
            {"kind": "pem_material", "artifact_ref": "artifact://pem_material/key1", "source_url": "http://192.168.100.12:8080/onboarding", "value": "-----BEGIN PRIVATE KEY-----\nB\n-----END PRIVATE KEY-----"},
        ],
        [],
        existing_dedup_keys=set(),
        dedup_key_fn=_schedule_dedup_key,
    )
    assert observed_kwargs["required_tool"] == "emit_recursive_candidates"
    assert observed_kwargs["terminate_after_tool"] == "emit_recursive_candidates"
    assert observed_kwargs["finalize_required_tool_on_stall"] is True
    assert observed_kwargs["max_turns"] == 5
    assert observed_kwargs["max_data_tool_calls"] == 3
    assert len(cands) == 1
    assert cands[0]["id"] == "RECV-001"
    assert cands[0]["endpoint"] == "/admin/fleet-policy"
    # Even when reply_text is "", emit_recursive_candidates cleanly captures RECV-001
    sidecar = json.loads((tmp_path / RECURSIVE_CANDIDATES_FILENAME).read_text(encoding="utf-8"))
    assert sidecar["treatment_executed"] is True
    assert sidecar["input_contract_status"] == STATUS_OK
    assert len(sidecar["candidates"]) == 1
