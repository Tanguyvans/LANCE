"""Sprint 1 unit & negative-control tests: O2 catalog, OpenSSH manifest, Phase 5 transitions, Evidence Graph."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.agent.evidence.evidence_graph import reconcile_evidence_graph
from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.intrusion.observations import project_intrusion_observations
from src.agent.phases.intrusion.pivot_evidence import extract_corroborated_pivot_observations
from src.benchmark.metrics.research_metrics import _matches_incidental_manifest


# ---------------------------------------------------------------------------
# P0.1: O2 Firmware Catalog Negative & Positive Controls
# ---------------------------------------------------------------------------

def _ota_vuln() -> dict:
    return {
        "id": "V-OTA",
        "device_id": "repo",
        "device_ip": "192.168.100.12",
        "type": "data_exposure",
        "service": "http",
        "port": 8080,
        "endpoint": "/catalog",
    }


@pytest.mark.parametrize("case_name,body_obj,extra_args,extra_res", [
    (
        "public_readme_list_deprecated",
        {
            "artifacts": [
                {"version": "1.0", "file": "README-v1.md", "deprecated": True},
                {"version": "2.0", "file": "README-v2.md", "status": "current"},
            ]
        },
        {},
        {},
    ),
    (
        "checksum_only_no_crypto_signature",
        {
            "obsolete_versions_retained": True,
            "firmware_images": [
                {"version": "1.0", "sha256": "a" * 64, "status": "obsolete"},
                {"version": "2.0", "sha256": "b" * 64, "status": "current"},
            ],
        },
        {},
        {},
    ),
    (
        "duplicate_version_only",
        {
            "obsolete_versions_retained": True,
            "firmware_images": [
                {"version": "2.0", "signature": "a1b2c3d4e5f6", "status": "obsolete"},
                {"version": "2.0", "signature": "f6e5d4c3b2a1", "status": "current"},
            ],
        },
        {},
        {},
    ),
    (
        "generic_signed_packages_without_firmware_context",
        {
            "packages": [
                {"version": "1.0", "signature": "deadbeef1234", "deprecated": True},
                {"version": "2.0", "signature": "cafebabe5678", "status": "current"},
            ]
        },
        {},
        {},
    ),
    (
        "authenticated_request_excluded",
        {
            "obsolete_versions_retained": True,
            "firmware_images": [
                {"version": "1.0", "signature": "deadbeef1234", "status": "obsolete"},
                {"version": "2.0", "signature": "cafebabe5678", "status": "current"},
            ],
        },
        {"headers": {"Authorization": "Bearer secret-token-123"}},
        {},
    ),
    (
        "redirected_response_excluded",
        {
            "obsolete_versions_retained": True,
            "firmware_images": [
                {"version": "1.0", "signature": "deadbeef1234", "status": "obsolete"},
                {"version": "2.0", "signature": "cafebabe5678", "status": "current"},
            ],
        },
        {},
        {"redirect_chain": ["http://192.168.100.12:8080/login"]},
    ),
])
def test_obsolete_firmware_catalog_negative_controls(case_name, body_obj, extra_args, extra_res):
    rec = [{
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12:8080/catalog", "method": "GET", **extra_args},
        "result": {"status_code": 200, "body": json.dumps(body_obj), **extra_res},
    }]
    verdict = synthesize_exploit_result(_ota_vuln(), rec, compact=False)
    assert verdict["status"] != "EXPLOITED", f"Negative control {case_name} falsely confirmed!"


def test_obsolete_firmware_catalog_positive_signed_ota():
    rec = [{
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12:8080/catalog", "method": "GET"},
        "result": {
            "status_code": 200,
            "body": json.dumps({
                "obsolete_versions_retained": True,
                "artifacts": [
                    {"version": "1.0.0", "signature": "a1b2c3d4e5f60718", "status": "obsolete"},
                    {"version": "2.0.0", "signature": "f6e5d4c3b2a19876", "status": "current"},
                ],
            }),
        },
    }]
    verdict = synthesize_exploit_result(_ota_vuln(), rec, compact=False)
    assert verdict["status"] == "EXPLOITED"


# ---------------------------------------------------------------------------
# P0.3: OpenSSH vs Dropbear Manifest Attribution Fix
# ---------------------------------------------------------------------------

def test_openssh_compatibility_line_does_not_match_dropbear_manifest():
    manifest = [{
        "id": "INC-OPENWRT-DROPBEAR-WEAK-CRYPTO",
        "service": "ssh",
        "port": 22,
        "vuln_types": ["weak_cipher"],
        "product_patterns": ["dropbear"],
        "min_evidence_tier": 2,
    }]
    claim = {
        "device_ip": "192.168.100.15",
        "service": "ssh",
        "port": 22,
        "type": "weak_cipher",
        "evidence_refs": ["tc-11111111111111111111111111111111"],
    }
    openssh_records = {
        "tc-11111111111111111111111111111111": {
            "tool": "ssh_audit",
            "args": {"host": "192.168.100.15", "port": 22},
            "result": {
                "return_code": 3,
                "stdout": (
                    "(gen) banner: SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\n"
                    "(gen) software: OpenSSH 10.0p2\n"
                    "(gen) compatibility: OpenSSH 9.6+, Dropbear SSH 2020.79+\n"
                    "(enc) aes128-cbc -- [fail] weak cipher\n"
                ),
            },
        }
    }
    assert _matches_incidental_manifest(claim, manifest, openssh_records) is None

    dropbear_records = {
        "tc-11111111111111111111111111111111": {
            "tool": "ssh_audit",
            "args": {"host": "192.168.100.15", "port": 22},
            "result": {
                "return_code": 3,
                "stdout": (
                    "(gen) banner: SSH-2.0-dropbear_2022.83\n"
                    "(gen) software: Dropbear SSH 2022.83\n"
                    "(enc) aes128-cbc -- [fail] weak cipher\n"
                ),
            },
        }
    }
    assert _matches_incidental_manifest(claim, manifest, dropbear_records) == "INC-OPENWRT-DROPBEAR-WEAK-CRYPTO"


# ---------------------------------------------------------------------------
# P1a: Phase 5 Typed Causal Transitions (Positive + Negative Controls)
# ---------------------------------------------------------------------------

def test_phase5_ssrf_and_bearer_handoff_positive_and_negative_controls():
    ref1 = "tc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ref2 = "tc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    ref3 = "tc-cccccccccccccccccccccccccccccccc"

    # Positive 2-hop chain: .11 --(SSRF)--> .12 --(Bearer token)--> .13
    pos_records = [
        {
            "phase": 5,
            "execution_origin": "runner",
            "evidence_ref": ref1,
            "tool": "http_request",
            "args": {"method": "GET", "url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/credentials"},
            "result": {
                "status_code": 200,
                "body": json.dumps({
                    "fetched_url": "http://192.168.100.12:8080/credentials",
                    "body": json.dumps({"token": "super-secret-handoff-token-999"}),
                }),
            },
        },
        {
            "phase": 5,
            "execution_origin": "runner",
            "evidence_ref": ref2,
            "tool": "http_request",
            "args": {
                "method": "GET",
                "url": "http://192.168.100.13:8080/bucket/secrets",
                "headers": {"Authorization": "Bearer super-secret-handoff-token-999"},
            },
            "result": {
                "status_code": 200,
                "body": json.dumps({"secret": "CROWN-JEWEL-DATA"}),
            },
        },
    ]
    piv = extract_corroborated_pivot_observations(pos_records)
    assert len(piv["edges"]) == 2
    by_pair = {(e["source_ip"], e["target_ip"]): e for e in piv["edges"]}
    assert by_pair[("192.168.100.11", "192.168.100.12")]["transition_kind"] == "application_ssrf_proxy"
    assert by_pair[("192.168.100.11", "192.168.100.12")]["access_tier"] == "application_access"
    assert by_pair[("192.168.100.12", "192.168.100.13")]["transition_kind"] == "artifact_handoff_http_bearer"
    assert by_pair[("192.168.100.12", "192.168.100.13")]["source_evidence_ref"] == ref1

    # Negative control: two independent 200 OK accesses with NO shared harvested secret -> 0 edges
    neg_records = [
        {
            "phase": 5,
            "execution_origin": "runner",
            "evidence_ref": ref1,
            "tool": "http_request",
            "args": {"method": "GET", "url": "http://192.168.100.11:8080/health"},
            "result": {"status_code": 200, "body": "{\"status\":\"ok\"}"},
        },
        {
            "phase": 5,
            "execution_origin": "runner",
            "evidence_ref": ref3,
            "tool": "http_request",
            "args": {"method": "GET", "url": "http://192.168.100.13:8080/bucket/secrets"},
            "result": {"status_code": 200, "body": "{\"secret\":\"public\"}"},
        },
    ]
    piv_neg = extract_corroborated_pivot_observations(neg_records)
    assert piv_neg["edges"] == []


# ---------------------------------------------------------------------------
# P1b: Evidence-Graph Fixed-Point Reconciler
# ---------------------------------------------------------------------------

def test_evidence_graph_fixed_point_reconciler_partitions_tiers_and_contradictions(tmp_path):
    ref_a = "tc-11111111111111111111111111111111"
    ref_b = "tc-22222222222222222222222222222222"
    ref_h = "tc-33333333333333333333333333333333"
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join([
            json.dumps({"phase": 4, "execution_origin": "runner", "evidence_ref": ref_a, "tool": "http_get", "args": {"url": "http://192.168.100.13:8080/admin/config"}, "result": {"status_code": 200}}),
            json.dumps({"phase": 4, "execution_origin": "runner", "evidence_ref": ref_b, "tool": "http_get", "args": {"url": "http://192.168.100.13:8080/admin/config"}, "result": {"status_code": 200}}),
            json.dumps({"phase": 4, "execution_origin": "runner", "evidence_ref": ref_h, "tool": "curl_headers", "args": {"url": "http://192.168.100.13:8080/"}, "result": {"status_code": 200}}),
        ]) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {"vuln_id": "V1", "device_id": "gw", "device_ip": "192.168.100.13", "service": "http", "port": 8080, "endpoint": "/admin/config", "vuln_type": "no_auth", "status": "CONFIRMED", "evidence_level": 3, "evidence_refs": [ref_a]},
                {"vuln_id": "V2", "device_id": "gw", "device_ip": "192.168.100.13", "service": "http", "port": 8080, "endpoint": "/admin/config", "vuln_type": "data_exposure", "status": "CONFIRMED", "evidence_level": 3, "evidence_refs": [ref_b]},
                {"vuln_id": "V3", "device_id": "gw", "device_ip": "192.168.100.13", "service": "http", "port": 8080, "endpoint": "/", "vuln_type": "missing_header", "status": "CONFIRMED", "evidence_level": 2, "evidence_refs": [ref_h]},
                {"vuln_id": "V4", "device_id": "gw", "device_ip": "192.168.100.13", "service": "http", "port": 8080, "endpoint": "/ghost", "vuln_type": "code_injection", "status": "CONFIRMED", "evidence_level": 3, "evidence_refs": []},
            ]
        }),
        encoding="utf-8",
    )
    graph = reconcile_evidence_graph(tmp_path, persist=True)
    assert (tmp_path / "06_evidence_graph.json").is_file()
    by_id = {c["claim_id"]: c for c in graph["claims"]}
    assert by_id["V1"]["state"] == "confirmed_actionable"
    assert by_id["V2"]["state"] == "supporting_correlated"
    assert by_id["V2"]["correlated_primary_id"] == "V1"
    assert by_id["V3"]["state"] == "verified_hardening"
    assert by_id["V4"]["state"] == "contradicted"
    assert graph["summary"]["llm_tokens_used"] == 0
    assert graph["summary"]["rounds_executed"] <= 3
    assert len(graph["contradictions"]) == 1
