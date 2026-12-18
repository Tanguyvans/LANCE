"""Regression tests for Bloc B: Signed Ed25519 RoE, Proof-Carrying Compliance, and LANCE_REQUIRE_AUTH_ALL."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.reporting.compliance_bundle import (
    COVERAGE_SCOPE,
    export_compliance_bundle,
)
from src.agent.roe import (
    RoEValidationError,
    archive_roe,
    generate_roe_keypair,
    sign_roe,
    validate_target_against_roe,
    verify_roe,
)
from src.api.main import app


def _sample_roe_payload(now: datetime | None = None) -> dict:
    ref = now or datetime.now(timezone.utc)
    return {
        "schema_version": "lance-roe/1.0",
        "roe_id": "NATO-UMONS-2026-001",
        "issuer": {"organization": "UMONS CISO", "approver": "rssi@umons.ac.be"},
        "validity": {
            "not_before": (ref - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": (ref + timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "scope": {
            "allowed_cidrs": ["10.42.10.0/24"],
            "excluded_ips": ["10.42.10.1"],
            "forbidden_tools": ["sqlmap", "ysoserial_payload"],
        },
    }


def test_roe_ed25519_sign_verify_tamper_expiry_and_scope(tmp_path: Path):
    priv_pem, pub_pem = generate_roe_keypair()
    now = datetime.now(timezone.utc)
    signed = sign_roe(_sample_roe_payload(now), priv_pem)

    policy = verify_roe(signed, public_key_pem=pub_pem, now_utc=now)
    assert policy["roe_id"] == "NATO-UMONS-2026-001"
    assert policy["allowed_cidrs"] == ["10.42.10.0/24"]
    assert policy["forbidden_tools"] == ["sqlmap", "ysoserial_payload"]

    # Valid target passes, out-of-scope target fails
    validate_target_against_roe("10.42.10.0/25", policy)
    with pytest.raises(RoEValidationError):
        validate_target_against_roe("192.168.100.0/24", policy)

    # Tampered payload fails Ed25519 verification
    tampered = json.loads(json.dumps(signed))
    tampered["scope"]["allowed_cidrs"].append("0.0.0.0/0")
    with pytest.raises(RoEValidationError):
        verify_roe(tampered, public_key_pem=pub_pem, now_utc=now)

    # Expired RoE fails
    with pytest.raises(RoEValidationError):
        verify_roe(signed, public_key_pem=pub_pem, now_utc=now + timedelta(hours=10))

    # Archival writes roe_signed.json and returns SHA-256
    meta = archive_roe(tmp_path, policy)
    assert (tmp_path / "roe_signed.json").is_file()
    assert len(meta["roe_sha256"]) == 64


def test_tool_firewall_enforces_roe_window_tools_cidrs_and_exclusions():
    now = datetime.now(timezone.utc)
    roe_active = {
        "roe_id": "ROE-1",
        "not_before": (now - timedelta(hours=1)).isoformat(),
        "not_after": (now + timedelta(hours=1)).isoformat(),
        "allowed_cidrs": ["10.42.10.0/24"],
        "excluded_ips": ["10.42.10.1"],
        "forbidden_tools": ["sqlmap"],
    }
    run = SimpleNamespace(context={"target_subnet": "10.42.10.0/24", "roe": roe_active}, excluded_ips=[])

    # Forbidden tool blocked
    r_tool = evaluate_tool_firewall(run, "sqlmap", {"url": "http://10.42.10.20/"})
    assert r_tool is not None and r_tool["error_kind"] == "firewall_roe_tool_forbidden"

    # Excluded IP blocked
    r_excl = evaluate_tool_firewall(run, "http_get", {"url": "http://10.42.10.1/"})
    assert r_excl is not None and r_excl["policy"] == "roe_excluded_ips"

    # Out-of-RoE CIDR blocked
    r_cidr = evaluate_tool_firewall(run, "http_get", {"url": "http://192.168.100.10/"})
    assert r_cidr is not None and r_cidr["policy"] == "roe_allowed_cidrs"

    # Valid in-RoE call passes
    assert evaluate_tool_firewall(run, "http_get", {"url": "http://10.42.10.20/"}) is None

    # Expired RoE blocks everything fail-closed
    roe_expired = {**roe_active, "not_after": (now - timedelta(minutes=5)).isoformat()}
    run_exp = SimpleNamespace(context={"target_subnet": "10.42.10.0/24", "roe": roe_expired}, excluded_ips=[])
    r_exp = evaluate_tool_firewall(run_exp, "http_get", {"url": "http://10.42.10.20/"})
    assert r_exp is not None and r_exp["error_kind"] == "firewall_roe_expired"


def test_compliance_bundle_export_and_offline_tamper_detection(tmp_path: Path):
    priv_pem, pub_pem = generate_roe_keypair()
    signed_roe = sign_roe(_sample_roe_payload(), priv_pem)
    policy = verify_roe(signed_roe, public_key_pem=pub_pem)
    roe_meta = archive_roe(tmp_path, policy)

    (tmp_path / "run_meta.json").write_text(
        json.dumps({"git_commit": "abc1234", **roe_meta}),
        encoding="utf-8",
    )
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "try_credential",
            "evidence_ref": "tc-deadbeef",
            "execution_origin": "runner",
            "result": {"success": True},
        }) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V1",
                "device_ip": "10.42.10.20",
                "type": "default_credentials",
                "service": "ssh",
                "port": 22,
                "severity": "HIGH",
                "status": "CONFIRMED",
                "evidence": "SSH root login accepted",
                "evidence_refs": ["tc-deadbeef"],
                "cve_ids": ["CVE-2023-48795"],
            }]
        }),
        encoding="utf-8",
    )
    (tmp_path / "target_health.json").write_text(json.dumps({"passed": True, "verified_checks": 1}), encoding="utf-8")
    (tmp_path / "oob_watchdog.json").write_text(json.dumps({"tripped": False, "snapshots_count": 5}), encoding="utf-8")

    out = export_compliance_bundle(tmp_path)
    assert out["oscal"].is_file() and out["vex"].is_file() and out["manifest"].is_file()

    oscal = json.loads(out["oscal"].read_text(encoding="utf-8"))
    finding_props = {p["name"]: p["value"] for p in oscal["assessment-results"]["results"][0]["findings"][0]["props"]}
    assert finding_props["coverage_scope"] == COVERAGE_SCOPE
    assert "EU CRA Annex I" in finding_props["eu_cra_annex_i"]

    vex = json.loads(out["vex"].read_text(encoding="utf-8"))
    assert len(vex["statements"]) == 1
    assert vex["statements"][0]["vulnerability"]["name"] == "CVE-2023-48795"

    # Offline verifier passes cleanly with Ed25519 pubkey
    ok, errors = verify_compliance_bundle(tmp_path, roe_public_key_pem=pub_pem, require_roe=True)
    assert ok is True and errors == []

    # 1-byte tamper in tool_calls.jsonl is immediately detected
    raw_ledger = (tmp_path / "tool_calls.jsonl").read_text(encoding="utf-8")
    (tmp_path / "tool_calls.jsonl").write_text(raw_ledger.replace("true", "false"), encoding="utf-8")
    ok_tampered, errs_tampered = verify_compliance_bundle(tmp_path, roe_public_key_pem=pub_pem, require_roe=True)
    assert ok_tampered is False
    assert any("SHA-256 mismatch" in e or "digest mismatch" in e for e in errs_tampered)


def test_auth_all_required_protects_sensitive_gets_and_exempts_environment(monkeypatch):
    monkeypatch.setenv("LANCE_ADMIN_TOKEN", "super-secret-nato-token")
    monkeypatch.setenv("LANCE_REQUIRE_AUTH_ALL", "1")
    client = TestClient(app)

    # Exempt public endpoints remain accessible
    env_resp = client.get("/api/environment")
    assert env_resp.status_code == 200
    assert env_resp.json()["auth_all_required"] is True
    assert client.get("/api/admin/session").status_code == 200

    # Sensitive GETs are blocked without auth
    assert client.get("/api/runs").status_code == 401
    assert client.get("/api/pipeline/status").status_code == 401

    # Sensitive GETs succeed with valid Bearer token
    headers = {"Authorization": "Bearer super-secret-nato-token"}
    assert client.get("/api/runs", headers=headers).status_code == 200
    assert client.get("/api/pipeline/status", headers=headers).status_code == 200

    # Red-Team regressions: /api/docs, /openapi.json, /redoc blocked & /api/environment redacts excluded_ips
    assert client.get("/api/docs").status_code == 401
    assert client.get("/openapi.json").status_code == 401
    assert client.get("/redoc").status_code == 401
    assert "excluded_ips" not in env_resp.json()
    assert "allowed_cidr" not in env_resp.json()
    env_auth = client.get("/api/environment", headers=headers)
    assert env_auth.status_code == 200
    assert "excluded_ips" in env_auth.json()


def test_redteam_bloc_b_regressions_sha_consistency_attestation_and_denied_ledger(tmp_path: Path, monkeypatch):
    priv_roe, pub_roe = generate_roe_keypair()
    priv_att, pub_att = generate_roe_keypair()
    signed_roe = sign_roe(_sample_roe_payload(), priv_roe)
    policy = verify_roe(signed_roe, public_key_pem=pub_roe)
    roe_meta = archive_roe(tmp_path, policy)

    # roe_sha256 from verify_roe must equal roe_sha256 from archive_roe
    assert policy["roe_sha256"] == roe_meta["roe_sha256"]

    # Non-dict JSON string raises RoEValidationError (not AttributeError)
    with pytest.raises(RoEValidationError):
        verify_roe("[]", public_key_pem=pub_roe)

    # Multi-CIDR target_network validation
    validate_target_against_roe("10.42.10.0/26 10.42.10.128/26", policy)

    # Attestation-signed manifest + denied ledger record rejected + refuted CVE -> OpenVEX not_affected
    monkeypatch.setenv("LANCE_ATTESTATION_PRIVATE_KEY", priv_att)
    (tmp_path / "run_meta.json").write_text(json.dumps({"git_commit": "abc1234", **roe_meta}), encoding="utf-8")
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join([
            json.dumps({"phase": 4, "tool": "http_get", "evidence_ref": "tc-denied", "execution_origin": "runner", "result": {"firewall_decision": "denied"}}),
            json.dumps({"phase": 4, "tool": "try_credential", "evidence_ref": "tc-ok", "execution_origin": "runner", "result": {"success": True}}),
        ]) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {"vuln_id": "V-DENIED", "device_ip": "10.42.10.20", "type": "no_auth", "status": "CONFIRMED", "evidence_refs": ["tc-denied"]},
                {"vuln_id": "V-REFUTED", "device_ip": "10.42.10.20", "type": "known_cve", "status": "REFUTED", "evidence_refs": ["tc-ok"], "cve_ids": ["CVE-2024-9999"]},
            ]
        }),
        encoding="utf-8",
    )
    out = export_compliance_bundle(tmp_path)
    oscal = json.loads(out["oscal"].read_text(encoding="utf-8"))
    # V-DENIED must NOT be exported because its only evidence_ref was firewall-denied
    assert oscal["assessment-results"]["results"][0]["findings"] == []
    vex = json.loads(out["vex"].read_text(encoding="utf-8"))
    assert vex["statements"][0]["status"] == "not_affected"

    # Offline verifier fails closed if require_roe=True without roe_public_key_pem
    ok_no_key, errs = verify_compliance_bundle(tmp_path, require_roe=True)
    assert ok_no_key is False and any("--roe-pubkey" in e for e in errs)

    # Offline verifier passes with both RoE + attestation pubkeys
    ok_full, errs_full = verify_compliance_bundle(
        tmp_path,
        roe_public_key_pem=pub_roe,
        require_roe=True,
        attestation_public_key_pem=pub_att,
        require_attestation=True,
    )
    assert ok_full is True and errs_full == []
