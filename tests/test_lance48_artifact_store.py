"""Unit tests for LANCE 4.8: Wave 0 -> Wave 1 & Phase 5 artifact store upgrades."""
from __future__ import annotations

import json

from src.agent.phases.verification.artifact_store import (
    collect_wave0_artifacts,
    format_shared_artifacts_note,
    resolve_artifact_refs,
)
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance48_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == PIPELINE_VERSION
    assert EVIDENCE_CONTRACT_VERSION == PIPELINE_VERSION


def test_artifact_store_extracts_proven_creds_ini_bearer_headers_and_multi_pem(tmp_path):
    records = [
        # 1. Proven try_credential args (Phase 2/3/4)
        {
            "phase": 4,
            "tool": "try_credential",
            "evidence_ref": "tc-1",
            "args": {"ip": "192.168.100.10", "service": "ssh", "user": "ops", "password": "Ops-Password!"},
            "result": json.dumps({"success": True, "return_code": 0, "stdout": "uid=0(root)"}),
        },
        # 2. Failed try_credential must NOT be extracted
        {
            "phase": 4,
            "tool": "try_credential",
            "evidence_ref": "tc-2",
            "args": {"ip": "192.168.100.10", "service": "ssh", "user": "bad", "password": "wrong"},
            "result": json.dumps({"success": False, "return_code": 255, "stderr": "Permission denied"}),
        },
        # 3. INI/key=value config via ssh_exec (Phase 2/4)
        {
            "phase": 2,
            "tool": "ssh_exec",
            "evidence_ref": "tc-3",
            "args": {"ip": "192.168.100.10", "user": "ops", "command": "cat /etc/iot/relay.conf"},
            "result": json.dumps({"return_code": 0, "stdout": "host=192.168.110.12\nuser=relay\npassword=Relay-20!\n"}),
        },
        # 4. Inline Bearer token in /docs JSON + HTTP Set-Cookie header
        {
            "phase": 3,
            "tool": "http_get",
            "evidence_ref": "tc-4",
            "args": {"url": "http://192.168.100.11:8080/docs"},
            "result": json.dumps({
                "status_code": 200,
                "headers": {"Set-Cookie": "sid=abc123456789; HttpOnly", "X-Api-Key": "header-key-998877"},
                "body": json.dumps({
                    "fixture": "POST /jobs with Bearer low-privilege-s22",
                    "firmware": {"debug_key": "fw-debug-key-4242"},
                }),
            }),
        },
        # 5. Multi-PEM JSON (certificate_pem + private_key_pem)
        {
            "phase": 3,
            "tool": "http_get",
            "evidence_ref": "tc-5",
            "args": {"url": "http://192.168.100.13:8080/bundle"},
            "result": json.dumps({
                "status_code": 200,
                "body": json.dumps({
                    "certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB_CERT\n-----END CERTIFICATE-----",
                    "private_key_pem": "-----BEGIN PRIVATE KEY-----\nMIIE_KEY\n-----END PRIVATE KEY-----",
                }),
            }),
        },
    ]
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )

    artifacts = collect_wave0_artifacts(tmp_path, persist=True)
    values = {a["value"] for a in artifacts}
    assert "ops:Ops-Password!" in values
    assert "bad:wrong" not in values
    assert "relay:Relay-20!" in values
    assert "low-privilege-s22" in values
    assert "fw-debug-key-4242" in values
    assert "header-key-998877" in values
    assert "sid=abc123456789" in values
    pem_values = [a["value"] for a in artifacts if a["kind"] == "pem_material"]
    assert any("MIIB_CERT" in p for p in pem_values)
    assert any("MIIE_KEY" in p for p in pem_values)

    # Check #password projection in resolve_artifact_refs and format_shared_artifacts_note
    relay_art = next(a for a in artifacts if a.get("username") == "relay")
    note = format_shared_artifacts_note(artifacts)
    assert f"{relay_art['artifact_ref']}#password" in note

    resolved = resolve_artifact_refs(tmp_path, {
        "user": f"{relay_art['artifact_ref']}#username",
        "password": f"{relay_art['artifact_ref']}#password",
        "combo": relay_art["artifact_ref"],
    })
    assert resolved["user"] == "relay"
    assert resolved["password"] == "Relay-20!"
    assert resolved["combo"] == "relay:Relay-20!"


def test_artifact_store_anti_noise_and_full_disk_persistence(tmp_path):
    records = [
        # High-value credential first
        {
            "phase": 3,
            "tool": "try_credential",
            "evidence_ref": "tc-cred",
            "args": {"ip": "192.168.100.10", "service": "ssh", "user": "ops", "password": "Ops-Password!"},
            "result": json.dumps({"success": True, "return_code": 0}),
        },
        # Noisy HTML login page + English Bearer prose + API schema placeholders + empty Set-Cookie
        {
            "phase": 3,
            "tool": "http_get",
            "evidence_ref": "tc-noise",
            "args": {"url": "http://192.168.100.11:8080/login"},
            "result": json.dumps({
                "status_code": 200,
                "headers": {"Set-Cookie": "session=; Max-Age=0"},
                "body": (
                    "<html><style>position:relative;background:white;</style>"
                    "<p>Use Bearer authentication and Bearer authorization. Enter password:</p>"
                    '{"username": "string", "password": "string"}'
                    "</html>"
                ),
            }),
        },
    ]
    # Add 30 rotating cookies to exceed max_items=24
    for idx in range(30):
        records.append({
            "phase": 4,
            "tool": "http_get",
            "evidence_ref": f"tc-ck-{idx}",
            "args": {"url": f"http://192.168.100.11:8080/p{idx}"},
            "result": json.dumps({
                "status_code": 200,
                "headers": {"Set-Cookie": f"sid=cookieval{idx:04d}; Path=/"},
                "body": "ok",
            }),
        })
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )

    prompted = collect_wave0_artifacts(tmp_path, max_items=24, persist=True)
    prompted_vals = {a["value"] for a in prompted}
    # High-value credential survives max_items=24 priority truncation
    assert "ops:Ops-Password!" in prompted_vals
    # Noise is rejected
    assert "position:relative" not in prompted_vals
    assert "background:white" not in prompted_vals
    assert "string:string" not in prompted_vals
    assert "authentication" not in prompted_vals
    assert "authorization" not in prompted_vals
    assert "session=" not in prompted_vals

    # Full disk store keeps all 31 valid unique artifacts (not truncated to 24)
    persisted = json.loads((tmp_path / "04_artifact_store.json").read_text(encoding="utf-8"))
    assert persisted["count"] == 31
