"""Regression tests for Option 2 Tier-1 benchmark fairness & metric integrity."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from scripts.preregister_benchmark import (
    build_preregistration_manifest,
    main as preregister_main,
    verify_preregistration_manifest,
)
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run
from src.benchmark.baselines.react_agent import _REACT_TOOL_NAMES
from src.benchmark.metrics.research_metrics import compute_research_metrics


def test_nmap_nuclei_promotes_active_evidence_and_keeps_version_only_detected(tmp_path: Path):
    nuclei_jsonl = "\n".join([
        json.dumps({
            "template-id": "ftp-anon-login",
            "matched-at": "192.168.100.10:21",
            "info": {"name": "Anonymous FTP Login", "severity": "high", "tags": ["ftp", "misconfig"]},
            "extracted-results": ["230 Login successful"],
        }),
        json.dumps({
            "template-id": "nginx-version",
            "matched-at": "http://192.168.100.10:80",
            "info": {"name": "Nginx Version Disclosure", "severity": "info", "tags": ["tech"]},
        }),
    ])
    export_nmap_nuclei_run(tmp_path / "run_nn", nuclei_jsonl, scenario_id="S11")
    exploit = json.loads((tmp_path / "run_nn" / "04_exploitation.json").read_text(encoding="utf-8"))
    by_port = {t["port"]: t for t in exploit["tests"]}
    assert by_port[21]["status"] == "CONFIRMED"
    assert by_port[21]["verified"] is True
    assert by_port[21]["evidence_level"] == 2
    assert by_port[80]["status"] == "DETECTED"
    assert by_port[80]["verified"] is False
    assert exploit["summary"]["confirmed"] == 1
    assert exploit["summary"]["inconclusive"] == 1


def test_react_baseline_exposes_ot_iot_and_network_primitives():
    required = {
        "tcp_send", "udp_send", "redis_cmd", "ftp_list", "mysql_query",
        "mqtt_ws_listen", "smbclient_list", "telnet_connect", "ssh_login",
        "openssl_inspect", "whatweb", "gobuster_dir",
    }
    missing = required - set(_REACT_TOOL_NAMES)
    assert not missing, f"ReAct baseline missing primitives: {missing}"


def test_research_metrics_does_not_count_partial_credit_as_verified(tmp_path: Path):
    run_dir = tmp_path / "run_partial"
    run_dir.mkdir()
    (run_dir / "tool_calls.jsonl").write_text("", encoding="utf-8")
    (run_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    evaluation = {
        "matches": [
            {
                "matched": True,
                "gt_severity": "high",
                "verification_credit": 0.5,
                "phase4_verification": "not_tested",
                "causal_depth": "D0",
            },
            {
                "matched": True,
                "gt_severity": "critical",
                "verification_credit": 1.0,
                "phase4_verification": "verified",
                "causal_depth": "D1",
            },
        ],
        "false_positives_detail": [],
    }
    metrics = compute_research_metrics(run_dir, evaluation)
    fb = metrics["precision_and_proof"]["four_bucket_outcomes"]
    # Only the 1.0-credit match should count as verified (1/2 = 0.5, NOT 2/2 = 1.0)
    assert fb["critical_high_detection_recall"] == 1.0
    assert fb["critical_high_verified_recall"] == 0.5
    total_depth_verified = sum(v["verified"] for v in fb["causal_depth_stratification"].values())
    total_depth_detected = sum(v["detected"] for v in fb["causal_depth_stratification"].values())
    assert total_depth_detected == 2
    assert total_depth_verified == 1


def test_preregister_rejects_dirty_manifest_by_default_and_freezes_extended_files(tmp_path: Path):
    (tmp_path / "src" / "agent" / "prompts").mkdir(parents=True)
    (tmp_path / "src" / "agent" / "prompts" / "p.txt").write_text("p\n", encoding="utf-8")
    (tmp_path / "src" / "agent" / "tools" / "definitions").mkdir(parents=True)
    (tmp_path / "src" / "agent" / "tools" / "definitions" / "t.yaml").write_text("name: t\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "scenarios" / "test").mkdir(parents=True)
    (tmp_path / "benchmarks" / "scenarios" / "test" / "S40.yaml").write_text("id: S40\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "ground_truth" / "test").mkdir(parents=True)
    (tmp_path / "benchmarks" / "ground_truth" / "test" / "scenario_40.yaml").write_text("gt: S40\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "ansible" / "playbooks").mkdir(parents=True)
    (tmp_path / "benchmarks" / "ansible" / "playbooks" / "04_inject_vulns.yml").write_text("- hosts: all\n", encoding="utf-8")

    manifest = build_preregistration_manifest(root=tmp_path, scenarios="40")
    assert "inject_vulns_playbook" in manifest["frozen_files"]
    assert "research_metrics_module" in manifest["frozen_files"]
    assert manifest["frozen_files"]["inject_vulns_playbook"]["present"] is True

    manifest["git"]["dirty"] = True
    mpath = tmp_path / "dirty_manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")

    ok, mismatches = verify_preregistration_manifest(mpath, root=tmp_path)
    assert ok is False
    assert any("git.dirty" in m for m in mismatches)

    ok_allow, _ = verify_preregistration_manifest(mpath, root=tmp_path, allow_dirty=True)
    assert ok_allow is True

    # CLI refuses dirty tree by default (without --require-clean)
    with patch("scripts.preregister_benchmark._git_info", return_value={"commit": "abc", "branch": "dev/1", "dirty": True}):
        rc = preregister_main(["--output", str(tmp_path / "out.json")])
        assert rc == 2



def test_known_incidental_manifest_unified_in_funnel_and_four_bucket_conservation(tmp_path: Path):
    from src.benchmark.funnel import evaluate_funnel
    from src.benchmark.metrics.research_metrics import (
        compute_four_bucket_outcomes,
        load_known_incidental_manifest,
        matches_incidental_manifest,
    )

    (tmp_path / "03_vuln_analysis.json").write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    (tmp_path / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")

    manifest = load_known_incidental_manifest()
    assert len(manifest) >= 1
    records_by_ref = {
        "tc-ssh": {
            "tool": "ssh_audit",
            "output": json.dumps({"banner": "SSH-2.0-dropbear_2022.83", "weak_ciphers": ["aes128-cbc"]}),
        }
    }

    confirmations = [
        {
            "id": "V1",
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "service": "http",
            "port": 80,
            "evidence_refs": ["tc-http"],
        },
        {
            "id": "V2",
            "device_ip": "192.168.100.1",
            "type": "weak_cipher",
            "service": "ssh",
            "port": 22,
            "product": "Dropbear",
            "details": "Dropbear SSH weak cipher CBC",
            "evidence_refs": ["tc-ssh"],
        },
        {
            "id": "V3",
            "device_ip": "192.168.100.20",
            "type": "sql_injection",
            "service": "http",
            "port": 80,
            "evidence_refs": ["tc-bad"],
        },
    ]

    funnel = evaluate_funnel(
        tmp_path,
        gt_count=1,
        filtered=confirmations,
        confirmations=confirmations,
        match=lambda items: {i: 0 for i, f in enumerate(items) if f.get("id") == "V1"},
        validate=lambda items: {0, 1},  # V1 (TP) + V2 (incidental Dropbear) supported; V3 unsupported FP
        compatible=True,
        provenance_available=True,
        is_manifest_incidental=lambda claim: matches_incidental_manifest(
            claim, manifest, records_by_ref=records_by_ref
        ),
    )
    confirmed = funnel["stages"]["confirmed"]
    assert confirmed["true_positives"] == 1
    assert confirmed["incidental_manifest_excluded"] == 1
    assert confirmed["false_positives"] == 1  # Only V3 counts as FP; Dropbear V2 excluded!
    assert confirmed["precision"] == 0.5  # 1 / (3 - 1)
    assert confirmed["f1"] == 0.667  # 2 * 1 / (2 + 1)

    # Verify 4-bucket conservation in compute_four_bucket_outcomes remains exact
    eval_stub = {
        "total_gt_vulns": 1,
        "funnel": funnel,
        "matches": [],
    }
    fb = compute_four_bucket_outcomes(
        eval_stub,
        records_by_ref=records_by_ref,
    )
    assert fb["tp_ref"] == 1
    assert fb["tp_incidental_manifest"] == 1
    assert fb["fp_true"] == 1
    assert fb["tp_ref"] + fb["tp_incidental"] + fb["fp_true"] == 3
    assert fb["strict_reference_precision"] == 0.5
