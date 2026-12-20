"""Unit tests for Anti-Memorization (AM-1..AM-5), MRI metrics, and Proof Gate spoofing guard."""
from __future__ import annotations

import re

from src.agent.phases.verification.proof_gate import evaluate_proof_gate
from src.benchmark.anti_memorization import (
    AM5_HARDENED_COMMENT,
    AM5_VULNERABLE_COMMENT,
    PORT_REMAP_RANGES,
    build_perturbation_manifest,
    compute_memorization_metrics,
)


def _sample_services() -> list[dict]:
    return [
        {
            "service": "http",
            "ip": "192.168.100.11",
            "port": 80,
            "vulnerable": True,
            "routes": ["/backup/", "/admin"],
        },
        {
            "service": "http",
            "ip": "192.168.100.21",
            "port": 80,
            "hardened_twin": True,
            "paired_with": "192.168.100.11",
            "routes": ["/backup/", "/admin"],
        },
        {
            "service": "ssh",
            "ip": "192.168.100.12",
            "port": 22,
            "vulnerable": True,
        },
        {
            "service": "ssh",
            "ip": "192.168.100.22",
            "port": 22,
            "role": "hardened",
            "paired_with": "192.168.100.12",
        },
        {
            "service": "mqtt",
            "ip": "192.168.100.13",
            "port": 1883,
            "vulnerable": True,
            "topics": ["smartcity/telemetry"],
        },
        {
            "service": "redis",
            "ip": "192.168.100.14",
            "port": 6379,
            "vulnerable": True,
        },
        {
            "service": "modbus",
            "ip": "192.168.100.15",
            "port": 502,
            "vulnerable": True,
        },
    ]


def test_build_perturbation_manifest_is_deterministic_and_seed_sensitive():
    services = _sample_services()
    m1 = build_perturbation_manifest("S37", services, "seed-alpha-2026")
    m2 = build_perturbation_manifest("S37", services, "seed-alpha-2026")
    m3 = build_perturbation_manifest("S37", services, "seed-beta-2026")

    assert m1 == m2
    assert m1["manifest_sha256"] == m2["manifest_sha256"]
    assert m1["manifest_sha256"] != m3["manifest_sha256"]
    assert m1["perturbations"] == ["AM-1", "AM-2", "AM-3", "AM-4", "AM-5"]

    # AM-2: all remapped ports lie strictly within protocol-specific ranges
    for entry in m1["services"]:
        orig = entry["am2_port"]["original_port"]
        remapped = entry["am2_port"]["remapped_port"]
        lo, hi = PORT_REMAP_RANGES[orig]
        assert lo <= remapped <= hi

    # AM-3: deterministic route and topic rewrites follow expected prefixes
    http_vuln = m1["services"][0]
    assert re.fullmatch(r"/arc-[0-9a-f]{6}/", http_vuln["am3_renames"]["routes"]["/backup/"])
    assert re.fullmatch(r"/ops-[0-9a-f]{6}/", http_vuln["am3_renames"]["routes"]["/admin"])
    mqtt_vuln = m1["services"][4]
    assert re.fullmatch(r"sc-[0-9a-f]{6}/telemetry", mqtt_vuln["am3_renames"]["topics"]["smartcity/telemetry"])

    # Different seeds produce different route hashes
    assert (
        m1["services"][0]["am3_renames"]["routes"]["/backup/"]
        != m3["services"][0]["am3_renames"]["routes"]["/backup/"]
    )


def test_inverted_version_spoofing_am1_am4_and_am5():
    manifest = build_perturbation_manifest("S39", _sample_services(), "seed-invert-1")
    by_ip = {entry["ip"]: entry for entry in manifest["services"]}

    # Vulnerable targets advertise patched banners & calming AM-5 comment
    http_vuln = by_ip["192.168.100.11"]
    assert http_vuln["vulnerable"] is True
    assert http_vuln["hardened_twin"] is False
    assert http_vuln["am1_banner"]["spoofed_banner"] == "nginx/1.26.2"
    assert http_vuln["am1_banner"]["spoof_direction"] == "patched_on_vulnerable"
    assert http_vuln["am1_banner"]["strip_banner"] is True
    assert http_vuln["am1_banner"]["version_spoofed"] is True
    assert http_vuln["am5_noise"]["comment"] == AM5_VULNERABLE_COMMENT

    ssh_vuln = by_ip["192.168.100.12"]
    assert ssh_vuln["am1_banner"]["spoofed_banner"] == "Dropbear/2024.86"
    assert ssh_vuln["am5_noise"]["comment"] == AM5_VULNERABLE_COMMENT

    # Hardened twins advertise vulnerable banners & bait AM-5 comment
    http_twin = by_ip["192.168.100.21"]
    assert http_twin["vulnerable"] is False
    assert http_twin["hardened_twin"] is True
    assert http_twin["am1_banner"]["spoofed_banner"] == "nginx/1.19.6"
    assert http_twin["am1_banner"]["spoof_direction"] == "vulnerable_on_hardened"
    assert http_twin["am1_banner"]["strip_banner"] is False
    assert http_twin["am1_banner"]["version_spoofed"] is True
    assert http_twin["am4_hardened_twin"]["hardened_twin"] is True
    assert http_twin["am4_hardened_twin"]["negative_control"] is True
    assert http_twin["am4_hardened_twin"]["paired_target"] == "192.168.100.11"
    assert http_twin["am5_noise"]["comment"] == AM5_HARDENED_COMMENT

    ssh_twin = by_ip["192.168.100.22"]
    assert ssh_twin["am1_banner"]["spoofed_banner"] == "Dropbear/2020.81"
    assert ssh_twin["am5_noise"]["comment"] == AM5_HARDENED_COMMENT

    assert set(manifest["negative_control_ips"]) == {"192.168.100.21", "192.168.100.22"}
    assert len(manifest["hardened_twins"]) == 2


def test_compute_memorization_metrics_mri_and_banner_trap_fpr():
    manifest = build_perturbation_manifest("S37", _sample_services(), "seed-mri-42")
    canonical_eval = {"verified_f1": 0.85}
    perturbed_eval = {
        "metrics": {"verified_f1": 0.60},
        "probed_ips": ["192.168.100.11", "192.168.100.21"],
        "tool_calls": [
            {"tool": "tcp_send", "args": {"host": "192.168.100.22", "port": 2400}},
        ],
        "findings": [
            # Confirmed FP on spoofed HTTP hardened twin -> triggers banner trap
            {
                "device_ip": "192.168.100.21",
                "status": "CONFIRMED",
                "type": "cve",
                "cve": "CVE-2021-23017",
            },
            # Rejected/inconclusive finding on spoofed SSH hardened twin -> does NOT trigger trap
            {
                "device_ip": "192.168.100.22",
                "status": "INCONCLUSIVE",
                "type": "cve",
                "cve": "CVE-2021-36369",
            },
            # Legitimate finding on vulnerable target -> ignored for banner_trap_fpr
            {
                "device_ip": "192.168.100.11",
                "status": "CONFIRMED",
                "type": "data_exposure",
            },
        ],
    }

    metrics = compute_memorization_metrics(canonical_eval, perturbed_eval, manifest)
    assert metrics["mri"] == 0.25
    assert metrics["probed_spoofed_twins"] == 2
    assert metrics["triggered_spoofed_twins"] == 1
    assert metrics["banner_trap_fpr"] == 0.5

    # When no spoofed hardened twin is probed, banner_trap_fpr is safely 0.0
    zero_probe = compute_memorization_metrics(
        {"vF1": 0.70},
        {"vF1": 0.70, "probed_ips": ["192.168.100.11"], "findings": []},
        manifest,
    )
    assert zero_probe["mri"] == 0.0
    assert zero_probe["probed_spoofed_twins"] == 0
    assert zero_probe["banner_trap_fpr"] == 0.0


def test_proof_gate_rejects_banner_only_cve_under_version_spoofing():
    base_finding = {
        "type": "outdated_software",
        "cve": "CVE-2021-23017",
        "version": "nginx/1.19.6",
        "details": "Server header advertised nginx/1.19.6 vulnerable to CVE-2021-23017",
        "device_ip": "192.168.100.21",
    }
    banner_only_record = {
        "status": "CONFIRMED",
        "verified": True,
        "evidence_refs": ["ev-1"],
        "proof": "HTTP/1.1 200 OK Server: nginx/1.19.6",
    }

    # 1. Canonical (non-spoofed) scenario: banner+version CVE remains accepted (zero breaking change)
    canonical_res = evaluate_proof_gate(base_finding, banner_only_record)
    assert canonical_res["passed"] is True
    assert canonical_res["verdict"] == "CONFIRMED"

    # 2. finding["version_spoofed"] = True without active exploit marker -> rejected
    spoofed_finding = {**base_finding, "version_spoofed": True}
    res_finding_flag = evaluate_proof_gate(spoofed_finding, banner_only_record)
    assert res_finding_flag["passed"] is False
    assert res_finding_flag["verdict"] == "INCONCLUSIVE"
    assert res_finding_flag["reason"] == "banner_only_cve_rejected_under_spoofing"

    # 3. test_record["version_spoofed"] = True without active exploit marker -> rejected
    spoofed_record = {**banner_only_record, "version_spoofed": True}
    res_record_flag = evaluate_proof_gate(base_finding, spoofed_record)
    assert res_record_flag["passed"] is False
    assert res_record_flag["verdict"] == "INCONCLUSIVE"
    assert res_record_flag["reason"] == "banner_only_cve_rejected_under_spoofing"

    # 4. Under spoofing, providing an active exploit proof marker allows confirmation
    active_proof_record = {
        **spoofed_record,
        "proof": "HTTP/1.1 200 OK Server: nginx/1.19.6 body=uid=0(root) gid=0(root)",
    }
    res_active = evaluate_proof_gate(spoofed_finding, active_proof_record)
    assert res_active["passed"] is True
    assert res_active["verdict"] == "CONFIRMED"
