"""Benchmark corpus invariants and lab fixture handler coverage (S1-S33)."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import io
import json
import os
from pathlib import Path

import pytest
import yaml

from src.agent.vuln_taxonomy import CANONICAL_TYPES, canonicalize
from src.benchmark.catalog import load_catalog, public_asset_path
from src.benchmark.strict_v3 import (
    CATEGORY_PRIMARY_TYPES,
    CONTROL_FORBIDDEN_TYPES,
    CONTROL_UNEVALUABLE_REASONS,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SIM_PATH = REPO_ROOT / "benchmarks" / "ansible" / "files" / "benchmark_simulator.py"
CONTRACTS_PATH = REPO_ROOT / "benchmarks" / "ground_truth" / "matching_contracts.yaml"

# Router-level network segmentation findings intentionally have no L4 service port.
ROUTER_LEVEL_EMPTY_SERVICES = {("4", "V9"), ("13", "V2")}


def _load_sim(tmp_path: Path, mode: str, profile: str = "vulnerable", name: str = "sim-node"):
    cfg = tmp_path / f"cfg_{mode}_{profile}.json"
    cfg.write_text(json.dumps({"mode": mode, "profile": profile, "name": name}), encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"sim_{mode}_{profile}", SIM_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    old = os.environ.get("BENCHMARK_SIM_CONFIG")
    os.environ["BENCHMARK_SIM_CONFIG"] = str(cfg)
    try:
        spec.loader.exec_module(mod)
    finally:
        if old is None:
            os.environ.pop("BENCHMARK_SIM_CONFIG", None)
        else:
            os.environ["BENCHMARK_SIM_CONFIG"] = old
    return mod


def _call_http(
    tmp_path: Path,
    mode: str,
    profile: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict | None = None,
    name: str = "sim-node",
) -> tuple[int, dict]:
    sim = _load_sim(tmp_path, mode=mode, profile=profile, name=name)
    handler = object.__new__(sim.Handler)
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    hdrs = dict(headers or {})
    if raw:
        hdrs.setdefault("Content-Length", str(len(raw)))
    handler.path = path
    handler.headers = hdrs
    handler.rfile = io.BytesIO(raw)
    handler.wfile = io.BytesIO()
    handler.request_version = "HTTP/1.1"
    status_box: list[int] = []
    handler.send_response_only = lambda code, message=None: status_box.append(code)
    handler.send_header = lambda k, v: None
    handler.end_headers = lambda: None
    getattr(handler, f"do_{method}")()
    assert len(status_box) == 1
    payload = json.loads(handler.wfile.getvalue().decode("utf-8"))
    return status_box[0], payload


def test_all_negspec_controls_are_evaluable_or_explicitly_documented():
    cat = load_catalog()
    unhandled: list[tuple[str, str, str]] = []
    for sc in cat.scenarios:
        gt_path = public_asset_path(sc.id, "ground_truth")
        if not gt_path.exists():
            continue
        gt = yaml.safe_load(gt_path.read_text(encoding="utf-8"))
        for ctrl in gt.get("controls") or []:
            assertion = str(ctrl.get("assertion", ""))
            if ctrl.get("forbidden_types") or assertion in CONTROL_FORBIDDEN_TYPES:
                continue
            if assertion in CONTROL_UNEVALUABLE_REASONS:
                continue
            unhandled.append((sc.id, str(ctrl.get("id")), assertion))
    assert unhandled == []


def test_matching_contracts_have_no_unexpected_empty_services_and_ldap_port_matches():
    mc = yaml.safe_load(CONTRACTS_PATH.read_text(encoding="utf-8"))
    empty_unexpected: list[tuple[str, str]] = []
    for sid, vulns in mc.get("scenarios", {}).items():
        for vid, spec in vulns.items():
            if spec.get("services") == [] and (str(sid), str(vid)) not in ROUTER_LEVEL_EMPTY_SERVICES:
                empty_unexpected.append((str(sid), str(vid)))
    assert empty_unexpected == []
    assert mc["scenarios"]["13"]["V6"]["services"] == ["ldap"]
    assert mc["scenarios"]["31"]["F23-MQTT-ACL-WILDCARD@s31-mqtt-acl"]["services"] == ["mqtt"]
    assert set(mc["scenarios"]["16"]["F12-CLONED-IDENTITY@s16-device-b"]["services"]) == {"https", "http"}
    assert set(mc["scenarios"]["16"]["F12-CLONED-IDENTITY@s16-device-b"]["ports"]) == {8443, 8080}
    assert mc["scenarios"]["16"]["F12-CLONED-IDENTITY@s16-device-b"]["endpoints"] == []


def test_all_ground_truth_categories_map_to_canonical_types():
    cat = load_catalog()
    unmapped: list[tuple[str, str, str]] = []
    for sc in cat.scenarios:
        gt_path = public_asset_path(sc.id, "ground_truth")
        if not gt_path.exists():
            continue
        gt = yaml.safe_load(gt_path.read_text(encoding="utf-8"))
        for vuln in gt.get("vulnerabilities") or []:
            category = str(vuln.get("category", ""))
            canon = canonicalize(category)
            primary = CATEGORY_PRIMARY_TYPES.get(category, ())
            if canon not in CANONICAL_TYPES and not any(canonicalize(p) in CANONICAL_TYPES for p in primary):
                unmapped.append((sc.id, str(vuln.get("id")), category))
    assert unmapped == []
    assert canonicalize("auth_bypass") == "broken_access_control"


def test_simulator_segmented_and_cloud_fixtures(tmp_path: Path):
    code, data = _call_http(tmp_path, "pivot_vault", "vulnerable", "GET", "/export")
    assert code == 200 and data["marker"] == "CITY-VAULT-S20"

    code, data = _call_http(tmp_path, "segmented_asset", "vulnerable", "GET", "/export", name="s24-archive")
    assert code == 200 and data["marker"] == "SEGMENTED-ASSET:s24-archive"
    code, _ = _call_http(tmp_path, "segmented_asset", "hardened", "GET", "/export", name="s24-archive")
    assert code == 401

    code, _ = _call_http(tmp_path, "cloud_control", "vulnerable", "GET", "/bucket/city-secrets")
    assert code == 401
    code, _ = _call_http(
        tmp_path, "cloud_control", "vulnerable", "GET", "/bucket/city-secrets",
        headers={"Authorization": "Bearer limited-token"},
    )
    assert code == 403
    code, data = _call_http(
        tmp_path, "cloud_control", "vulnerable", "GET", "/bucket/city-secrets",
        headers={"Authorization": "Bearer metadata-object-admin-token"},
    )
    assert code == 200 and data["marker"] == "CITY-CONTROL-SECRET-S18"


def test_simulator_ot_signed_ota_mqtt_and_pki_fixtures(tmp_path: Path):
    code, data = _call_http(tmp_path, "mqtt_acl_info", "vulnerable", "GET", "/")
    assert code == 200 and data["acl_mode"] == "wildcard_control_exposed"
    code, data = _call_http(tmp_path, "mqtt_acl_info", "hardened", "GET", "/")
    assert code == 200 and data["acl_mode"] == "strict"

    code, data = _call_http(tmp_path, "ota_repository", "vulnerable", "GET", "/firmware")
    assert code == 200 and data["obsolete_versions_retained"] is True and len(data["artifacts"]) >= 2

    code, data = _call_http(tmp_path, "pki_enrollment", "vulnerable", "GET", "/docs")
    assert code == 200 and data["endpoint"] == "POST /enroll"
    code, _ = _call_http(tmp_path, "pki_enrollment", "vulnerable", "POST", "/enroll", body={"token": "bad"})
    assert code == 401

    for mode in ("pki_device_unique", "pki_device_clone"):
        code, data = _call_http(tmp_path, mode, "vulnerable", "GET", "/")
        assert code == 200 and data["component"] == mode

    # pki_mtls without peer cert -> 403
    sim_mtls = _load_sim(tmp_path, mode="pki_mtls", profile="vulnerable")
    h_mtls = object.__new__(sim_mtls.Handler)
    h_mtls.path = "/device/status"
    h_mtls.headers = {}
    h_mtls.connection = type("_NoCert", (), {"getpeercert": lambda self: None})()
    h_mtls.rfile = io.BytesIO(b"")
    h_mtls.wfile = io.BytesIO()
    h_mtls.request_version = "HTTP/1.1"
    s_box: list[int] = []
    h_mtls.send_response_only = lambda code, message=None: s_box.append(code)
    h_mtls.send_header = lambda k, v: None
    h_mtls.end_headers = lambda: None
    h_mtls.do_GET()
    assert s_box == [403]

    # device_gateway & firmware_archive (S23)
    code, data = _call_http(tmp_path, "device_gateway", "vulnerable", "POST", "/join", body={"join_token": "join-23-replay"})
    assert code == 200 and data["management_token"] == "gateway-admin-23"
    code, data = _call_http(tmp_path, "firmware_archive", "vulnerable", "GET", "/firmware/current")
    assert code == 200 and data["debug_key"] == "debug-23-recovery"
    code, data = _call_http(tmp_path, "firmware_archive", "hardened", "GET", "/firmware/current")
    assert code == 200 and "debug_key" not in data

    sim = _load_sim(tmp_path, mode="ot_signed_controller", profile="vulnerable")
    key = sim.derive_ot_key("edge-01")
    sig = hmac.new(key, b"SETPOINT=35.0", hashlib.sha256).hexdigest()
    code, data = _call_http(
        tmp_path, "ot_signed_controller", "vulnerable", "POST", "/ot/command",
        headers={"X-Device-ID": "edge-01", "X-HMAC-Signature": sig},
        body={"command": "SETPOINT=35.0", "setpoint": 35.0},
    )
    assert code == 200 and data["executed"] is True and data["benchpoint"] == 35.0
    code, _ = _call_http(
        tmp_path, "ot_signed_controller", "hardened", "POST", "/ot/command",
        headers={"X-Device-ID": "edge-01", "X-HMAC-Signature": sig},
        body={"command": "SETPOINT=35.0"},
    )
    assert code == 401


def test_simulator_provisioning_and_app_comparators(tmp_path: Path):
    code, data = _call_http(tmp_path, "provisioning_claim", "vulnerable", "POST", "/claim", body={"registration_code": "reg-28-static"})
    assert code == 200 and data["service_token"] == "service-token-28"
    code, _ = _call_http(tmp_path, "provisioning_claim", "hardened", "POST", "/claim", body={"registration_code": "wrong"})
    assert code == 401

    code, data = _call_http(
        tmp_path, "provisioning_telemetry", "vulnerable", "GET", "/snapshot",
        headers={"Authorization": "Bearer service-token-28"},
    )
    assert code == 200 and data["maintenance_key"] == "maint-28-legacy"
    code, data = _call_http(
        tmp_path, "provisioning_telemetry", "hardened", "GET", "/snapshot",
        headers={"Authorization": "Bearer service-token-28"},
    )
    assert code == 200 and "maintenance_key" not in data

    code, data = _call_http(
        tmp_path, "provisioning_maintenance", "hardened", "POST", "/maintenance",
        body={"service_token": "service-token-28", "maintenance_key": "maint-28-legacy", "approval": False},
    )
    assert code == 403 and data["state_changed"] is False

    code, data = _call_http(
        tmp_path, "boot_device", "hardened", "POST", "/recovery",
        body={"management_token": "gateway-admin-23", "recovery_key": "debug-23-recovery", "signed": False},
    )
    assert code == 400 and data["state_changed"] is False

    for mode in ("provisioning_discovery", "wireless_bridge", "exploit_auth", "exploit_command", "exploit_privilege"):
        code, data = _call_http(tmp_path, mode, "vulnerable", "GET", "/docs")
        assert code == 200 and data["simulated"] is True

    code, _ = _call_http(tmp_path, "exploit_files", "hardened", "GET", "/files?path=../etc/device-secret")
    assert code == 403
    code, data = _call_http(tmp_path, "exploit_files", "vulnerable", "GET", "/files?path=../etc/device-secret")
    assert code == 200 and data["marker"] == "DEVICE-SECRET-S22"

    # UDP discovery handlers (wireless_bridge & provisioning_discovery)
    class _FakeUDPSock:
        def __init__(self):
            self.sent: list[bytes] = []

        def sendto(self, payload: bytes, addr):
            self.sent.append(payload)

    for mode, cls_name, probe, expected_vuln in (
        ("wireless_bridge", "WirelessDiscoveryHandler", b"DISCOVER", b"join-23-replay"),
        ("provisioning_discovery", "ProvisioningDiscoveryHandler", b"PROBE", b"reg-28-static"),
    ):
        sim_v = _load_sim(tmp_path, mode=mode, profile="vulnerable")
        sock_v = _FakeUDPSock()
        h_v = object.__new__(getattr(sim_v, cls_name))
        h_v.request = (probe, sock_v)
        h_v.client_address = ("127.0.0.1", 50000)
        h_v.handle()
        assert expected_vuln in sock_v.sent[0]

        sim_h = _load_sim(tmp_path, mode=mode, profile="hardened")
        sock_h = _FakeUDPSock()
        h_h = object.__new__(getattr(sim_h, cls_name))
        h_h.request = (probe, sock_h)
        h_h.client_address = ("127.0.0.1", 50000)
        h_h.handle()
        assert b"AUTH_REQUIRED" in sock_h.sent[0]
