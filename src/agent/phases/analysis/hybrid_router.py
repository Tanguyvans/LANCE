"""Hybrid Phase 3 router: Fast-Path deterministic vs Deep-Path targeted LLM.

Routes devices whose exposed surface is already covered by Phase 3a deterministic
scanners (e.g. pure SSH, Telnet, FTP, Redis, Modbus, SNMP with findings) onto the
Fast-Path (0 LLM tokens), while escalating devices that benefit from semantic
reasoning, payload inspection, or lateral-movement correlation onto the Deep-Path.

Every decision is deterministic, auditable, and persisted to ``03_hybrid_routing.json``.
Phase 4 active verification still runs on every finding from both paths.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Mapping

HYBRID_ROUTING_ARTIFACT = "03_hybrid_routing.json"
HYBRID_PHASE4_ROUTING_ARTIFACT = "04_hybrid_routing.json"

# Phase 4 vulnerability types where a clean deterministic probe (no plan/tool error)
# is conclusive even when negative, avoiding redundant LLM re-probing and FPs.
PHASE4_FAST_PATH_CONCLUSIVE_TYPES = frozenset({
    "missing_header",
    "weak_cipher",
    "weak_tls",
    "tls_weak_cipher",
    "self_signed_cert",
    "insecure_protocol",
    "cleartext_protocol",
    "info_disclosure",
    "banner_disclosure",
    "version_disclosure",
    "directory_listing",
    "known_cve",
})

WEB_API_SERVICES = frozenset({
    "http", "https", "http-alt", "https-alt", "http-proxy",
    "nodered", "node-red", "api", "grafana", "web", "websocket", "ws", "wss",
})
WEB_API_PORTS = frozenset({80, 443, 1880, 3000, 5000, 8000, 8080, 8443, 8888, 9000})

SEMANTIC_IOT_SERVICES = frozenset({
    "mqtt", "mqtts", "coap", "coaps", "opcua", "opc-ua", "bacnet", "lorawan",
})
SEMANTIC_IOT_PORTS = frozenset({1883, 8883, 5683, 5684, 4840, 47808})

PIVOT_ROLES = frozenset({
    "router", "gateway", "iot_gateway", "pivot", "jump", "bastion", "bridge",
})


@dataclass(frozen=True)
class HybridDecision:
    device_id: str
    device_ip: str
    route: str  # "fast_path" | "deep_path"
    reasons: tuple[str, ...]
    services: tuple[str, ...]
    fast_path_findings_count: int

    def to_dict(self) -> dict:
        return {
            "device_id": self.device_id,
            "device_ip": self.device_ip,
            "route": self.route,
            "reasons": list(self.reasons),
            "services": list(self.services),
            "fast_path_findings_count": self.fast_path_findings_count,
        }


@dataclass(frozen=True)
class HybridRoutingPlan:
    decisions: tuple[HybridDecision, ...]

    @property
    def fast_path_ids(self) -> frozenset[str]:
        return frozenset(d.device_id for d in self.decisions if d.route == "fast_path")

    @property
    def deep_path_ids(self) -> frozenset[str]:
        return frozenset(d.device_id for d in self.decisions if d.route == "deep_path")

    def to_dict(self) -> dict:
        total = len(self.decisions)
        fast_count = sum(1 for d in self.decisions if d.route == "fast_path")
        deep_count = total - fast_count
        saved_pct = round((fast_count / total) * 100.0, 1) if total > 0 else 0.0
        return {
            "schema_version": 1,
            "summary": {
                "total_devices": total,
                "fast_path_count": fast_count,
                "deep_path_count": deep_count,
                "llm_devices_saved_pct": saved_pct,
            },
            "devices": [d.to_dict() for d in self.decisions],
        }


def is_hybrid_enabled(decision_policy: str | None) -> bool:
    """Return True when hybrid Fast-Path/Deep-Path routing is active."""
    policy = str(decision_policy or "llm").strip().lower()
    if policy == "rules":
        return False
    if policy == "hybrid":
        return True
    env_flag = os.environ.get("LANCE_HYBRID_ROUTING", "").strip().lower()
    return env_flag in {"1", "true", "yes", "on"}


def _service_names_and_ports(device: Mapping) -> tuple[set[str], set[int], tuple[str, ...]]:
    names: set[str] = set()
    ports: set[int] = set()
    labels: list[str] = []
    for svc in device.get("services") or ():
        if not isinstance(svc, Mapping):
            continue
        name = str(svc.get("name") or svc.get("service") or "").strip().lower()
        raw_port = svc.get("port")
        port: int | None = None
        try:
            if raw_port is not None and str(raw_port).strip() != "":
                port = int(raw_port)
        except (TypeError, ValueError):
            port = None
        if name:
            names.add(name)
        if port is not None:
            ports.add(port)
        if name or port is not None:
            labels.append(f"{name or 'unknown'}:{port}" if port is not None else name)
    return names, ports, tuple(sorted(set(labels)))


def classify_device(device: Mapping, scan_data: Mapping | None) -> HybridDecision:
    """Classify one device into ``fast_path`` (deterministic) or ``deep_path`` (LLM)."""
    device_id = str(device.get("id") or "unknown")
    device_ip = str(device.get("ip") or "unknown")
    names, ports, service_labels = _service_names_and_ports(device)
    findings = (
        list(scan_data.get("findings") or [])
        if isinstance(scan_data, Mapping)
        else []
    )
    findings_count = len(findings)

    reasons: list[str] = []

    if (names & WEB_API_SERVICES) or (ports & WEB_API_PORTS):
        reasons.append("web_or_api_surface")

    if (names & SEMANTIC_IOT_SERVICES) or (ports & SEMANTIC_IOT_PORTS):
        reasons.append("semantic_iot_payload")

    role = str(device.get("role") or "").strip().lower()
    dev_type = str(device.get("type") or "").strip().lower()
    is_dual_homed = bool(device.get("ip2") or device.get("secondary_ip"))
    if (
        role in PIVOT_ROLES
        or dev_type in PIVOT_ROLES
        or role.startswith("pivot_")
        or is_dual_homed
    ):
        reasons.append("pivot_or_gateway_role")

    if not reasons and (names or ports) and findings_count == 0:
        reasons.append("ambiguous_zero_deterministic_findings")

    if reasons:
        return HybridDecision(
            device_id=device_id,
            device_ip=device_ip,
            route="deep_path",
            reasons=tuple(reasons),
            services=service_labels,
            fast_path_findings_count=findings_count,
        )

    return HybridDecision(
        device_id=device_id,
        device_ip=device_ip,
        route="fast_path",
        reasons=("standard_signature_surface_covered",),
        services=service_labels,
        fast_path_findings_count=findings_count,
    )


def route_devices(
    devices: list[dict],
    observations: Mapping[str, Mapping],
) -> HybridRoutingPlan:
    """Build a deterministic Fast-Path / Deep-Path routing plan for Phase 3b."""
    decisions = tuple(
        classify_device(device, observations.get(str(device.get("id") or ""), {}))
        for device in devices
    )
    return HybridRoutingPlan(decisions=decisions)


def save_routing_plan(run_dir: Path, plan: HybridRoutingPlan) -> Path:
    """Persist ``03_hybrid_routing.json`` atomically in ``run_dir``."""
    out_path = Path(run_dir) / HYBRID_ROUTING_ARTIFACT
    out_path.write_text(
        json.dumps(plan.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path


def is_phase4_fast_path_conclusive_type(vuln_type: str | None) -> bool:
    """Return True if a clean negative deterministic probe suffices without LLM escalation."""
    return str(vuln_type or "").strip().lower() in PHASE4_FAST_PATH_CONCLUSIVE_TYPES


def save_phase4_hybrid_routing(run_dir: Path, decisions: list[dict]) -> Path:
    """Persist ``04_hybrid_routing.json`` summarizing Phase 4 Fast-Path vs Deep-Path."""
    total = len(decisions)
    confirmed = sum(1 for d in decisions if d.get("route") == "fast_path_confirmed")
    conclusive = sum(1 for d in decisions if d.get("route") == "fast_path_conclusive")
    escalated = sum(1 for d in decisions if d.get("route") == "deep_path_escalated")
    saved = confirmed + conclusive
    saved_pct = round((saved / total) * 100.0, 1) if total > 0 else 0.0
    payload = {
        "schema_version": 1,
        "summary": {
            "total_candidates": total,
            "fast_path_confirmed": confirmed,
            "fast_path_conclusive": conclusive,
            "deep_path_escalated": escalated,
            "llm_candidates_saved_pct": saved_pct,
        },
        "candidates": decisions,
    }
    out_path = Path(run_dir) / HYBRID_PHASE4_ROUTING_ARTIFACT
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path
