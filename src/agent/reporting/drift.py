"""Continuous drift detection ("Audit-the-Diff") between two LANCE runs.

Compares deterministic run artifacts (``02_recon_evidence.json``,
``03_vuln_analysis.json``, ``04_exploitation.json``, ``05_intrusion.json``)
without invoking any LLM, producing structured deltas and prioritized
``escalation_targets`` for tiered re-auditing.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

_CONFIRMED_STATUSES = frozenset({"CONFIRMED", "VERIFIED", "EXPLOITED"})


def _read_json_mapping(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _parse_port(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535:
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned.isdigit():
            parsed = int(cleaned)
            if 1 <= parsed <= 65535:
                return parsed
    return None


def _extract_hosts_and_ports(
    recon: Mapping[str, Any],
) -> tuple[set[str], set[tuple[str, int, str]]]:
    """Extract discovered host IPs and normalized ``(ip, port, service)`` tuples."""
    hosts: set[str] = set()
    # Map (ip, port) -> service_name so bare open_ports don't duplicate named services.
    port_services: dict[tuple[str, int], str] = {}

    raw_devices: list[Mapping[str, Any]] = []
    for key in ("devices", "hosts"):
        container = recon.get(key)
        if isinstance(container, list):
            raw_devices.extend(item for item in container if isinstance(item, Mapping))
        elif isinstance(container, Mapping):
            for k, val in container.items():
                if isinstance(val, Mapping):
                    merged = dict(val)
                    merged.setdefault("ip", k)
                    raw_devices.append(merged)

    for dev in raw_devices:
        ip = str(dev.get("ip") or dev.get("device_ip") or dev.get("host") or "").strip()
        if not ip:
            continue
        hosts.add(ip)

        raw_services = dev.get("services")
        if isinstance(raw_services, list):
            for svc in raw_services:
                if not isinstance(svc, Mapping):
                    continue
                port = _parse_port(svc.get("port"))
                if port is None:
                    continue
                service = str(svc.get("service") or svc.get("name") or svc.get("protocol") or "").strip().lower()
                existing = port_services.get((ip, port), "")
                if not existing or (service and not existing):
                    port_services[(ip, port)] = service
        elif isinstance(raw_services, Mapping):
            for p_key, svc_val in raw_services.items():
                port = _parse_port(p_key)
                if port is None:
                    continue
                if isinstance(svc_val, Mapping):
                    service = str(svc_val.get("service") or svc_val.get("name") or "").strip().lower()
                else:
                    service = str(svc_val or "").strip().lower()
                port_services.setdefault((ip, port), service)

        raw_ports = dev.get("open_ports") or dev.get("ports")
        if isinstance(raw_ports, list):
            for entry in raw_ports:
                if isinstance(entry, Mapping):
                    port = _parse_port(entry.get("port"))
                    service = str(entry.get("service") or entry.get("name") or "").strip().lower()
                else:
                    port = _parse_port(entry)
                    service = ""
                if port is None:
                    continue
                if (ip, port) not in port_services or (service and not port_services[(ip, port)]):
                    port_services[(ip, port)] = service

    ports = {(ip, port, svc) for (ip, port), svc in port_services.items()}
    return hosts, ports


def _is_confirmed_finding(item: Mapping[str, Any]) -> bool:
    status = str(item.get("status") or "").strip().upper()
    verif = str(item.get("verification_status") or "").strip().upper()
    is_flag = item.get("verified") is True or item.get("exploited") is True
    if status not in _CONFIRMED_STATUSES and verif not in _CONFIRMED_STATUSES and not is_flag:
        return False
    raw_level = item.get("evidence_level")
    if isinstance(raw_level, (int, float)) and not isinstance(raw_level, bool) and raw_level <= 0:
        return False
    return True


def _iter_finding_records(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for key in ("tests", "results", "findings", "vulnerabilities", "exploits"):
        items = payload.get(key)
        if isinstance(items, list):
            records.extend(dict(item) for item in items if isinstance(item, Mapping))
    devices = payload.get("devices")
    if isinstance(devices, Mapping):
        for dev_key, dev_obj in devices.items():
            if not isinstance(dev_obj, Mapping):
                continue
            dev_ip = str(dev_obj.get("device_ip") or dev_obj.get("ip") or dev_key).strip()
            for v_key in ("vulnerabilities", "findings"):
                v_list = dev_obj.get(v_key)
                if isinstance(v_list, list):
                    for item in v_list:
                        if isinstance(item, Mapping):
                            merged = dict(item)
                            merged.setdefault("device_ip", dev_ip)
                            records.append(merged)
    elif isinstance(devices, list):
        for dev_obj in devices:
            if not isinstance(dev_obj, Mapping):
                continue
            dev_ip = str(dev_obj.get("device_ip") or dev_obj.get("ip") or "").strip()
            for v_key in ("vulnerabilities", "findings"):
                v_list = dev_obj.get(v_key)
                if isinstance(v_list, list):
                    for item in v_list:
                        if isinstance(item, Mapping):
                            merged = dict(item)
                            if dev_ip:
                                merged.setdefault("device_ip", dev_ip)
                            records.append(merged)
    return records


def _extract_confirmed_findings(
    vuln_analysis: Mapping[str, Any],
    exploitation: Mapping[str, Any],
) -> dict[tuple[str, int | None, str, str], dict[str, Any]]:
    """Return confirmed findings keyed by normalized ``(device_ip, port, type, endpoint)``."""
    # Index Phase 3 metadata by vuln_id for optional enrichment
    p3_by_id: dict[str, dict[str, Any]] = {}
    p3_records = _iter_finding_records(vuln_analysis)
    for rec in p3_records:
        vid = str(rec.get("vuln_id") or rec.get("id") or "").strip()
        if vid:
            p3_by_id[vid] = rec

    findings: dict[tuple[str, int | None, str, str], dict[str, Any]] = {}

    def _add_record(item: Mapping[str, Any]) -> None:
        if not _is_confirmed_finding(item):
            return
        vid = str(item.get("vuln_id") or item.get("id") or "").strip()
        p3 = p3_by_id.get(vid, {})

        device_ip = str(
            item.get("device_ip") or item.get("ip") or item.get("host")
            or p3.get("device_ip") or p3.get("ip") or ""
        ).strip()
        port = _parse_port(item.get("port"))
        if port is None:
            port = _parse_port(p3.get("port"))
        vuln_type = str(
            item.get("vuln_type") or item.get("type") or item.get("vulnerability")
            or p3.get("vuln_type") or p3.get("type") or item.get("name") or "unknown"
        ).strip().lower()
        endpoint = str(item.get("endpoint") or "").strip()
        if not endpoint:
            endpoints = item.get("endpoints") or p3.get("endpoints")
            if isinstance(endpoints, list) and endpoints:
                endpoint = str(endpoints[0] or "").strip()
            elif p3.get("endpoint"):
                endpoint = str(p3.get("endpoint") or "").strip()

        key = (device_ip, port, vuln_type, endpoint)
        if key in findings:
            return
        findings[key] = {
            "device_ip": device_ip,
            "port": port,
            "type": vuln_type,
            "endpoint": endpoint,
            "severity": str(item.get("severity") or p3.get("severity") or "MEDIUM").strip().upper(),
            "service": str(item.get("service") or p3.get("service") or "").strip().lower(),
            "status": str(item.get("status") or item.get("verification_status") or "CONFIRMED").strip().upper(),
            "vuln_id": vid or None,
        }

    for rec in _iter_finding_records(exploitation):
        _add_record(rec)
    for rec in p3_records:
        _add_record(rec)

    return findings


def _extract_attack_paths(intrusion: Mapping[str, Any]) -> dict[tuple[Any, ...], dict[str, Any]]:
    """Extract corroborated transitions and attack chains from ``05_intrusion.json``."""
    paths: dict[tuple[Any, ...], dict[str, Any]] = {}

    for tr in intrusion.get("transitions") or []:
        if not isinstance(tr, Mapping):
            continue
        src_ip = str(tr.get("source_ip") or tr.get("from_ip") or tr.get("src_ip") or "").strip()
        tgt_ip = str(tr.get("target_ip") or tr.get("to_ip") or tr.get("dst_ip") or "").strip()
        if not src_ip or not tgt_ip or src_ip == tgt_ip:
            continue
        service = str(tr.get("service") or tr.get("protocol") or "").strip().lower()
        access_method = str(tr.get("access_method") or "").strip()
        evidence_ref = str(tr.get("evidence_ref") or "").strip()
        key = ("transition", src_ip, tgt_ip, service)
        paths.setdefault(
            key,
            {
                "kind": "transition",
                "source_ip": src_ip,
                "target_ip": tgt_ip,
                "service": service,
                "access_method": access_method,
                "hops": [src_ip, tgt_ip],
                "evidence_ref": evidence_ref or None,
            },
        )

    raw_chains: list[Any] = []
    for chain_key in ("chains", "attack_chains"):
        val = intrusion.get(chain_key)
        if isinstance(val, list):
            raw_chains.extend(val)

    for chain in raw_chains:
        if not isinstance(chain, Mapping):
            continue
        raw_hops = chain.get("hops")
        if not isinstance(raw_hops, list):
            continue
        hop_ips: list[str] = []
        for hop in raw_hops:
            if isinstance(hop, Mapping):
                ip = str(hop.get("device_ip") or hop.get("ip") or "").strip()
            elif isinstance(hop, str):
                ip = hop.strip()
            else:
                ip = ""
            if ip and (not hop_ips or hop_ips[-1] != ip):
                hop_ips.append(ip)
        if len(hop_ips) < 2:
            continue
        key = ("chain", tuple(hop_ips))
        paths.setdefault(
            key,
            {
                "kind": "chain",
                "source_ip": hop_ips[0],
                "target_ip": hop_ips[-1],
                "hops": hop_ips,
                "length": len(hop_ips) - 1,
            },
        )

    return paths


def _compute_risk_delta(
    *,
    findings_added: int,
    findings_resolved: int,
    attack_paths_added: int,
    attack_paths_removed: int,
    ports_added: int,
    ports_removed: int,
    hosts_added: int,
    hosts_removed: int,
) -> str:
    for delta in (
        findings_added - findings_resolved,
        attack_paths_added - attack_paths_removed,
        ports_added - ports_removed,
        hosts_added - hosts_removed,
    ):
        if delta > 0:
            return "increased"
        if delta < 0:
            return "decreased"
    return "unchanged"


def compute_run_diff(baseline_dir: Path, current_dir: Path) -> dict[str, Any]:
    """Compare two LANCE run directories and return a deterministic drift report."""
    base_path = Path(baseline_dir)
    curr_path = Path(current_dir)

    base_recon = _read_json_mapping(base_path / "02_recon_evidence.json")
    curr_recon = _read_json_mapping(curr_path / "02_recon_evidence.json")

    base_p3 = _read_json_mapping(base_path / "03_vuln_analysis.json")
    curr_p3 = _read_json_mapping(curr_path / "03_vuln_analysis.json")

    base_p4 = _read_json_mapping(base_path / "04_exploitation.json")
    curr_p4 = _read_json_mapping(curr_path / "04_exploitation.json")

    base_p5 = _read_json_mapping(base_path / "05_intrusion.json")
    curr_p5 = _read_json_mapping(curr_path / "05_intrusion.json")

    base_hosts, base_ports = _extract_hosts_and_ports(base_recon)
    curr_hosts, curr_ports = _extract_hosts_and_ports(curr_recon)

    new_hosts = sorted(curr_hosts - base_hosts)
    removed_hosts = sorted(base_hosts - curr_hosts)

    new_open_ports = [
        {"ip": ip, "port": port, "service": service}
        for ip, port, service in sorted(curr_ports - base_ports)
    ]
    closed_ports = [
        {"ip": ip, "port": port, "service": service}
        for ip, port, service in sorted(base_ports - curr_ports)
    ]

    base_findings = _extract_confirmed_findings(base_p3, base_p4)
    curr_findings = _extract_confirmed_findings(curr_p3, curr_p4)

    new_finding_keys = sorted(
        curr_findings.keys() - base_findings.keys(),
        key=lambda k: (k[0], k[1] or 0, k[2], k[3]),
    )
    resolved_finding_keys = sorted(
        base_findings.keys() - curr_findings.keys(),
        key=lambda k: (k[0], k[1] or 0, k[2], k[3]),
    )
    new_confirmed_findings = [curr_findings[k] for k in new_finding_keys]
    resolved_findings = [base_findings[k] for k in resolved_finding_keys]

    base_paths = _extract_attack_paths(base_p5)
    curr_paths = _extract_attack_paths(curr_p5)

    new_path_keys = sorted(curr_paths.keys() - base_paths.keys(), key=str)
    removed_path_keys = sorted(base_paths.keys() - curr_paths.keys(), key=str)
    new_attack_paths = [curr_paths[k] for k in new_path_keys]
    removed_attack_paths = [base_paths[k] for k in removed_path_keys]

    escalation_ips: set[str] = set(new_hosts)
    for entry in new_open_ports:
        if entry["ip"]:
            escalation_ips.add(entry["ip"])
    for finding in new_confirmed_findings:
        if finding["device_ip"]:
            escalation_ips.add(finding["device_ip"])
    for path in new_attack_paths:
        if path.get("target_ip"):
            escalation_ips.add(str(path["target_ip"]))

    risk_delta = _compute_risk_delta(
        findings_added=len(new_confirmed_findings),
        findings_resolved=len(resolved_findings),
        attack_paths_added=len(new_attack_paths),
        attack_paths_removed=len(removed_attack_paths),
        ports_added=len(new_open_ports),
        ports_removed=len(closed_ports),
        hosts_added=len(new_hosts),
        hosts_removed=len(removed_hosts),
    )

    return {
        "schema_version": 1,
        "baseline_run": base_path.name,
        "current_run": curr_path.name,
        "new_hosts": new_hosts,
        "removed_hosts": removed_hosts,
        "new_open_ports": new_open_ports,
        "closed_ports": closed_ports,
        "new_confirmed_findings": new_confirmed_findings,
        "resolved_findings": resolved_findings,
        "new_attack_paths": new_attack_paths,
        "removed_attack_paths": removed_attack_paths,
        "escalation_targets": sorted(escalation_ips),
        "summary": {
            "hosts_added": len(new_hosts),
            "hosts_removed": len(removed_hosts),
            "ports_added": len(new_open_ports),
            "ports_removed": len(closed_ports),
            "findings_added": len(new_confirmed_findings),
            "findings_resolved": len(resolved_findings),
            "attack_paths_added": len(new_attack_paths),
            "attack_paths_removed": len(removed_attack_paths),
            "risk_delta": risk_delta,
        },
    }
