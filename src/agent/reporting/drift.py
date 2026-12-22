"""Continuous drift detection ("Audit-the-Diff") between two LANCE runs.

Compares deterministic run artifacts (``02_recon_evidence.json``,
``03_vuln_analysis.json``, ``04_exploitation.json``, ``05_intrusion.json``,
``run_meta.json``, and ``03_phase3_status.json``) without invoking any LLM,
producing structured deltas and prioritized ``escalation_targets`` for tiered
re-auditing.

Fail-closed remediation contract (schema v2):
Absence of a finding in the current run is NEVER treated as proof of
remediation.  Disappeared baseline findings are partitioned into four explicit
classes:

- ``resolved_findings``: current run is complete and provides either an
  explicit conclusive negative check on the same asset/vulnerability or a
  verified port closure on the same still-reachable host.
- ``not_reconfirmed_findings``: current run is complete and the host remains
  reachable, but the finding was not re-tested (or was skipped).
- ``inconclusive_findings``: current run is incomplete/failed/corrupt, Phase 3
  failed on that host, or the current test returned an error/inconclusive/weak
  result.
- ``identity_uncertain_findings``: host disappeared from current recon,
  possible IP shift on another host, or a different vulnerability label was
  confirmed on the same ``(device_ip, port)``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from src.agent.report_evidence import phase4_evidence_level, verification_state

_CONFIRMED_STATUSES = frozenset({"CONFIRMED", "VERIFIED", "EXPLOITED"})
_VERIFIED_NEGATIVE_STATUSES = frozenset({
    "NEGATIVE",
    "NOT_VULNERABLE",
    "PATCHED",
    "REMEDIATED",
    "MITIGATED",
    "FIXED",
})
_NON_COMPLETE_RUN_STATUSES = frozenset({
    "failed",
    "stopped",
    "partial",
    "budget_exceeded",
    "running",
    "blocked",
    "skipped",
    "incomplete",
})
_COMPLETE_RUN_STATUSES = frozenset({"completed", "done"})


def _read_json_mapping_with_state(path: Path) -> tuple[dict[str, Any], str]:
    """Read a JSON object without following symlinks and report file state.

    Returns ``(mapping, state)`` where ``state`` is ``"ok"``, ``"missing"``, or
    ``"invalid"``.
    """
    if path.is_symlink():
        return {}, "invalid"
    if not path.exists():
        return {}, "missing"
    if not path.is_file():
        return {}, "invalid"
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}, "invalid"
    if not isinstance(data, dict):
        return {}, "invalid"
    return data, "ok"


def _inspect_run_health(run_dir: Path) -> dict[str, Any]:
    """Assess whether a run directory has complete, valid artifacts for diffing."""
    recon, recon_state = _read_json_mapping_with_state(run_dir / "02_recon_evidence.json")
    p3, p3_state = _read_json_mapping_with_state(run_dir / "03_vuln_analysis.json")
    p4, p4_state = _read_json_mapping_with_state(run_dir / "04_exploitation.json")
    p5, p5_state = _read_json_mapping_with_state(run_dir / "05_intrusion.json")
    run_meta, meta_state = _read_json_mapping_with_state(run_dir / "run_meta.json")
    p3_status, p3_status_state = _read_json_mapping_with_state(run_dir / "03_phase3_status.json")

    reasons: list[str] = []
    lifecycle_status = "artifact_only"
    lifecycle_complete = True

    if meta_state == "invalid":
        lifecycle_status = "invalid_meta"
        lifecycle_complete = False
        reasons.append("run_meta_invalid")
    elif meta_state == "ok":
        raw_status = run_meta.get("status")
        if isinstance(raw_status, str):
            norm = raw_status.strip().lower()
            if norm in _COMPLETE_RUN_STATUSES:
                if run_meta.get("evidence_integrity") is False:
                    lifecycle_status = "failed"
                    lifecycle_complete = False
                    reasons.append("evidence_integrity_failed")
                elif (
                    run_meta.get("cleanup_status") == "failed"
                    or run_meta.get("usage_status") == "incomplete"
                ):
                    lifecycle_status = "partial"
                    lifecycle_complete = False
                    reasons.append("run_status_partial")
                else:
                    lifecycle_status = "done"
            elif norm in _NON_COMPLETE_RUN_STATUSES:
                lifecycle_status = norm
                lifecycle_complete = False
                reasons.append(f"run_status_{norm}")
            elif norm:
                lifecycle_status = norm
                lifecycle_complete = False
                reasons.append(f"run_status_{norm}")

    if recon_state != "ok":
        reasons.append(f"recon_{recon_state}")
    if p4_state != "ok":
        reasons.append(f"exploitation_{p4_state}")
    if p3_state == "invalid":
        reasons.append("vuln_analysis_invalid")
    if p5_state == "invalid":
        reasons.append("intrusion_invalid")

    failed_phase3_ips: set[str] = set()
    if p3_status_state == "ok":
        raw_failed = p3_status.get("devices_failed")
        if isinstance(raw_failed, list):
            for entry in raw_failed:
                if isinstance(entry, str) and entry.strip():
                    failed_phase3_ips.add(entry.strip())
                elif isinstance(entry, Mapping):
                    ip = str(entry.get("ip") or entry.get("device_ip") or "").strip()
                    if ip:
                        failed_phase3_ips.add(ip)

    artifacts_complete = recon_state == "ok" and p4_state == "ok" and p3_state != "invalid"
    complete = lifecycle_complete and artifacts_complete

    return {
        "complete": complete,
        "status": lifecycle_status,
        "reasons": reasons,
        "artifacts": {
            "recon": recon_state,
            "vuln_analysis": p3_state,
            "exploitation": p4_state,
            "intrusion": p5_state,
            "run_meta": meta_state,
        },
        "failed_phase3_ips": failed_phase3_ips,
        "_data": {
            "recon": recon,
            "p3": p3,
            "p4": p4,
            "p5": p5,
        },
    }


def _public_health(health: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "complete": bool(health["complete"]),
        "status": str(health["status"]),
        "reasons": list(health["reasons"]),
        "artifacts": dict(health["artifacts"]),
    }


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
                    service = str(svc_val.get("service") or svc_val.get("name") or svc_val.get("protocol") or "").strip().lower()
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
    # Align with report_evidence.is_verified_report_finding: when evidence_level
    # is declared, level < 2 is weak/inconclusive and must not count as confirmed.
    if "evidence_level" in item and item.get("evidence_level") is not None:
        raw_level = item.get("evidence_level")
        if isinstance(raw_level, bool):
            return False
        try:
            if int(raw_level) < 2:
                return False
        except (TypeError, ValueError):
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


def _normalize_record(
    item: Mapping[str, Any],
    p3_by_id: Mapping[str, Mapping[str, Any]],
) -> tuple[tuple[str, int | None, str, str], dict[str, Any]]:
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
    normalized = {
        "device_ip": device_ip,
        "port": port,
        "type": vuln_type,
        "endpoint": endpoint,
        "severity": str(item.get("severity") or p3.get("severity") or "MEDIUM").strip().upper(),
        "service": str(item.get("service") or p3.get("service") or "").strip().lower(),
        "status": str(item.get("status") or item.get("verification_status") or "").strip().upper(),
        "vuln_id": vid or None,
        "evidence_level": phase4_evidence_level(dict(item)) if "evidence_level" in item else None,
        "verification_attempted": item.get("verification_attempted"),
        "evidence_refs": [
            str(r).strip() for r in (item.get("evidence_refs") or []) if str(r).strip()
        ],
    }
    return key, normalized


def _extract_confirmed_findings(
    vuln_analysis: Mapping[str, Any],
    exploitation: Mapping[str, Any],
) -> dict[tuple[str, int | None, str, str], dict[str, Any]]:
    """Return confirmed findings keyed by normalized ``(device_ip, port, type, endpoint)``."""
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
        key, norm = _normalize_record(item, p3_by_id)
        if key in findings:
            return
        findings[key] = {
            "device_ip": norm["device_ip"],
            "port": norm["port"],
            "type": norm["type"],
            "endpoint": norm["endpoint"],
            "severity": norm["severity"],
            "service": norm["service"],
            "status": norm["status"] or "CONFIRMED",
            "vuln_id": norm["vuln_id"],
        }

    for rec in _iter_finding_records(exploitation):
        _add_record(rec)
    for rec in p3_records:
        _add_record(rec)

    return findings


def _index_current_exploitation_tests(
    vuln_analysis: Mapping[str, Any],
    exploitation: Mapping[str, Any],
) -> tuple[
    dict[tuple[str, int | None, str, str], list[dict[str, Any]]],
    dict[tuple[str, int | None, str], list[dict[str, Any]]],
]:
    """Index all Phase 4 test records (including negative/error/skipped/weak) for matching."""
    p3_by_id: dict[str, dict[str, Any]] = {}
    for rec in _iter_finding_records(vuln_analysis):
        vid = str(rec.get("vuln_id") or rec.get("id") or "").strip()
        if vid:
            p3_by_id[vid] = rec

    by_exact: dict[tuple[str, int | None, str, str], list[dict[str, Any]]] = {}
    by_type: dict[tuple[str, int | None, str], list[dict[str, Any]]] = {}

    for rec in _iter_finding_records(exploitation):
        key, norm = _normalize_record(rec, p3_by_id)
        norm["_raw"] = rec
        by_exact.setdefault(key, []).append(norm)
        by_type.setdefault((key[0], key[1], key[2]), []).append(norm)

    return by_exact, by_type


def _is_explicit_negative_check(rec: Mapping[str, Any]) -> bool:
    """Return True iff a Phase 4 test record explicitly proves absence/remediation."""
    if rec.get("verification_attempted") is False:
        return False
    raw = rec.get("_raw") if isinstance(rec.get("_raw"), Mapping) else rec
    status = str(raw.get("status") or raw.get("verification_status") or "").strip().upper()
    if status not in _VERIFIED_NEGATIVE_STATUSES:
        return False
    proof_gate = raw.get("proof_gate")
    if isinstance(proof_gate, Mapping) and proof_gate.get("passed") is False:
        return False
    return True


def _classify_disappeared_finding(
    key: tuple[str, int | None, str, str],
    finding: Mapping[str, Any],
    *,
    curr_health: Mapping[str, Any],
    base_ports_by_ip: Mapping[str, set[int]],
    curr_hosts: set[str],
    curr_ports_by_ip: Mapping[str, set[int]],
    curr_confirmed_by_ip_port: Mapping[tuple[str, int], list[dict[str, Any]]],
    new_confirmed_by_ip_port: Mapping[tuple[str, int], list[dict[str, Any]]],
    new_confirmed_by_port_type: Mapping[tuple[int | None, str], list[dict[str, Any]]],
    curr_p4_exact: Mapping[tuple[str, int | None, str, str], list[dict[str, Any]]],
    curr_p4_by_type: Mapping[tuple[str, int | None, str], list[dict[str, Any]]],
) -> tuple[str, dict[str, Any]]:
    """Classify a baseline confirmed finding absent from current confirmed findings.

    Returns ``(bucket, annotated_finding)`` where ``bucket`` is one of:
    ``"resolved"``, ``"not_reconfirmed"``, ``"inconclusive"``,
    ``"identity_uncertain"``.
    """
    ip, port, vuln_type, endpoint = key
    annotated = dict(finding)

    # 1. Incomplete/failed/corrupt current run can never justify closure.
    if not curr_health["complete"]:
        annotated["drift_status"] = "inconclusive"
        annotated["drift_reason"] = "current_run_incomplete"
        annotated["current_run_reasons"] = list(curr_health["reasons"])
        return "inconclusive", annotated

    # 2. Check explicit matching Phase 4 records on the exact finding or same (ip, port, type).
    matching_tests = list(curr_p4_exact.get(key) or [])
    if not matching_tests and not endpoint:
        matching_tests = list(curr_p4_by_type.get((ip, port, vuln_type)) or [])
    elif not matching_tests:
        # Match records on the same (ip, port, type) whose endpoint is unset or identical.
        matching_tests = [
            t for t in (curr_p4_by_type.get((ip, port, vuln_type)) or [])
            if not t.get("endpoint") or t.get("endpoint") == endpoint
        ]

    if matching_tests:
        for t in matching_tests:
            if _is_explicit_negative_check(t):
                annotated["drift_status"] = "resolved"
                annotated["drift_reason"] = "explicit_negative_check"
                annotated["resolution_evidence"] = {
                    "status": t["status"],
                    "vuln_id": t["vuln_id"],
                    "evidence_refs": t["evidence_refs"],
                }
                return "resolved", annotated

        # Matching test ran, but was not a verified negative check (error, timeout,
        # inconclusive, weak evidence_level=1, FAILED/NOT_EXPLOITABLE, or skipped).
        states = [verification_state(dict(t.get("_raw") or t)) for t in matching_tests]
        if all(st == "not_tested" for st in states):
            annotated["drift_status"] = "not_reconfirmed"
            annotated["drift_reason"] = "not_tested_in_current_run"
            return "not_reconfirmed", annotated

        dominant = "error" if "error" in states else "inconclusive"
        annotated["drift_status"] = "inconclusive"
        annotated["drift_reason"] = f"current_test_{dominant}"
        annotated["current_test_statuses"] = sorted({t["status"] or "UNKNOWN" for t in matching_tests})
        return "inconclusive", annotated

    # 3. Phase 3 explicitly failed on this device -> inconclusive.
    if ip and ip in curr_health["failed_phase3_ips"]:
        annotated["drift_status"] = "inconclusive"
        annotated["drift_reason"] = "phase3_device_failed"
        return "inconclusive", annotated

    # 4. Same (ip, port) gained a different confirmed finding (label/endpoint drift, e.g. S38 HL7).
    if ip and port is not None and new_confirmed_by_ip_port.get((ip, port)):
        replacements = new_confirmed_by_ip_port[(ip, port)]
        annotated["drift_status"] = "identity_uncertain"
        annotated["drift_reason"] = "label_or_endpoint_drift_same_service"
        annotated["candidate_matches"] = [
            {
                "device_ip": r["device_ip"],
                "port": r["port"],
                "type": r["type"],
                "endpoint": r["endpoint"],
            }
            for r in replacements[:5]
        ]
        return "identity_uncertain", annotated

    # 5. Host disappeared from current recon -> never claim resolved (could be offline or IP shift).
    # Note: if curr_hosts is empty while base_hosts is also empty (synthetic fixtures with empty recon),
    # fall through to not_reconfirmed rather than mislabeling as host disappearance.
    if ip and curr_hosts and ip not in curr_hosts:
        ip_shift_candidates = [
            r for r in (new_confirmed_by_port_type.get((port, vuln_type)) or [])
            if r["device_ip"] != ip
        ]
        annotated["drift_status"] = "identity_uncertain"
        if ip_shift_candidates:
            annotated["drift_reason"] = "possible_ip_shift"
            annotated["candidate_matches"] = [
                {
                    "device_ip": r["device_ip"],
                    "port": r["port"],
                    "type": r["type"],
                    "endpoint": r["endpoint"],
                }
                for r in ip_shift_candidates[:5]
            ]
        else:
            annotated["drift_reason"] = "host_not_observed_in_current_recon"
        return "identity_uncertain", annotated

    # 6. Host is still reachable in current recon and the vulnerable port is now closed.
    if (
        ip
        and port is not None
        and ip in curr_hosts
        and port in base_ports_by_ip.get(ip, set())
        and port not in curr_ports_by_ip.get(ip, set())
    ):
        annotated["drift_status"] = "resolved"
        annotated["drift_reason"] = "port_closed_on_reachable_host"
        return "resolved", annotated

    # 7. Default fail-closed: host/service present (or no recon), but finding was simply not re-tested.
    annotated["drift_status"] = "not_reconfirmed"
    annotated["drift_reason"] = "not_tested_in_current_run"
    return "not_reconfirmed", annotated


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
    comparable: bool,
    intrusion_complete: bool,
    findings_added: int,
    findings_resolved: int,
    findings_unverified_disappeared: int,
    attack_paths_added: int,
    attack_paths_removed: int,
    ports_added: int,
    ports_removed: int,
    hosts_added: int,
    hosts_removed: int,
) -> str:
    """Compute fail-closed global risk trend.

    Never returns ``"decreased"`` on incomplete runs, unverified finding
    disappearances, missing intrusion artifacts, or host vanishings alone.
    """
    if not comparable:
        return "inconclusive"

    if findings_added > findings_resolved:
        return "increased"
    if findings_resolved > findings_added:
        if findings_unverified_disappeared > 0:
            return "inconclusive"
        return "decreased"

    # Findings delta is tied (added == resolved).
    if findings_unverified_disappeared > 0:
        if attack_paths_added > attack_paths_removed or ports_added > ports_removed or hosts_added > hosts_removed:
            return "increased"
        return "inconclusive"

    if attack_paths_added > attack_paths_removed:
        return "increased"
    if ports_added > ports_removed:
        return "increased"
    if hosts_added > hosts_removed:
        return "increased"

    # Never report decreased risk solely because hosts vanished from recon.
    if hosts_removed > 0:
        return "inconclusive"

    if ports_removed > ports_added:
        return "decreased"
    if attack_paths_removed > attack_paths_added:
        if intrusion_complete and (findings_resolved > 0 or ports_removed > 0):
            return "decreased"
        return "inconclusive"
    return "unchanged"


def compute_run_diff(baseline_dir: Path, current_dir: Path) -> dict[str, Any]:
    """Compare two LANCE run directories and return a deterministic drift report."""
    base_path = Path(baseline_dir)
    curr_path = Path(current_dir)

    base_health = _inspect_run_health(base_path)
    curr_health = _inspect_run_health(curr_path)
    comparable = bool(base_health["complete"] and curr_health["complete"])

    base_recon = base_health["_data"]["recon"]
    curr_recon = curr_health["_data"]["recon"]
    base_p3 = base_health["_data"]["p3"]
    curr_p3 = curr_health["_data"]["p3"]
    base_p4 = base_health["_data"]["p4"]
    curr_p4 = curr_health["_data"]["p4"]
    base_p5 = base_health["_data"]["p5"]
    curr_p5 = curr_health["_data"]["p5"]

    base_hosts, base_ports = _extract_hosts_and_ports(base_recon)
    curr_hosts, curr_ports = _extract_hosts_and_ports(curr_recon)

    base_ports_by_ip: dict[str, set[int]] = {}
    for ip, port, _svc in base_ports:
        base_ports_by_ip.setdefault(ip, set()).add(port)
    curr_ports_by_ip: dict[str, set[int]] = {}
    for ip, port, _svc in curr_ports:
        curr_ports_by_ip.setdefault(ip, set()).add(port)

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
    disappeared_finding_keys = sorted(
        base_findings.keys() - curr_findings.keys(),
        key=lambda k: (k[0], k[1] or 0, k[2], k[3]),
    )
    new_confirmed_findings = [curr_findings[k] for k in new_finding_keys]

    curr_confirmed_by_ip_port: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for (ip, port, _vt, _ep), finding in curr_findings.items():
        if ip and port is not None:
            curr_confirmed_by_ip_port.setdefault((ip, port), []).append(finding)

    new_confirmed_by_ip_port: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for finding in new_confirmed_findings:
        if finding["device_ip"] and finding["port"] is not None:
            new_confirmed_by_ip_port.setdefault(
                (finding["device_ip"], finding["port"]), []
            ).append(finding)

    new_confirmed_by_port_type: dict[tuple[int | None, str], list[dict[str, Any]]] = {}
    for finding in new_confirmed_findings:
        new_confirmed_by_port_type.setdefault(
            (finding["port"], finding["type"]), []
        ).append(finding)

    curr_p4_exact, curr_p4_by_type = _index_current_exploitation_tests(curr_p3, curr_p4)

    resolved_findings: list[dict[str, Any]] = []
    not_reconfirmed_findings: list[dict[str, Any]] = []
    inconclusive_findings: list[dict[str, Any]] = []
    identity_uncertain_findings: list[dict[str, Any]] = []

    bucket_map = {
        "resolved": resolved_findings,
        "not_reconfirmed": not_reconfirmed_findings,
        "inconclusive": inconclusive_findings,
        "identity_uncertain": identity_uncertain_findings,
    }

    for key in disappeared_finding_keys:
        bucket, annotated = _classify_disappeared_finding(
            key,
            base_findings[key],
            curr_health=curr_health,
            base_ports_by_ip=base_ports_by_ip,
            curr_hosts=curr_hosts,
            curr_ports_by_ip=curr_ports_by_ip,
            curr_confirmed_by_ip_port=curr_confirmed_by_ip_port,
            new_confirmed_by_ip_port=new_confirmed_by_ip_port,
            new_confirmed_by_port_type=new_confirmed_by_port_type,
            curr_p4_exact=curr_p4_exact,
            curr_p4_by_type=curr_p4_by_type,
        )
        bucket_map[bucket].append(annotated)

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

    unverified_disappeared = (
        len(not_reconfirmed_findings)
        + len(inconclusive_findings)
        + len(identity_uncertain_findings)
    )
    risk_delta = _compute_risk_delta(
        comparable=comparable,
        intrusion_complete=(
            base_health["artifacts"]["intrusion"] == "ok"
            and curr_health["artifacts"]["intrusion"] == "ok"
        ),
        findings_added=len(new_confirmed_findings),
        findings_resolved=len(resolved_findings),
        findings_unverified_disappeared=unverified_disappeared,
        attack_paths_added=len(new_attack_paths),
        attack_paths_removed=len(removed_attack_paths),
        ports_added=len(new_open_ports),
        ports_removed=len(closed_ports),
        hosts_added=len(new_hosts),
        hosts_removed=len(removed_hosts),
    )

    return {
        "schema_version": 2,
        "baseline_run": base_path.name,
        "current_run": curr_path.name,
        "comparable": comparable,
        "baseline_health": _public_health(base_health),
        "current_health": _public_health(curr_health),
        "new_hosts": new_hosts,
        "removed_hosts": removed_hosts,
        "new_open_ports": new_open_ports,
        "closed_ports": closed_ports,
        "new_confirmed_findings": new_confirmed_findings,
        "resolved_findings": resolved_findings,
        "not_reconfirmed_findings": not_reconfirmed_findings,
        "inconclusive_findings": inconclusive_findings,
        "identity_uncertain_findings": identity_uncertain_findings,
        "new_attack_paths": new_attack_paths,
        "removed_attack_paths": removed_attack_paths,
        "escalation_targets": sorted(escalation_ips),
        "summary": {
            "comparable": comparable,
            "hosts_added": len(new_hosts),
            "hosts_removed": len(removed_hosts),
            "ports_added": len(new_open_ports),
            "ports_removed": len(closed_ports),
            "findings_added": len(new_confirmed_findings),
            "findings_resolved": len(resolved_findings),
            "findings_not_reconfirmed": len(not_reconfirmed_findings),
            "findings_inconclusive": len(inconclusive_findings),
            "findings_identity_uncertain": len(identity_uncertain_findings),
            "attack_paths_added": len(new_attack_paths),
            "attack_paths_removed": len(removed_attack_paths),
            "risk_delta": risk_delta,
        },
    }
