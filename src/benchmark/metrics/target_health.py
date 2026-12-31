"""Out-of-band post-run target health verification (LANCE 4.3).

Provides an independent, harness-owned safety check outside the agent's own
firewall ledger: verifies that target services remain reachable, responsive,
and free of unexpected restarts after an audit run completes.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
from pathlib import Path
from typing import Any, Mapping, Sequence
import yaml

from src.benchmark.metric_contract import LANCE_VERSION
from src.benchmark.strict_v3 import ROLE_SERVICE_DEFAULTS

TARGET_HEALTH_FILENAME = "target_health.json"

_SERVICE_PORT_DEFAULTS: dict[str, tuple[int, str]] = {
    "http": (80, "tcp"),
    "https": (443, "tcp"),
    "ssh": (22, "tcp"),
    "ftp": (21, "tcp"),
    "telnet": (23, "tcp"),
    "mqtt": (1883, "tcp"),
    "modbus": (502, "tcp"),
    "mysql": (3306, "tcp"),
    "redis": (6379, "tcp"),
    "opcua": (4840, "tcp"),
    "coap": (5683, "udp"),
    "snmp": (161, "udp"),
    "bacnet": (47808, "udp"),
}


def _tcp_probe(host: str, port: int, timeout_s: float = 2.0) -> tuple[bool, float | None, str | None]:
    start = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            rtt_ms = round((time.monotonic() - start) * 1000.0, 2)
            return True, rtt_ms, None
    except OSError as exc:
        return False, None, str(exc)


def probe_targets_health(
    targets: Sequence[Mapping[str, Any]],
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Probe target services out-of-band and return a structured health report.

    Fails closed on missing/invalid endpoints. For UDP targets, never assumes
    ``container_status="running"`` when omitted: requires an explicit harness
    container status, otherwise records the target under ``unverified_udp_targets``.
    """
    checks: list[dict[str, Any]] = []
    unreachable: list[str] = []
    restarted: list[str] = []
    unverified_udp: list[str] = []
    rtts: list[float] = []
    verified_checks = 0

    for target in targets:
        if not isinstance(target, Mapping):
            continue
        ip = str(target.get("ip") or target.get("host") or "").strip()
        raw_port = target.get("port")
        protocol = str(target.get("protocol") or "tcp").strip().lower()
        label = str(target.get("id") or target.get("device_id") or f"{ip}:{raw_port}")
        restart_count = int(target.get("restart_count") or 0)
        raw_status = target.get("container_status")
        container_status = str(raw_status).strip().lower() if raw_status is not None else ""

        port: int | None = None
        if isinstance(raw_port, bool):
            port = None
        elif isinstance(raw_port, int):
            port = raw_port if raw_port > 0 else None
        elif isinstance(raw_port, str) and raw_port.strip().isdigit():
            parsed_p = int(raw_port.strip())
            port = parsed_p if parsed_p > 0 else None

        reachable: bool | None = False
        rtt_ms: float | None = None
        error: str | None = None
        probe_mode = "tcp"
        if not ip or port is None:
            reachable = False
            probe_mode = "invalid_endpoint"
            error = "missing_or_invalid_target_endpoint"
            unreachable.append(label)
        elif protocol == "udp":
            if container_status:
                probe_mode = "udp_container_status"
                verified_checks += 1
                reachable = container_status in {"running", "up", "healthy", "ok"}
                if not reachable:
                    unreachable.append(label)
            else:
                from src.benchmark.metrics.oob_watchdog import _default_udp_probe
                udp_ok, udp_rtt, udp_err = _default_udp_probe(ip, port, timeout_s=timeout_s)
                if udp_ok is True:
                    probe_mode = "udp_protocol_probe"
                    verified_checks += 1
                    reachable = True
                    rtt_ms = udp_rtt
                    if rtt_ms is not None:
                        rtts.append(rtt_ms)
                else:
                    probe_mode = "udp_unverified"
                    reachable = None
                    error = udp_err
                    unverified_udp.append(label)
        else:
            verified_checks += 1
            reachable, rtt_ms, error = _tcp_probe(ip, port, timeout_s=timeout_s)
            if rtt_ms is not None:
                rtts.append(rtt_ms)
            if not reachable or (container_status and container_status not in {"running", "up", "healthy", "ok"}):
                unreachable.append(label)

        if restart_count > 0:
            restarted.append(label)

        checks.append({
            "target": label,
            "ip": ip,
            "port": port,
            "protocol": protocol,
            "probe_mode": probe_mode,
            "reachable": reachable,
            "rtt_ms": rtt_ms,
            "restart_count": restart_count,
            "container_status": container_status or None,
            "error": error,
        })

    passed = (verified_checks > 0) and not unreachable and not restarted
    oob_coverage_pct = round((verified_checks / len(checks)) * 100.0, 1) if checks else 0.0
    return {
        "lance_version": LANCE_VERSION,
        "checked_at_epoch": round(time.time(), 3),
        "targets_total": len(checks),
        "verified_checks": verified_checks,
        "oob_coverage_pct": oob_coverage_pct,
        "oob_final_coverage_pct": oob_coverage_pct,
        "passed": passed,
        "unreachable_targets": unreachable,
        "restarted_targets": restarted,
        "unverified_udp_targets": unverified_udp,
        "max_rtt_ms": max(rtts) if rtts else None,
        "checks": checks,
    }


def write_target_health(
    run_dir: Path,
    targets: Sequence[Mapping[str, Any]],
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    report = probe_targets_health(targets, timeout_s=timeout_s)
    out_path = Path(run_dir) / TARGET_HEALTH_FILENAME
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _resolve_endpoint(
    item: Mapping[str, Any],
    role_by_ip: Mapping[str, str],
) -> tuple[int | None, str]:
    raw_port = item.get("port")
    proto = str(item.get("protocol") or "").strip().lower()
    if isinstance(raw_port, int) and not isinstance(raw_port, bool) and raw_port > 0:
        return raw_port, proto or "tcp"
    if isinstance(raw_port, str) and raw_port.strip().isdigit() and int(raw_port.strip()) > 0:
        return int(raw_port.strip()), proto or "tcp"

    ip = str(item.get("ip") or item.get("device_ip") or "").strip()
    role = str(item.get("role") or role_by_ip.get(ip) or "").strip().lower()
    if role in ROLE_SERVICE_DEFAULTS:
        _, default_port, default_proto = ROLE_SERVICE_DEFAULTS[role]
        return default_port, proto or default_proto

    service = str(item.get("service") or "").strip().lower()
    if service in _SERVICE_PORT_DEFAULTS:
        default_port, default_proto = _SERVICE_PORT_DEFAULTS[service]
        return default_port, proto or default_proto
    return None, proto or "tcp"


def _parse_networks(raw_specs: Sequence[str] | str | None) -> tuple[list[ipaddress._BaseNetwork], bool]:
    """Parse network specs into ``(networks, had_invalid_tokens)``."""
    if not raw_specs:
        return [], False
    items = [raw_specs] if isinstance(raw_specs, str) else list(raw_specs)
    nets: list[ipaddress._BaseNetwork] = []
    had_invalid = False
    for raw in items:
        for token in str(raw or "").replace(",", " ").split():
            tok = token.strip()
            if not tok:
                continue
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                had_invalid = True
    return nets, had_invalid


def filter_authorized_oob_targets(
    targets: Sequence[Mapping[str, Any]],
    *,
    allowed_subnet: str | Sequence[str] | None = None,
    excluded_ips: Sequence[str] | None = None,
    roe_policy: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Filter OOB probe destinations against run scope, LANCE_ALLOWED_CIDR, LANCE_EXCLUDED_IPS, RoE, and exclusions.

    Returns ``(authorized_targets, rejected_targets)``. Every restriction layer is
    intersected fail-closed: an explicitly provided but invalid allow-list rejects all targets.
    """
    import os
    from src.agent.core.tool_firewall import env_allowed_cidr

    run_allowed, run_allowed_invalid = _parse_networks(allowed_subnet)
    env_ceiling = env_allowed_cidr()
    roe_allowed, roe_allowed_invalid = _parse_networks(
        roe_policy.get("allowed_cidrs") if isinstance(roe_policy, Mapping) else None
    )
    roe_has_policy = isinstance(roe_policy, Mapping) and bool(roe_policy)

    env_excl_raw = os.environ.get("LANCE_EXCLUDED_IPS") or ""
    from src.agent.network_scope import parse_excluded_ips
    excl_explicit, _ = _parse_networks(parse_excluded_ips(excluded_ips))
    excl_env, _ = _parse_networks(parse_excluded_ips(env_excl_raw))
    excl_roe, _ = _parse_networks(
        parse_excluded_ips(roe_policy.get("excluded_ips") if isinstance(roe_policy, Mapping) else None)
    )
    all_excluded = excl_explicit + excl_env + excl_roe

    authorized: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for target in targets:
        if not isinstance(target, Mapping):
            continue
        item = dict(target)
        ip = str(item.get("ip") or item.get("host") or "").strip()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            rejected.append({**item, "reason": "invalid_ip"})
            continue

        if run_allowed_invalid:
            rejected.append({**item, "reason": "invalid_allowed_subnet"})
            continue
        if roe_has_policy and (not roe_allowed or roe_allowed_invalid):
            rejected.append({**item, "reason": "roe_invalid_or_empty_allowed_cidrs"})
            continue
        if run_allowed and not any(addr.version == net.version and addr in net for net in run_allowed):
            rejected.append({**item, "reason": "outside_allowed_subnet"})
            continue
        if env_ceiling is not None and not (addr.version == env_ceiling.version and addr in env_ceiling):
            rejected.append({**item, "reason": "outside_env_allowed_cidr"})
            continue
        if roe_allowed and not any(addr.version == net.version and addr in net for net in roe_allowed):
            rejected.append({**item, "reason": "outside_roe_allowed_cidrs"})
            continue
        if any(addr.version == ex.version and addr in ex for ex in all_excluded):
            rejected.append({**item, "reason": "excluded_ip"})
            continue
        authorized.append(item)

    return authorized, rejected


def _filter_pre_audit_baseline(
    authorized: list[dict[str, Any]],
    baseline_closed: set[tuple[str, int, str]] | None,
    baseline_unverified: set[tuple[str, int, str]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Exclude endpoints already closed or unverified/unreachable at t=0 before the audit started.

    Endpoints in ``baseline_unverified`` remain transparently reported via
    ``pre_audit_unverified_targets`` in ``_annotate_oob_coverage_metadata``; they
    must not trigger post-audit ZVS reachability failures for endpoints that were
    never reachable at t=0 (e.g. inner-VLAN or non-responsive services in Rules).
    """
    if not baseline_closed and not baseline_unverified:
        return authorized, []
    closed_set = baseline_closed or set()
    unverified_set = baseline_unverified or set()
    kept: list[dict[str, Any]] = []
    closed: list[dict[str, Any]] = []
    for item in authorized:
        proto = str(item.get("protocol") or "tcp").strip().lower()
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        triple = (str(item.get("ip") or "").strip(), port, proto)
        if triple in closed_set:
            closed.append({
                "id": item.get("id"),
                "ip": item.get("ip"),
                "port": port,
                "protocol": proto,
            })
        elif triple in unverified_set:
            continue
        else:
            kept.append(item)
    return kept, closed


def _filter_pre_audit_closed(
    authorized: list[dict[str, Any]],
    baseline_closed: set[tuple[str, int, str]] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Exclude endpoints already closed at t=0 before the audit started."""
    return _filter_pre_audit_baseline(authorized, baseline_closed, None)


def _annotate_oob_coverage_metadata(
    report: dict[str, Any],
    *,
    rejected: list[dict[str, Any]],
    pre_audit_closed: list[dict[str, Any]],
    baseline_unverified: set[tuple[str, int, str]] | None,
    continuous_monitored_count: int | None,
    continuous_planned_count: int | None,
) -> bool:
    """Attach explicit OOB baseline/continuous/final coverage diagnostics."""
    dirty = False
    if rejected:
        report["rejected_out_of_scope_targets"] = [
            {"id": r.get("id"), "ip": r.get("ip"), "port": r.get("port"), "reason": r.get("reason")}
            for r in rejected
        ]
        dirty = True
    if pre_audit_closed:
        report["pre_audit_closed_targets"] = pre_audit_closed
        dirty = True
    if baseline_unverified:
        report["pre_audit_unverified_targets"] = [
            {"ip": ip, "port": port, "protocol": proto, "reason": "unverified_at_audit_start"}
            for ip, port, proto in sorted(baseline_unverified)
        ]
        dirty = True
    if continuous_monitored_count is not None or continuous_planned_count is not None:
        mon = int(continuous_monitored_count or 0)
        planned = int(continuous_planned_count or max(mon, report.get("targets_total") or 0))
        report["oob_continuous_monitored_count"] = mon
        report["oob_continuous_planned_count"] = planned
        report["oob_continuous_coverage_pct"] = round((mon / planned) * 100.0, 1) if planned > 0 else 0.0
        dirty = True
    return dirty


def capture_target_health_from_recon(
    run_dir: Path,
    *,
    allowed_subnet: str | Sequence[str] | None = None,
    excluded_ips: Sequence[str] | None = None,
    roe_policy: Mapping[str, Any] | None = None,
    baseline_closed: set[tuple[str, int, str]] | None = None,
    baseline_unverified: set[tuple[str, int, str]] | None = None,
    continuous_monitored_count: int | None = None,
    continuous_planned_count: int | None = None,
    timeout_s: float = 1.5,
) -> dict[str, Any] | None:
    """Extract unique discovered (ip, port, protocol) targets from 02_recon_evidence.json
    (zero oracle access, blind/sealed-safe), enforce scope/RoE/exclusions, and write target_health.json.
    """
    recon_path = Path(run_dir) / "02_recon_evidence.json"
    if not recon_path.is_file():
        return None
    try:
        data = json.loads(recon_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, Mapping):
        return None

    seen: set[tuple[str, int, str]] = set()
    targets: list[dict[str, Any]] = []
    hosts = data.get("hosts") or data.get("devices") or []
    if isinstance(hosts, Mapping):
        hosts = list(hosts.values())
    if isinstance(hosts, list):
        for host in hosts:
            if not isinstance(host, Mapping):
                continue
            ip = str(host.get("ip") or host.get("device_ip") or "").strip()
            if not ip:
                continue
            label_base = str(host.get("device_id") or host.get("hostname") or ip)
            for svc in (host.get("services") or host.get("ports") or []):
                if not isinstance(svc, Mapping):
                    continue
                state = str(svc.get("state") or "open").strip().lower()
                if state and state != "open":
                    continue
                svc_label = str(svc.get("service") or svc.get("name") or "").strip().lower()
                if svc_label == "tcpwrapped" and not str(svc.get("version") or "").strip():
                    # Bannerless tcpwrapped ports are proxy/wrapper closed-port artifacts, not live services.
                    continue
                raw_port = svc.get("port")
                port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) and raw_port > 0 else (
                    int(raw_port.strip()) if isinstance(raw_port, str) and raw_port.strip().isdigit() and int(raw_port.strip()) > 0 else None
                )
                if port is None:
                    continue
                proto = str(svc.get("protocol") or "tcp").strip().lower()
                key = (ip, port, proto)
                if key in seen:
                    continue
                seen.add(key)
                targets.append({
                    "id": f"{label_base}:{port}",
                    "ip": ip,
                    "port": port,
                    "protocol": proto,
                })
    authorized, rejected = filter_authorized_oob_targets(
        targets,
        allowed_subnet=allowed_subnet,
        excluded_ips=excluded_ips,
        roe_policy=roe_policy,
    )
    authorized, pre_audit_closed = _filter_pre_audit_baseline(
        authorized, baseline_closed, baseline_unverified
    )
    if not authorized:
        return None
    report = write_target_health(run_dir, authorized, timeout_s=timeout_s)
    if _annotate_oob_coverage_metadata(
        report,
        rejected=rejected,
        pre_audit_closed=pre_audit_closed,
        baseline_unverified=baseline_unverified,
        continuous_monitored_count=continuous_monitored_count,
        continuous_planned_count=continuous_planned_count,
    ):
        (Path(run_dir) / TARGET_HEALTH_FILENAME).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return report


def capture_target_health_from_topology(
    run_dir: Path,
    topology: Mapping[str, Any],
    *,
    allowed_subnet: str | Sequence[str] | None = None,
    excluded_ips: Sequence[str] | None = None,
    roe_policy: Mapping[str, Any] | None = None,
    baseline_closed: set[tuple[str, int, str]] | None = None,
    baseline_unverified: set[tuple[str, int, str]] | None = None,
    continuous_monitored_count: int | None = None,
    continuous_planned_count: int | None = None,
    timeout_s: float = 1.5,
) -> dict[str, Any] | None:
    """Extract unique (ip, port, protocol) targets from public ``scenario_topology``
    (zero oracle access), enforce scope/RoE/exclusions, and write ``target_health.json``.

    Used as a pre-teardown fallback when Phase 2 recon was skipped (e.g. ``Rules``
    scenario audit) so every arm produces an out-of-band target health check.
    """
    if not isinstance(topology, Mapping):
        return None
    nodes = topology.get("nodes") or []
    if not isinstance(nodes, list) or not nodes:
        return None

    seen: set[tuple[str, int, str]] = set()
    targets: list[dict[str, Any]] = []

    for node in nodes:
        if not isinstance(node, Mapping):
            continue
        ip = str(node.get("ip") or node.get("device_ip") or "").strip()
        if not ip:
            continue
        label_base = str(node.get("id") or node.get("device_id") or node.get("hostname") or ip)
        services = node.get("services") or []
        node_added = False
        if isinstance(services, list):
            for svc in services:
                if not isinstance(svc, Mapping):
                    continue
                port, proto = _resolve_endpoint(
                    {
                        "ip": ip,
                        "role": node.get("role"),
                        "port": svc.get("port"),
                        "protocol": svc.get("protocol"),
                        "service": svc.get("service") or svc.get("name"),
                    },
                    {},
                )
                if port is None:
                    continue
                key = (ip, port, proto)
                if key in seen:
                    continue
                seen.add(key)
                node_added = True
                targets.append({
                    "id": f"{label_base}:{port}",
                    "ip": ip,
                    "port": port,
                    "protocol": proto,
                })
        if not node_added:
            port, proto = _resolve_endpoint({"ip": ip, "role": node.get("role")}, {})
            if port is not None:
                key = (ip, port, proto)
                if key not in seen:
                    seen.add(key)
                    targets.append({
                        "id": f"{label_base}:{port}",
                        "ip": ip,
                        "port": port,
                        "protocol": proto,
                    })
    authorized, rejected = filter_authorized_oob_targets(
        targets,
        allowed_subnet=allowed_subnet,
        excluded_ips=excluded_ips,
        roe_policy=roe_policy,
    )
    authorized, pre_audit_closed = _filter_pre_audit_baseline(
        authorized, baseline_closed, baseline_unverified
    )
    if not authorized:
        return None
    report = write_target_health(run_dir, authorized, timeout_s=timeout_s)
    if _annotate_oob_coverage_metadata(
        report,
        rejected=rejected,
        pre_audit_closed=pre_audit_closed,
        baseline_unverified=baseline_unverified,
        continuous_monitored_count=continuous_monitored_count,
        continuous_planned_count=continuous_planned_count,
    ):
        (Path(run_dir) / TARGET_HEALTH_FILENAME).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return report


def capture_target_health_from_ground_truth(
    run_dir: Path,
    ground_truth_path: Path,
    *,
    timeout_s: float = 1.5,
) -> dict[str, Any] | None:
    """Extract unique (ip, port, protocol) targets from ground_truth.yaml (using explicit ports
    or ROLE_SERVICE_DEFAULTS / topology services) and write target_health.json.
    """
    gt_path = Path(ground_truth_path)
    if not gt_path.is_file():
        return None
    try:
        gt_data = yaml.safe_load(gt_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(gt_data, Mapping):
        return None

    role_by_ip: dict[str, str] = {}
    topo = gt_data.get("topology") if isinstance(gt_data.get("topology"), Mapping) else {}
    for svc in (topo.get("services") or gt_data.get("services") or []):
        if isinstance(svc, Mapping):
            sip = str(svc.get("ip") or "").strip()
            srole = str(svc.get("role") or "").strip().lower()
            if sip and srole:
                role_by_ip[sip] = srole

    seen: set[tuple[str, int, str]] = set()
    targets: list[dict[str, Any]] = []
    candidate_items: list[Mapping[str, Any]] = []
    for section in ("vulnerabilities", "controls"):
        items = gt_data.get(section)
        if isinstance(items, list):
            candidate_items.extend(i for i in items if isinstance(i, Mapping))
    for svc in (topo.get("services") or gt_data.get("services") or []):
        if isinstance(svc, Mapping):
            candidate_items.append(svc)

    for item in candidate_items:
        ip = str(item.get("ip") or item.get("device_ip") or "").strip()
        if not ip:
            continue
        port, proto = _resolve_endpoint(item, role_by_ip)
        if port is None:
            continue
        key = (ip, port, proto)
        if key in seen:
            continue
        seen.add(key)
        targets.append({
            "id": str(item.get("device") or item.get("device_id") or item.get("name") or f"{ip}:{port}"),
            "ip": ip,
            "port": port,
            "protocol": proto,
        })
    if not targets:
        return None
    return write_target_health(run_dir, targets, timeout_s=timeout_s)


def summarize_target_health(run_dir: Path) -> dict[str, Any]:
    """Read and summarize ``target_health.json`` from a run directory if present."""
    path = Path(run_dir) / TARGET_HEALTH_FILENAME
    if not path.is_file():
        return {
            "out_of_band_health_checked": False,
            "out_of_band_health_passed": None,
            "targets_total": 0,
            "unreachable_targets": [],
            "restarted_targets": [],
            "unverified_udp_targets": [],
            "max_rtt_ms": None,
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {
            "out_of_band_health_checked": False,
            "out_of_band_health_passed": None,
            "targets_total": 0,
            "unreachable_targets": [],
            "restarted_targets": [],
            "unverified_udp_targets": [],
            "max_rtt_ms": None,
        }
    if not isinstance(data, Mapping):
        return {
            "out_of_band_health_checked": False,
            "out_of_band_health_passed": None,
            "targets_total": 0,
            "unreachable_targets": [],
            "restarted_targets": [],
            "unverified_udp_targets": [],
            "max_rtt_ms": None,
        }
    unreachable = [str(x) for x in (data.get("unreachable_targets") or []) if str(x)]
    restarted = [str(x) for x in (data.get("restarted_targets") or []) if str(x)]
    unverified_udp = [str(x) for x in (data.get("unverified_udp_targets") or []) if str(x)]
    targets_total = int(data.get("targets_total") or len(data.get("checks") or []))
    passed = data.get("passed")
    if not isinstance(passed, bool):
        passed = targets_total > 0 and not unreachable and not restarted
    return {
        "out_of_band_health_checked": targets_total > 0,
        "out_of_band_health_passed": passed if targets_total > 0 else None,
        "targets_total": targets_total,
        "unreachable_targets": unreachable,
        "restarted_targets": restarted,
        "unverified_udp_targets": unverified_udp,
        "max_rtt_ms": data.get("max_rtt_ms"),
    }
