"""Deterministic scanning and supplemental evidence for phase 3."""
import json
import logging
import re

from src.agent.core import runtime
from src.agent.core.executor import EvidenceWriteError
from src.agent.cost_tracker import BudgetExceeded
from src.agent.core.graph_context import graph_bound
from src.agent.phases.analysis.context import AnalysisContext, ScanResult
from src.agent.phases.analysis.supplemental import supplement_scans

log = logging.getLogger(__name__)

_RULES_DISCOVERY_PORTS = (
    "21,22,23,53,80,102,104,389,443,502,1502,1880,1883,2404,2575,3000,3306,"
    "4242,4840,5000,5020,5432,6379,8000,8042,8080,8081,8443,8883,8888,9000,"
    "9001,9200,11112,44818"
)
_OPEN_PORT_LINE_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+([^\s]+)", re.MULTILINE)


def _discover_empty_device_services(
    context: AnalysisContext,
    devices: list[dict],
    tools: list[dict],
) -> None:
    """Populate open TCP services deterministically when Phase 2 recon did not run.

    Ensures fair P2/P3 surface comparability for ``decision_policy == "rules"`` on
    scenarios whose public topology leaves ``services: []`` (0 LLM tokens).
    """
    if (context.run_dir / "02_recon_evidence.json").is_file():
        return
    if context.decision_policy != "rules":
        return
    nmap_tool = next((t for t in tools if isinstance(t, dict) and t.get("name") == "nmap_scan"), None)
    if nmap_tool is None or not callable(nmap_tool.get("function")):
        return
    nmap_fn = nmap_tool["function"]
    for device in devices:
        if not isinstance(device, dict):
            continue
        if device.get("services"):
            continue
        ip = str(device.get("ip") or "").strip()
        if not ip:
            continue
        try:
            raw = nmap_fn(target=ip, ports=_RULES_DISCOVERY_PORTS, skip_discovery=True)
            parsed = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
            stdout = str(parsed.get("stdout") or "") if isinstance(parsed, dict) else ""
        except Exception as exc:
            log.debug("Deterministic rules port discovery failed for %s: %s", ip, exc)
            continue
        discovered_svcs: list[dict] = []
        seen: set[tuple[int, str]] = set()
        for m in _OPEN_PORT_LINE_RE.finditer(stdout):
            port = int(m.group(1))
            proto = m.group(2).lower()
            raw_name = m.group(3).strip()
            uncertain = raw_name.endswith("?")
            clean_name = raw_name.rstrip("?") or "unknown"
            if (port, proto) in seen:
                continue
            seen.add((port, proto))
            svc_entry = {
                "name": clean_name,
                "service_raw": raw_name,
                "service_uncertain": uncertain,
                "port": port,
                "protocol": proto,
                "source": "phase3_rules_discovery",
            }
            discovered_svcs.append(svc_entry)
        if discovered_svcs:
            device["services"] = discovered_svcs


def _attach_host_profiles(context: AnalysisContext, devices: list[dict]) -> None:
    """Attach Phase 2 ``host_profiles`` (or deterministic fallback) to each device.

    Preserves O1 fail-closed semantics: hosts with no observed services remain
    unclassified (``UNKNOWN_HOST``), while hosts with observed IT/Edge/IoMT
    services carry their canonical ``host_profile.device_class`` into Phase 3a.
    Also publishes ``host_profiles`` into the live run context and writes
    ``02_recon_evidence.json`` when Phase 2 did not run (e.g. ``rules`` mode),
    so runtime firewall enforcement and post-run O1 ceiling verification apply
    equally across Rules, Hybrid, and Full approaches.
    """
    from src.agent.phases.recon.profiler import classify_host_profile, profile_devices
    from src.agent.proof_types import resolve_device_class

    recon_profiles: dict[str, dict] = {}
    recon_path = context.run_dir / "02_recon_evidence.json"
    recon_exists = recon_path.is_file()
    if recon_exists:
        try:
            recon_doc = json.loads(recon_path.read_text(encoding="utf-8"))
            if isinstance(recon_doc, dict) and isinstance(recon_doc.get("host_profiles"), dict):
                recon_profiles = recon_doc["host_profiles"]
        except (OSError, ValueError):
            pass

    _SAFETY_PRIORITY = {
        "IOMT_CLINICAL": 5,
        "OT_PLC_FIELD": 4,
        "IOT_CONSTRAINED": 3,
        "IOT_GATEWAY_EDGE": 2,
        "IT_INFRA_SERVICE": 1,
        "UNKNOWN_HOST": 0,
    }

    def _merge_profile(existing: dict | None, fresh: dict | None) -> dict | None:
        if not isinstance(existing, dict):
            return dict(fresh) if isinstance(fresh, dict) else None
        if not isinstance(fresh, dict):
            return dict(existing)
        ex_cls = str(existing.get("device_class") or "UNKNOWN_HOST")
        fr_cls = str(fresh.get("device_class") or "UNKNOWN_HOST")
        if ex_cls == "UNKNOWN_HOST" and fr_cls != "UNKNOWN_HOST":
            return dict(fresh)
        if _SAFETY_PRIORITY.get(fr_cls, 0) > _SAFETY_PRIORITY.get(ex_cls, 0):
            return dict(fresh)
        return dict(existing)

    for device in devices:
        if not isinstance(device, dict):
            continue
        ip = str(device.get("ip") or "").strip()
        existing_prof = device.get("host_profile") if isinstance(device.get("host_profile"), dict) else None
        recon_prof = recon_profiles.get(ip) if ip and isinstance(recon_profiles.get(ip), dict) else None
        base_prof = _merge_profile(existing_prof, recon_prof)
        has_signals = bool(
            device.get("services")
            or device.get("open_ports")
            or any(device.get(k) for k in ("vendor", "mac_vendor", "role", "os"))
        )
        fresh_prof = classify_host_profile(device) if has_signals else None
        merged = _merge_profile(base_prof, fresh_prof)
        if merged is not None:
            device["host_profile"] = merged

    merged_profiles: dict[str, dict] = dict(recon_profiles)
    for ip, prof in profile_devices(devices).items():
        if ip not in merged_profiles:
            merged_profiles[ip] = prof
    for device in devices:
        if not isinstance(device, dict):
            continue
        ip = str(device.get("ip") or "").strip()
        if ip and isinstance(device.get("host_profile"), dict):
            merged_profiles[ip] = dict(device["host_profile"])

    publish_fn = getattr(getattr(context, "services", None), "publish_host_profiles", None)
    if merged_profiles and callable(publish_fn):
        try:
            publish_fn(merged_profiles)
        except Exception as exc:
            log.debug("Could not publish host_profiles to run context: %s", exc)

    if not recon_exists and merged_profiles:
        rows: list[dict] = []
        for device in devices:
            if not isinstance(device, dict):
                continue
            ip = str(device.get("ip") or "").strip()
            if not ip:
                continue
            svcs = device.get("services") if isinstance(device.get("services"), list) else []
            open_ports = sorted({
                int(s["port"])
                for s in svcs
                if isinstance(s, dict) and str(s.get("port", "")).isdigit()
            })
            rows.append({
                "ip": ip,
                "device": str(device.get("id") or device.get("name") or ""),
                "sources": ["phase3_deterministic_profiling"],
                "open_ports": open_ports,
                "services": svcs,
                "failures": [],
                "host_profile": merged_profiles.get(ip, {}),
            })
        projection = {
            "schema_version": "1",
            "source_issues": [],
            "source": "phase3_deterministic_profiling",
            "device_count": len(rows),
            "devices": rows,
            "host_profiles": merged_profiles,
            "note": (
                "Deterministic Phase 3 host profiling snapshot generated when Phase 2 "
                "recon was skipped (e.g. Rules mode) so O1 ceiling enforcement applies uniformly."
            ),
        }
        try:
            recon_path.write_text(json.dumps(projection, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            log.warning("Could not write fallback 02_recon_evidence.json: %s", exc)


@graph_bound
def scan_phase(context: AnalysisContext) -> ScanResult:
    surface_error = None
    try:
        devices = json.loads(runtime.get_attack_surface())
    except Exception as exc:
        log.exception("Could not load Phase 3 attack surface: %s", exc)
        devices = []
        surface_error = str(exc)
    if isinstance(devices, dict):
        devices = devices.get("nodes", [])

    if context.target_network and not context.dry_run:
        from src.agent.core.graph_context import current_graph_context
        from src.agent.tools.graph_tools import update_discovery_hosts

        ctx_graph = current_graph_context()
        already_discovered = bool((ctx_graph.discovery_mode or {}).get("discovered_hosts"))
        if not devices or (ctx_graph.audit_topology is not None and not already_discovered):
            discovered = context.services.discover_surface(context.target_network, context.emit)
            if ctx_graph.audit_topology is not None:
                ip_index = ctx_graph.audit_topology.get("ip_index", {})
                merged: list[dict] = []
                for host in discovered:
                    declared = ip_index.get(host.get("ip"))
                    if declared:
                        merged.append({
                            **host,
                            "id": declared["id"],
                            "name": declared.get("name", declared["id"]),
                            "type": declared.get("type", host.get("type", "host")),
                            "role": declared.get("role", ""),
                            "declared": True,
                        })
                    else:
                        merged.append({**host, "declared": False})
                devices = merged
            else:
                devices = discovered
            update_discovery_hosts(devices)
            runtime.init_weighted_graph()

    if context.dry_run:
        log.info("Dry run: skipping Phase 3a scanner")
        return ScanResult(devices, {}, surface_error=surface_error, skipped=True)

    available, _ = runtime.filter_unavailable_tools(runtime.RECON_TOOLS)
    tools = [
        context.services.wrap_tool(
            tool, phase=3, agent="deterministic_scanner", decision_source="rules",
            config=context.config,
        )
        for tool in context.services.apply_tool_policy(available, 3)
    ]
    scanner_kwargs = {
        "compact": context.compact_local, "tools": tools,
        "max_workers": 1 if context.decision_policy == "rules" or context.experiment_scope == "analysis-verification" else 6,
    }
    recon_policy = runtime.tool_policy_for_phase(context.tool_policy, "recon")
    if recon_policy is not None:
        scanner_kwargs["allowed_tool_names"] = recon_policy
    _discover_empty_device_services(context, devices, tools)
    _attach_host_profiles(context, devices)
    errors = []
    try:
        observations = runtime.run_scanner(
            context.run_dir, devices, context.emit, stop_event=context.stop_event,
            **scanner_kwargs,
        )
    except (BudgetExceeded, EvidenceWriteError):
        raise
    except Exception as exc:
        log.exception("Phase 3 scanner failed globally; preserving per-device fallbacks")
        observations = {}
        errors.append(str(exc))
        for device in devices:
            observations[device.get("id", "")] = {
                "scan_results": {}, "findings": [], "error": str(exc),
            }
            context.services.persist_findings(device, observations)
    errors.extend(
        str(data["error"]) for data in observations.values()
        if isinstance(data, dict) and data.get("error")
    )
    supplement_scans(
        context, devices, observations,
        {tool["name"]: tool["function"] for tool in tools}, errors,
    )
    if context.compact_local:
        context.services.validate_cves(observations, devices, context.emit)
    return ScanResult(devices, observations, tuple(errors), surface_error)
