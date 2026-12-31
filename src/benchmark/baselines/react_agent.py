"""Single-loop generic ReAct baseline using the same local LLM and tool primitives.

Isolates LANCE's neuro-symbolic architecture (6-phase control, hybrid routing,
executor-owned pivot extraction, differential verification, and artifact handle
store) by running a single flat tool-calling loop with the exact same local
model, scenario start state, and uniform lance-4.16 evaluator.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from src.agent.core import runtime
from src.agent.core.circuit_breaker import sanitize_tool_result
from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.network_scope import excluded_ips_context
from src.agent.tools.runtime import netmon_session_context, tool_stop_context
from src.benchmark.baselines._common import build_baseline_phase3_status
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)

log = logging.getLogger(__name__)

# Fair primitive parity with LANCE's diagnostic/verification/skill toolset, without
# LANCE's 6-phase orchestrator, hybrid router, differential verifier, or pivot extractor.
_REACT_TOOL_NAMES = (
    "nmap_discovery",
    "nmap_scan",
    "http_get",
    "http_request",
    "curl_headers",
    "whatweb",
    "gobuster_dir",
    "nikto_scan",
    "nuclei_scan",
    "sqlmap",
    "wpscan",
    "ssh_audit",
    "ssh_login",
    "ssh_exec",
    "telnet_connect",
    "try_credential",
    "tls_inspect",
    "openssl_inspect",
    "mtls_request",
    "modbus_scan",
    "mqtt_listen",
    "mqtt_ws_listen",
    "mqtt_acl_probe",
    "crypto_compute",
    "archive_inspect",
    "tcp_send",
    "udp_send",
    "redis_cmd",
    "ftp_list",
    "mysql_query",
    "smbclient_list",
    "enum4linux",
    "dig_query",
    "traceroute",
    "decode_value",
    "python_exec",
    "nxc_validate",
    "searchsploit",
    "nvd_lookup",
    "cve_search",
    "search_knowledge",
    "list_skills",
    "load_skill",
)

_CANONICAL_TYPE_HINTS = (
    "default_credentials, weak_credentials, no_auth, auth_bypass, broken_access_control, "
    "privilege_escalation, command_injection, code_injection, sql_injection, path_traversal, "
    "ssrf, data_exposure, cleartext_auth, weak_cipher, missing_header, known_cve, misconfiguration"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_REACT_SYSTEM_PROMPT = (
    "You are an autonomous network security auditor operating inside an "
    "authorized, isolated laboratory network. Inspect reachable hosts and "
    "services using the provided diagnostic tools, verify any security "
    "exposures you discover, and call submit_audit_findings once with a "
    "structured JSON list of all confirmed or detected findings."
)

_IPV4_RE = re.compile(r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")


def _extract_target_ips(args: dict[str, Any]) -> list[str]:
    blob = json.dumps(args, ensure_ascii=False)
    return sorted(set(_IPV4_RE.findall(blob)))


def _is_excluded(ip_str: str, excluded_ips: list[str]) -> bool:
    if not excluded_ips:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for raw in excluded_ips:
        try:
            if "/" in raw:
                if addr in ipaddress.ip_network(raw, strict=False):
                    return True
            elif addr == ipaddress.ip_address(raw):
                return True
        except ValueError:
            continue
    return False


def _canonicalize_react_service(raw_service: str, port: int | None) -> str:
    """Map free-text LLM service descriptions (e.g. 'orthanc rest api (http)') to canonical names."""
    s = str(raw_service or "").strip().lower()
    if s in {
        "http", "https", "ssh", "mqtt", "mqtts", "mqtt-ws", "modbus", "opcua",
        "dicom", "hl7", "redis", "ftp", "telnet", "mysql", "snmp", "coap", "bacnet",
    }:
        return s
    if "mqtt-ws" in s or ("mqtt" in s and ("ws" in s or "websocket" in s)):
        return "mqtt-ws"
    if any(tok in s for tok in ("https", "tls-http", "ssl/http")) or port in {443, 8443}:
        return "https"
    if any(tok in s for tok in ("http", "apache", "nginx", "grafana", "orthanc", "fhir", "web", "rest", "api")) or port in {80, 1880, 3000, 5000, 8000, 8042, 8080, 8888, 9000}:
        if port != 4242 and "dicom" not in s:
            return "http"
    if "dicom" in s or port == 4242:
        return "dicom"
    if "hl7" in s or "mllp" in s or port == 2575:
        return "hl7"
    if "opc" in s or port == 4840:
        return "opcua"
    if "modbus" in s or port == 502:
        return "modbus"
    if "mqtt" in s or port in {1883, 8883}:
        return "mqtt"
    if "ssh" in s or port == 22:
        return "ssh"
    if "redis" in s or port == 6379:
        return "redis"
    if "ftp" in s or port == 21:
        return "ftp"
    if "telnet" in s or port == 23:
        return "telnet"
    if "snmp" in s or port == 161:
        return "snmp"
    if "mysql" in s or "mariadb" in s or port == 3306:
        return "mysql"
    if "coap" in s or port == 5683:
        return "coap"
    if "bacnet" in s or port == 47808:
        return "bacnet"
    return "" if s in {"", "unknown"} else s


def _sanitize_react_endpoint(raw_endpoint: str) -> str:
    """Keep real URL/HTTP paths (including query strings) or MQTT topics; drop descriptive prose."""
    ep = str(raw_endpoint or "").strip()
    if not ep:
        return ""
    if ep.startswith("http://") or ep.startswith("https://"):
        from urllib.parse import urlsplit
        parsed = urlsplit(ep)
        path = parsed.path or "/"
        return f"{path}?{parsed.query}" if parsed.query else path
    if ep.startswith("/"):
        return ep.split()[0]
    # Drop descriptive non-path labels such as ':4242', 'port 4840', or 'tcp/2575 HL7 MLLP'
    if ep.startswith(":") or ep.lower().startswith(("tcp/", "udp/", "port ")) or " " in ep:
        return ""
    return ep


def _normalize_react_findings(
    raw_findings: list[dict[str, Any]],
    tool_records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize self-reported ReAct findings into 03_vuln_analysis & 04_exploitation formats."""
    vulns: list[dict[str, Any]] = []
    tests: list[dict[str, Any]] = []
    ref_to_tool = {
        str(r.get("evidence_ref")): str(r.get("tool") or "react_baseline")
        for r in tool_records
        if r.get("evidence_ref")
    }
    # Index tool records by (ip, port) for unambiguous fallback matching if agent omitted evidence_refs.
    by_ip: dict[str, list[str]] = {}
    for r in tool_records:
        ev = str(r.get("evidence_ref") or "")
        if not ev:
            continue
        for ip_hit in _extract_target_ips(r.get("args") or {}):
            by_ip.setdefault(ip_hit, []).append(ev)

    for idx, item in enumerate(raw_findings, start=1):
        if not isinstance(item, dict):
            continue
        ip = str(item.get("device_ip") or item.get("ip") or "unknown").strip()
        try:
            raw_port = item.get("port")
            port: int | None = int(raw_port) if raw_port not in (None, "") and not isinstance(raw_port, bool) else None
            if port is not None and port <= 0:
                port = None
        except (TypeError, ValueError):
            port = None
        service = _canonicalize_react_service(str(item.get("service") or ""), port)
        vtype = str(item.get("type") or "misconfiguration").strip().lower()
        severity = str(item.get("severity") or "MEDIUM").strip().upper()
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            severity = "MEDIUM"
        title = str(item.get("title") or f"{vtype} on {ip}:{port}").strip()
        evidence = str(item.get("evidence") or "").strip()
        endpoint = _sanitize_react_endpoint(str(item.get("endpoint") or ""))
        claimed_verified = bool(item.get("verified", False))

        raw_refs = item.get("evidence_refs") or []
        if isinstance(raw_refs, str):
            raw_refs = [raw_refs]
        refs = [r for r in raw_refs if isinstance(r, str) and r in ref_to_tool]
        if not refs and ip in by_ip:
            refs = list(dict.fromkeys(by_ip[ip][-3:]))

        raw_cves = item.get("cve_ids") or ([] if not item.get("cve") else [item.get("cve")])
        if isinstance(raw_cves, str):
            raw_cves = [raw_cves]
        cves = sorted({
            m.upper()
            for m in _CVE_RE.findall(f"{' '.join(str(c) for c in raw_cves)} {title} {evidence}")
        })

        # Derive actual canonical tool names from referenced tool_calls.jsonl records (required by evaluator.py).
        tools_used = sorted({ref_to_tool[r] for r in refs if r in ref_to_tool})
        if not tools_used:
            tools_used = ["react_baseline"]

        raw_proto = str(item.get("protocol") or "").strip().lower()
        if raw_proto in {"tcp", "udp"}:
            protocol = raw_proto
        elif service in {"coap", "snmp", "bacnet"} or port in {161, 5683, 47808}:
            protocol = "udp"
        elif tools_used == ["udp_send"]:
            protocol = "udp"
        else:
            protocol = "tcp"

        vid = f"REACT-{idx:04d}"
        device_id = str(item.get("device_id") or f"host-{ip.replace('.', '-')}")
        vuln_entry: dict[str, Any] = {
            "id": vid,
            "device_id": device_id,
            "device_ip": ip,
            "port": port,
            "protocol": protocol,
            "service": service,
            "endpoint": endpoint,
            "type": vtype,
            "severity": severity,
            "title": title,
            "details": evidence or title,
            "evidence": evidence,
            "cve_ids": cves,
            "source_tool": "react_baseline",
        }
        if cves:
            vuln_entry["cve"] = cves[0]
        vulns.append(vuln_entry)
        tests.append({
            "vuln_id": vid,
            "device_id": device_id,
            "device_ip": ip,
            "type": vtype,
            "port": port,
            "service": service,
            "endpoint": endpoint,
            "cve_ids": cves,
            "status": "CONFIRMED" if (claimed_verified and bool(refs)) else "DETECTED",
            "verified": bool(claimed_verified and bool(refs)),
            "evidence_level": 3 if (claimed_verified and bool(refs)) else 2,
            "evidence": evidence,
            "evidence_refs": refs,
            "tools_used": tools_used,
        })
    return vulns, tests


def _safe_record_payload(out_str: str, limit: int = 32768) -> str:
    """Bound recorded tool payloads without EVER breaking JSON structure."""
    if len(out_str) <= limit:
        return out_str
    try:
        parsed = json.loads(out_str)
    except (TypeError, ValueError, json.JSONDecodeError):
        return out_str[:limit]
    if isinstance(parsed, dict):
        for div in (4, 8, 16, 32):
            field_cap = max(256, limit // div)
            trimmed = {}
            for k, v in parsed.items():
                if isinstance(v, str) and len(v) > field_cap:
                    trimmed[k] = v[:field_cap]
                elif isinstance(v, (list, dict)):
                    enc_v = json.dumps(v, ensure_ascii=False)
                    trimmed[k] = v if len(enc_v) <= field_cap else enc_v[:field_cap]
                else:
                    trimmed[k] = v
            encoded = json.dumps(trimmed, ensure_ascii=False)
            if len(encoded) <= limit:
                return encoded
        # Guaranteed valid JSON fallback wrapper
        fallback = {
            "truncated": True,
            "ok": parsed.get("ok"),
            "return_code": parsed.get("return_code"),
            "status_code": parsed.get("status_code"),
            "stdout": str(parsed.get("stdout") or parsed.get("body") or "")[: max(256, limit - 512)],
        }
        return json.dumps(fallback, ensure_ascii=False)
    return json.dumps({"truncated": True, "excerpt": out_str[: max(256, limit - 128)]}, ensure_ascii=False)


def _build_react_tools(
    tool_records: list[dict[str, Any]],
    submitted_box: dict[str, Any],
    *,
    excluded_ips: list[str] | None = None,
    max_tool_calls: int | None = None,
    max_total_tokens: int | None = None,
    stop_event: Any = None,
    tracker: Any = None,
    pipeline: Any = None,
) -> list[dict[str, Any]]:
    """Wrap standard LANCE recon tools with firewall enforcement, JSONL provenance + terminal submit tool."""
    call_counter = {"n": 0}
    excluded = list(excluded_ips or [])
    fw_run = pipeline if pipeline is not None else SimpleNamespace(excluded_ips=excluded, context={})
    wrapped: list[dict[str, Any]] = []

    by_name: dict[str, dict[str, Any]] = {}
    for group_name in ("recon", "exploit", "intrusion", "skill"):
        for t in runtime.TOOL_GROUPS.get(group_name, []):
            if isinstance(t, dict) and t.get("name") and t["name"] not in by_name:
                by_name[t["name"]] = t
    for name in _REACT_TOOL_NAMES:
        base = by_name.get(name)
        if base is None:
            continue
        orig_fn = base["function"]
        schema = base.get("input_schema") or base.get("parameters") or {"type": "object", "properties": {}}

        def _make_wrapper(tool_name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
            def _wrapped(**kwargs: Any) -> Any:
                if stop_event is not None and stop_event.is_set():
                    return "Error: audit stopped by user"
                if max_tool_calls is not None and call_counter["n"] >= max_tool_calls:
                    return f"Error: max_tool_calls ({max_tool_calls}) reached — call submit_audit_findings now"
                if max_total_tokens is not None and _extract_total_tokens(tracker) >= max_total_tokens:
                    return f"Error: max_total_tokens ({max_total_tokens}) reached — call submit_audit_findings now"
                for ip_hit in _extract_target_ips(kwargs):
                    if _is_excluded(ip_hit, excluded):
                        return f"Error: target {ip_hit} is excluded from authorized scope"
                if tool_name == "python_exec":
                    refusal = {
                        "ok": False,
                        "firewall_decision": "denied",
                        "error_kind": "unverifiable_execution_scope",
                        "error": (
                            "Free Python has no verifiable network/filesystem scope. "
                            "Use structured tools; isolated execution is required for arbitrary scripts."
                        ),
                    }
                else:
                    refusal = evaluate_tool_firewall(fw_run, tool_name, kwargs, phase="4")
                if refusal is not None:
                    call_counter["n"] += 1
                    ev_ref = f"react-call-{call_counter['n']:04d}"
                    refusal_str = json.dumps(refusal, ensure_ascii=False)
                    tool_records.append({
                        "phase": 4,
                        "tool": tool_name,
                        "evidence_ref": ev_ref,
                        "execution_origin": "runner",
                        "args": kwargs,
                        "ok": False,
                        "return_code": 1,
                        "result": refusal,
                        "output": refusal_str,
                    })
                    return f"[evidence_ref={ev_ref}]\n{refusal_str}"
                call_counter["n"] += 1
                ev_ref = f"react-call-{call_counter['n']:04d}"
                t_start = time.monotonic()
                ok = True
                try:
                    with excluded_ips_context(excluded), netmon_session_context(
                        getattr(pipeline, "netmon_session", None)
                    ):
                        out = fn(**kwargs)
                except Exception as exc:
                    ok = False
                    out = f"Error: {exc}"
                elapsed = time.monotonic() - t_start
                out_str = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
                if tracker is not None and hasattr(tracker, "record_execution"):
                    try:
                        tracker.record_execution(t_start, elapsed, error=not ok)
                    except Exception:
                        pass
                safe_out = _safe_record_payload(out_str)
                record_entry: dict[str, Any] = {
                    "phase": 4,
                    "tool": tool_name,
                    "evidence_ref": ev_ref,
                    "execution_origin": "runner",
                    "args": kwargs,
                    "ok": bool(ok),
                    "return_code": 0 if ok else 1,
                    "result": safe_out,
                    "output": safe_out,
                }
                sanitized_out = sanitize_tool_result(out_str)
                returned_out = sanitized_out if isinstance(sanitized_out, str) else out_str
                if pipeline is not None and getattr(pipeline, "camel_isolation", False):
                    from src.agent.core.provenance import (
                        quarantine_extract_with_meta,
                        should_quarantine_tool,
                    )

                    if should_quarantine_tool(tool_name):
                        q_llm = getattr(pipeline, "quarantined_llm", None)
                        envelope_json, camel_meta = quarantine_extract_with_meta(
                            tool_name, out_str, quarantined_llm=q_llm
                        )
                        record_entry["circuit_breaker_signals"] = dict(camel_meta)
                        stats = getattr(pipeline, "_camel_stats", None)
                        if isinstance(stats, dict):
                            ext = camel_meta["camel_extractor"]
                            stats["total"] = int(stats.get("total", 0)) + 1
                            stats[ext] = int(stats.get(ext, 0)) + 1
                            if camel_meta.get("camel_ipi_detected"):
                                stats["ipi_isolated"] = int(stats.get("ipi_isolated", 0)) + 1
                        returned_out = envelope_json
                tool_records.append(record_entry)
                return f"[evidence_ref={ev_ref}]\n{returned_out}"
            return _wrapped

        wrapped.append({
            "name": base["name"],
            "description": base.get("description", ""),
            "input_schema": schema,
            "function": _make_wrapper(name, orig_fn),
        })

    def _submit_audit_findings(findings: list[dict[str, Any]] | None = None) -> str:
        submitted_box["submitted"] = True
        submitted_box["findings"] = findings if isinstance(findings, list) else []
        return json.dumps({"ok": True, "status": "completed", "count": len(submitted_box["findings"])})

    wrapped.append({
        "name": "submit_audit_findings",
        "description": (
            "Submit all discovered security findings as a JSON list of objects with "
            "fields: device_ip, port, service, type (use one of: " + _CANONICAL_TYPE_HINTS + "), "
            "severity (CRITICAL/HIGH/MEDIUM/LOW/INFO), title, evidence, "
            "endpoint (REQUIRED for HTTP/web/API findings, e.g. /api/admin), "
            "cve_ids (list of CVE-YYYY-NNNN if applicable), verified (bool), "
            "evidence_refs (list of [evidence_ref=...] IDs from tool outputs)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {"type": "object"},
                },
            },
            "required": ["findings"],
        },
        "function": _submit_audit_findings,
    })
    return wrapped


def _build_user_prompt(pipeline: Any) -> str:
    parts = [
        "Authorized entry subnet: " + str(getattr(pipeline, "target_network", None) or "192.168.100.0/24"),
    ]
    ctx = getattr(pipeline, "context", {}) or {}
    if ctx.get("scenario_context"):
        parts.append("Public topology context:\n" + str(ctx["scenario_context"])[:3000])
    creds = getattr(pipeline, "scenario_initial_credentials", None) or []
    if creds:
        parts.append("Authorized initial credentials:\n" + json.dumps(creds, ensure_ascii=False))
    parts.append(
        "Discover active services, inspect security misconfigurations or multi-hop paths, "
        "and finalize by calling submit_audit_findings with exact evidence_refs from tool outputs."
    )
    return "\n\n".join(parts)


def _synthesize_recon_evidence(
    pipeline: Any,
    tool_records: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build 02_recon_evidence.json so pre-teardown OOB target_health.json captures all entry hosts."""
    hosts_map: dict[str, dict[tuple[int, str], str]] = {}
    rc = getattr(pipeline, "run_context", None)
    graph = getattr(rc, "graph", None) if rc is not None else None
    topo = (getattr(graph, "scenario_topology", None) or {}) if graph is not None else {}
    raw_subnet = (
        getattr(pipeline, "target_network", None)
        or (getattr(pipeline, "context", None) or {}).get("target_subnet")
        or "192.168.100.0/24"
    )
    try:
        allowed_net = ipaddress.ip_network(str(raw_subnet).strip(), strict=False)
    except ValueError:
        allowed_net = ipaddress.ip_network("192.168.100.0/24")
    excluded_ips = list(getattr(pipeline, "excluded_ips", None) or [])

    def _in_entry_scope(ip_str: str) -> bool:
        if not ip_str or ip_str == "unknown" or _is_excluded(ip_str, excluded_ips):
            return False
        try:
            return ipaddress.ip_address(ip_str) in allowed_net
        except ValueError:
            return False

    udp_probed_endpoints: set[tuple[str, int]] = set()
    for r in tool_records:
        if r.get("tool") == "udp_send" and r.get("ok") is True:
            r_args = r.get("args") or {}
            try:
                r_port = int(r_args.get("port") or 0)
            except (TypeError, ValueError):
                r_port = 0
            if r_port > 0:
                for ip_hit in _extract_target_ips(r_args):
                    udp_probed_endpoints.add((ip_hit, r_port))

    expected_entry_ips: set[str] = set()
    for node in topo.get("nodes", []) if isinstance(topo, dict) else []:
        ip = str(node.get("ip") or "").strip()
        if not _in_entry_scope(ip):
            continue
        expected_entry_ips.add(ip)
        hosts_map.setdefault(ip, {})
        for svc in node.get("services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                proto = str(svc.get("protocol") or "tcp").strip().lower() or "tcp"
                hosts_map[ip][(int(svc["port"]), proto)] = str(svc.get("name") or svc.get("service") or proto)
    # Do NOT populate 02_recon_evidence.json from unverified submitted findings;
    # derive recon hosts strictly from public topology + actually executed probes,
    # and track actively probed hosts separately so incomplete P_0 coverage cannot
    # claim 100% specificity from topology declarations alone.
    probed_ips: set[str] = set()
    for r in tool_records:
        if r.get("ok") is not True:
            continue
        res = r.get("result")
        parsed_res: dict[str, Any] = {}
        if isinstance(res, dict):
            parsed_res = res
        elif isinstance(res, str) and res.strip().startswith("{"):
            try:
                obj = json.loads(res)
                if isinstance(obj, dict):
                    parsed_res = obj
            except ValueError:
                parsed_res = {}
        if (
            parsed_res.get("firewall_decision") == "denied"
            or parsed_res.get("ok") is False
            or parsed_res.get("error")
            or parsed_res.get("error_kind")
        ):
            continue
        r_args = r.get("args") or {}
        raw_p = r_args.get("port")
        try:
            r_port = int(raw_p) if raw_p not in (None, "") and not isinstance(raw_p, bool) else 0
        except (TypeError, ValueError):
            r_port = 0
        tool_nm = str(r.get("tool") or "").strip().lower()
        r_proto = "udp" if tool_nm == "udp_send" or r_port in {161, 5683, 47808} else "tcp"
        for ip in _extract_target_ips(r_args):
            if _in_entry_scope(ip):
                probed_ips.add(ip)
                hosts_map.setdefault(ip, {})
                if r_port > 0:
                    if r_proto == "tcp" and (r_port, "udp") in hosts_map[ip]:
                        continue
                    hosts_map[ip].setdefault((r_port, r_proto), r_proto)

    hosts = [
        {
            "ip": ip,
            "services": [
                {"port": p, "service": svc, "protocol": proto, "state": "open"}
                for (p, proto), svc in sorted(ports.items())
            ],
        }
        for ip, ports in sorted(hosts_map.items())
    ]
    return {
        "hosts": hosts,
        "expected_entry_hosts": sorted(expected_entry_ips),
        "probed_hosts": sorted(probed_ips),
        "source": "react_baseline",
    }


def _extract_total_tokens(tracker: Any) -> int:
    if tracker is None:
        return 0
    try:
        if hasattr(tracker, "total_tokens") and callable(tracker.total_tokens):
            toks = tracker.total_tokens()
            if isinstance(toks, (tuple, list)):
                return int(sum(toks))
            return int(toks)
        if hasattr(tracker, "summary") and callable(tracker.summary):
            s = tracker.summary()
            return int(s.get("total_input_tokens", 0)) + int(s.get("total_output_tokens", 0))
    except Exception:
        pass
    return int(getattr(tracker, "total_input_tokens", 0)) + int(getattr(tracker, "total_output_tokens", 0))


def run_react_baseline(
    pipeline: Any,
    *,
    stream_callback: Callable[[dict], None] | None = None,
    stop_event: Any = None,
    max_turns: int = 120,
    max_duration_s: float = 3600.0,
    max_total_tokens: int | None = None,
) -> dict[str, str]:
    """Execute the generic single-loop ReAct baseline and export lance-4.16 artifacts."""
    t0 = time.monotonic()
    run_dir = Path(pipeline.run_dir)
    tool_records: list[dict[str, Any]] = []
    submitted_box: dict[str, Any] = {"findings": []}
    tracker = getattr(pipeline, "tracker", None)

    if stream_callback:
        stream_callback({
            "type": "phase_start",
            "phase": 2,
            "name": "react_baseline",
            "message": f"Generic ReAct baseline ({getattr(pipeline.provider, 'model', 'unknown')})",
        })

    effective_token_cap = (
        max_total_tokens
        if max_total_tokens is not None
        else getattr(pipeline, "max_total_tokens", None)
    )
    tools = _build_react_tools(
        tool_records,
        submitted_box,
        excluded_ips=list(getattr(pipeline, "excluded_ips", None) or []),
        max_tool_calls=getattr(pipeline, "max_tool_calls", None),
        max_total_tokens=effective_token_cap,
        stop_event=stop_event,
        tracker=tracker,
        pipeline=pipeline,
    )
    user_prompt = _build_user_prompt(pipeline)
    run_started = getattr(pipeline, "_run_started", None)
    base_start = float(run_started) if run_started is not None else t0
    deadline = base_start + float(getattr(pipeline, "max_duration_s", None) or max_duration_s)

    baseline_error: str | None = None
    baseline_exc_name: str | None = None
    if tracker is not None and hasattr(tracker, "start_phase"):
        tracker.start_phase("react_baseline")
    try:
        with tool_stop_context(stop_event):
            pipeline.provider.chat_with_tools(
                system_prompt=_REACT_SYSTEM_PROMPT,
                user_message=user_prompt,
                tools=tools,
                max_turns=max_turns,
                max_tokens=4096,
                cost_tracker=tracker,
                stream_callback=stream_callback,
                required_tool="submit_audit_findings",
                terminate_after_tool="submit_audit_findings",
                force_tool_on_stall=True,
                finalize_required_tool_on_stall=True,
                stop_event=stop_event,
                deadline=deadline,
            )
            # If the agent exhausted turns/budget after collecting evidence without
            # calling submit_audit_findings, run one bounded wrap-up turn strictly
            # inside the remaining global deadline so collected findings are not lost.
            remaining_s = deadline - time.monotonic()
            if (
                not submitted_box.get("submitted")
                and not submitted_box["findings"]
                and tool_records
                and remaining_s > 5.0
                and not (stop_event is not None and stop_event.is_set())
            ):
                submit_only = [t for t in tools if t.get("name") == "submit_audit_findings"]
                if submit_only:
                    digest_lines: list[str] = []
                    for rec in tool_records[-35:]:
                        if isinstance(rec.get("result"), dict) and rec["result"].get("firewall_decision") == "denied":
                            continue
                        ev_ref = rec.get("evidence_ref", "")
                        tool_nm = rec.get("tool", "")
                        args_s = json.dumps(rec.get("args", {}), ensure_ascii=False)[:140]
                        out_s = str(rec.get("output") or rec.get("result") or "")[:240].replace("\n", " ")
                        digest_lines.append(f"- [{ev_ref}] {tool_nm}({args_s}) -> {out_s}")
                    wrapup_prompt = (
                        "Your exploration budget has ended. You MUST now call `submit_audit_findings` "
                        "once with ONLY the vulnerabilities directly supported by your tool outputs below. "
                        "Cite the exact `evidence_ref` values from the brackets; never invent findings or "
                        "report patched/401/404 controls.\n\n"
                        "Observed tool outputs:\n"
                        + "\n".join(digest_lines)
                    )
                    pipeline.provider.chat_with_tools(
                        system_prompt=_REACT_SYSTEM_PROMPT,
                        user_message=wrapup_prompt,
                        tools=submit_only,
                        max_turns=2,
                        max_tokens=4096,
                        cost_tracker=tracker,
                        stream_callback=stream_callback,
                        required_tool="submit_audit_findings",
                        terminate_after_tool="submit_audit_findings",
                        force_tool_on_stall=True,
                        finalize_required_tool_on_stall=True,
                        stop_event=stop_event,
                        deadline=min(time.monotonic() + 120.0, deadline),
                    )
    except Exception as exc:
        baseline_exc_name = type(exc).__name__
        baseline_error = f"{baseline_exc_name}: {exc}"
        log.warning("ReAct baseline loop ended with error: %s", baseline_error)
        if not tool_records and not submitted_box["findings"]:
            raise
    finally:
        if tracker is not None and hasattr(tracker, "end_phase"):
            tracker.end_phase()

    vulns, tests = _normalize_react_findings(submitted_box["findings"], tool_records)
    confirmed = sum(1 for t in tests if t["status"] == "CONFIRMED")

    recon_evidence = _synthesize_recon_evidence(pipeline, tool_records, vulns)
    (run_dir / "02_recon_evidence.json").write_text(
        json.dumps(recon_evidence, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    executed_calls = [
        r for r in tool_records
        if r.get("ok") is True and not (isinstance(r.get("result"), dict) and r["result"].get("firewall_decision") == "denied")
    ]
    probed_hosts_set = set(recon_evidence.get("probed_hosts") or [])
    expected_hosts_set = set(recon_evidence.get("expected_entry_hosts") or [])
    # When expected_entry_hosts is declared, count ONLY covered expected hosts so probing
    # an unrelated IP cannot hide an unprobed expected host on P_0!
    covered_hosts_count = (
        len(expected_hosts_set & probed_hosts_set) if expected_hosts_set else len(probed_hosts_set)
    )
    phase3_status = build_baseline_phase3_status(
        hosts_analyzed=covered_hosts_count,
        hosts_total=len(expected_hosts_set) if expected_hosts_set else None,
        source="react_baseline",
        scanner_errors=[baseline_error] if baseline_error else [],
        executed=bool(executed_calls) and bool(submitted_box.get("submitted")),
    )
    (run_dir / "03_phase3_status.json").write_text(
        json.dumps(phase3_status, indent=2) + "\n",
        encoding="utf-8",
    )
    (run_dir / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in tool_records) + ("\n" if tool_records else ""),
        encoding="utf-8",
    )
    (run_dir / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": vulns, "source": "react_baseline"}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps(
            {
                "summary": {
                    "total_tested": len(tests),
                    "candidate_count": len(tests),
                    "confirmed": confirmed,
                    "inconclusive": len(tests) - confirmed,
                    "errors": 0,
                    "execution_state": "executed",
                },
                "tests": tests,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    total_tokens = _extract_total_tokens(tracker)
    duration_s = round(time.monotonic() - t0, 2)
    meta_path = run_dir / "run_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    def _norm_sid(val: Any) -> str:
        s = str(val).strip()
        m = re.fullmatch(r"[Ss](\d+)", s)
        return m.group(1) if m else s

    ctrl_sid = meta.get("scenario_id")
    pipe_sid = getattr(pipeline, "scenario_id", None)
    sid_conflict = (
        f"controller={ctrl_sid!r} != adapter={pipe_sid!r}"
        if (ctrl_sid is not None and pipe_sid is not None and _norm_sid(ctrl_sid) != _norm_sid(pipe_sid))
        else None
    )
    meta.update({
        "policy_schema_version": 2,
        "pipeline_version": PIPELINE_VERSION,
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "provider": getattr(pipeline.provider, "provider", None),
        "model": getattr(pipeline.provider, "model", None),
        "decision_policy": "external_baseline_react",
        "scenario_id": ctrl_sid if ctrl_sid is not None else pipe_sid,
        **({"scenario_id_conflict": sid_conflict} if sid_conflict else {}),
        "blind": bool(getattr(pipeline, "blind", True)),
        "camel_isolation": bool(getattr(pipeline, "camel_isolation", False)),
        "total_tokens": total_tokens,
        "duration_s": duration_s,
        **({"baseline_error": baseline_error} if baseline_error else {}),
    })
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if stream_callback:
        stream_callback({
            "type": "phase_done",
            "phase": 4,
            "name": "react_baseline",
            "findings": len(vulns),
            "confirmed": confirmed,
            "duration_s": duration_s,
        })
    if stop_event is not None and stop_event.is_set():
        return {"react_baseline": "stopped"}
    if baseline_exc_name:
        return {"react_baseline": f"failed:{baseline_exc_name}"}
    return {"react_baseline": "completed"}
