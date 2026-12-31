"""Option A: Bounded Recursive P4 Wave 0 -> P3b Peer Re-Analysis -> P4 Wave 1 Loop.

Addresses cross-host authentication and artifact barriers (e.g., an upstream peer
exposes a bearer token, mTLS certificate/key pair, OTA manifest, or credentials
in Wave 0, while a downstream peer previously returned 401/403 or failed mTLS
in Phase 3a/3b before that artifact existed).

Design invariants (O1/O2-safe, zero scenario hooks, toggleable for A/B ablation):
- Controlled by ``run.recursive_p3`` or ``LANCE_HYBRID_RECURSIVE_P3=1`` (default OFF).
- Strictly bounded: at most 1 recursive pass, ``max_peers=2`` peer devices,
  ``max_turns=4`` per peer, ``max_new_candidates=6`` total.
- Never mutates ``03_vuln_analysis.json``: persists an append-only sidecar
  ``03_recursive_candidates.json`` with the SHA-256 of the original Phase 3
  deliverable, explicit input-contract status (``OK``, ``INPUT_UNAVAILABLE``,
  ``INPUT_INVALID``), independent treatment-delivery telemetry, and symbolic
  ``artifact_ref`` provenance.
- Prompt confidentiality: passes ONLY redacted ``artifact://`` handles via
  ``format_symbolic_artifact_handles()`` — never raw tokens, keys, or passwords.
- O1 fail-closed: structurally read-only tools only (GET/HEAD/OPTIONS enforced
  before execution; no ``save_deliverable`` or mutating tools), strictly
  excluding fragile OT/PLC device classes; every candidate still requires full
  Phase 4 O2 verification.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from src.agent.phases.verification.artifact_store import format_symbolic_artifact_handles

log = logging.getLogger(__name__)

RECURSIVE_CANDIDATES_FILENAME = "03_recursive_candidates.json"
RECURSIVE_SCHEMA_VERSION = "2.0"

STATUS_OK = "OK"
STATUS_INPUT_UNAVAILABLE = "INPUT_UNAVAILABLE"
STATUS_INPUT_INVALID = "INPUT_INVALID"

TERM_INPUT_UNAVAILABLE = "INPUT_UNAVAILABLE"
TERM_INPUT_INVALID = "INPUT_INVALID"
TERM_NO_ELIGIBLE = "NO_ELIGIBLE_PEER_OR_ARTIFACT"
TERM_COMPLETED = "COMPLETED_BOUNDED_PASS"

_ACTIONABLE_CROSS_HOST_KINDS = frozenset({
    "bearer_token",
    "jwt",
    "session_cookie",
    "pem_material",
    "ota_manifest",
    "credential_pair",
    "api_key",
    "secret",
})
_HTTP_AUTH_ARTIFACT_KINDS = frozenset({
    "bearer_token",
    "jwt",
    "session_cookie",
    "api_key",
    "credential_pair",
})
_READONLY_RECURSIVE_TOOLS = frozenset({
    "http_request",
    "http_get",
    "mtls_request",
    "curl_headers",
    "archive_inspect",
    "crypto_compute",
})
_READONLY_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
from src.agent.phases.recon.profiler import (
    IOMT_CLINICAL,
    IOT_CONSTRAINED,
    OT_PLC_FIELD,
    UNKNOWN_HOST,
)

_FORBIDDEN_OT_ROLES = frozenset({
    "plc", "modbus_server", "scada", "rtu", "hmi", "opcua_server",
    "ot_opcua_server", "bacnet_server", "ot_bacnet_server", "s7_plc",
    "enip_plc", "ot_plc", "coap_server",
})
_FORBIDDEN_OT_CLASSES = frozenset({
    OT_PLC_FIELD,
    IOMT_CLINICAL,
    IOT_CONSTRAINED,
    UNKNOWN_HOST,
    # Legacy aliases kept for backwards compatibility
    "OT_PLC_RTU",
    "OT_SAFETY_CRITICAL",
    "CONSTRAINED_SENSOR",
})


def _enforce_readonly_http_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """Structurally block non-read-only HTTP methods inside recursive P3b."""
    name = str(tool.get("name") or "")
    fn = tool.get("function")
    if name not in {"http_request", "mtls_request"} or not callable(fn):
        return tool

    def _guarded(*args: Any, **kwargs: Any) -> Any:
        method = str(kwargs.get("method") or "GET").strip().upper()
        if method not in _READONLY_HTTP_METHODS:
            return json.dumps({
                "status": "denied",
                "error": (
                    f"recursive_p3_readonly_violation: method {method!r} is not allowed "
                    "in read-only recursive Phase 3b (allowed: GET, HEAD, OPTIONS)"
                ),
            })
        return fn(*args, **kwargs)

    return {**tool, "function": _guarded}


def recursive_p3_enabled(run: Any = None) -> bool:
    """Return True when Option A bounded recursive P4->P3b loop is enabled."""
    if run is not None and getattr(run, "recursive_p3", None) is not None:
        return bool(getattr(run, "recursive_p3"))
    raw = str(os.environ.get("LANCE_HYBRID_RECURSIVE_P3", "0")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _source_ip_of_artifact(art: dict[str, Any]) -> str:
    raw = str(art.get("source_url") or "").strip()
    if "://" in raw:
        try:
            return str(urlsplit(raw).hostname or "").strip()
        except ValueError:
            return ""
    return raw.split(":", 1)[0].split("/", 1)[0].strip()


def _normalize_service_entry(entry: dict[str, Any]) -> dict[str, Any]:
    name = str(entry.get("service") or entry.get("name") or "").strip().lower()
    try:
        port = int(entry.get("port"))
    except (TypeError, ValueError):
        port = 0
    return {"name": name, "port": port, "protocol": str(entry.get("protocol") or "tcp").strip().lower()}


def load_recursive_inputs(run_dir: Path) -> dict[str, Any]:
    """Load and validate runner-produced topology, graph edges, and auth barriers.

    Explicitly distinguishes:
    - ``OK``: valid devices loaded from runner deliverables
    - ``INPUT_UNAVAILABLE``: none of the required topology/recon deliverables exist
    - ``INPUT_INVALID``: deliverable exists but JSON or required schema is malformed
    """
    recon_ev_path = run_dir / "02_recon_evidence.json"
    graph_ev_path = run_dir / "01_graph_evidence.json"
    legacy_topo_path = run_dir / "01_topology.json"
    legacy_recon_path = run_dir / "02_recon.json"
    barriers_path = run_dir / "04_auth_barriers.json"

    candidate_files = [p for p in (recon_ev_path, graph_ev_path, legacy_topo_path, legacy_recon_path) if p.is_file()]
    if not candidate_files:
        return {
            "status": STATUS_INPUT_UNAVAILABLE,
            "error": "No recon/topology evidence file found (expected 02_recon_evidence.json or 01_graph_evidence.json)",
            "input_sources": [],
            "devices": [],
            "edges": [],
            "barriers_by_ip": {},
        }

    devices_by_ip: dict[str, dict[str, Any]] = {}
    edges: list[tuple[str, str]] = []
    input_sources: list[str] = []
    parse_errors: list[str] = []

    def _merge_device(
        *,
        dev_id: str,
        ip: str,
        role: str = "",
        device_class: str = "",
        read_only_default: bool = False,
        services: list[dict[str, Any]] | None = None,
    ) -> None:
        if not ip:
            return
        cur = devices_by_ip.get(ip)
        norm_svcs = [_normalize_service_entry(s) for s in (services or []) if isinstance(s, dict)]
        if cur is None:
            devices_by_ip[ip] = {
                "device_id": dev_id,
                "device_ip": ip,
                "role": role,
                "device_class": device_class,
                "read_only_default": bool(read_only_default),
                "services": norm_svcs,
            }
            return
        if dev_id and not cur["device_id"]:
            cur["device_id"] = dev_id
        if role and not cur["role"]:
            cur["role"] = role
        if device_class and (not cur["device_class"] or cur["device_class"] == "UNKNOWN_HOST"):
            cur["device_class"] = device_class
        cur["read_only_default"] = bool(cur["read_only_default"] or read_only_default)
        existing_pairs = {(s["name"], s["port"]) for s in cur["services"]}
        for s in norm_svcs:
            if (s["name"], s["port"]) not in existing_pairs:
                cur["services"].append(s)
                existing_pairs.add((s["name"], s["port"]))

    # 1. Primary runner recon deliverable: 02_recon_evidence.json
    if recon_ev_path.is_file():
        try:
            doc = json.loads(recon_ev_path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("devices"), list):
                parse_errors.append("02_recon_evidence.json: missing list field 'devices'")
            else:
                input_sources.append(recon_ev_path.name)
                for item in doc["devices"]:
                    if not isinstance(item, dict):
                        continue
                    ip = str(item.get("ip") or item.get("device_ip") or "").strip()
                    dev_id = str(item.get("device") or item.get("id") or item.get("device_id") or "").strip()
                    hp = item.get("host_profile") if isinstance(item.get("host_profile"), dict) else {}
                    _merge_device(
                        dev_id=dev_id,
                        ip=ip,
                        role=str(item.get("role") or item.get("type") or "").strip().lower(),
                        device_class=str(hp.get("device_class") or item.get("device_class") or "").strip().upper(),
                        read_only_default=bool(hp.get("read_only_default", False)),
                        services=item.get("services") if isinstance(item.get("services"), list) else [],
                    )
        except (OSError, ValueError) as exc:
            parse_errors.append(f"02_recon_evidence.json: {exc}")

    # 2. Primary runner graph deliverable: 01_graph_evidence.json
    if graph_ev_path.is_file():
        try:
            doc = json.loads(graph_ev_path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                parse_errors.append("01_graph_evidence.json: root must be a JSON object")
            else:
                surface = doc.get("attack_surface")
                nodes = doc.get("nodes")
                if not isinstance(surface, list) and not isinstance(nodes, list):
                    parse_errors.append("01_graph_evidence.json: missing list field 'attack_surface'/'nodes'")
                else:
                    input_sources.append(graph_ev_path.name)
                    for item in (surface if isinstance(surface, list) else []) + (nodes if isinstance(nodes, list) else []):
                        if not isinstance(item, dict):
                            continue
                        ip = str(item.get("ip") or item.get("device_ip") or "").strip()
                        dev_id = str(item.get("id") or item.get("device_id") or item.get("name") or "").strip()
                        _merge_device(
                            dev_id=dev_id,
                            ip=ip,
                            role=str(item.get("role") or item.get("type") or "").strip().lower(),
                            device_class=str(item.get("device_class") or "").strip().upper(),
                            services=item.get("services") if isinstance(item.get("services"), list) else [],
                        )
                    for edge in doc.get("edges") or []:
                        if isinstance(edge, dict):
                            src = str(edge.get("source") or "").strip()
                            dst = str(edge.get("target") or "").strip()
                            if src and dst:
                                edges.append((src, dst))
        except (OSError, ValueError) as exc:
            parse_errors.append(f"01_graph_evidence.json: {exc}")

    # 3. Legacy fallback (unit tests / older archives)
    for leg in (legacy_topo_path, legacy_recon_path):
        if not leg.is_file() or devices_by_ip:
            continue
        try:
            doc = json.loads(leg.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                parse_errors.append(f"{leg.name}: root must be a JSON object")
                continue
            nodes = doc.get("devices") or doc.get("nodes") or doc.get("hosts")
            if not isinstance(nodes, list):
                parse_errors.append(f"{leg.name}: missing list field 'devices'/'nodes'/'hosts'")
                continue
            input_sources.append(leg.name)
            for item in nodes:
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip") or item.get("device_ip") or "").strip()
                dev_id = str(item.get("id") or item.get("device_id") or item.get("device") or "").strip()
                hp = item.get("host_profile") if isinstance(item.get("host_profile"), dict) else {}
                _merge_device(
                    dev_id=dev_id,
                    ip=ip,
                    role=str(item.get("role") or item.get("type") or "").strip().lower(),
                    device_class=str(hp.get("device_class") or item.get("device_class") or "").strip().upper(),
                    read_only_default=bool(hp.get("read_only_default", False)),
                    services=item.get("services") if isinstance(item.get("services"), list) else [],
                )
            for edge in doc.get("edges") or []:
                if isinstance(edge, dict):
                    src = str(edge.get("source") or "").strip()
                    dst = str(edge.get("target") or "").strip()
                    if src and dst:
                        edges.append((src, dst))
        except (OSError, ValueError) as exc:
            parse_errors.append(f"{leg.name}: {exc}")

    # 4. Optional runner auth-barrier ledger: 04_auth_barriers.json
    barriers_by_ip: dict[str, list[dict[str, Any]]] = {}
    if barriers_path.is_file():
        try:
            bdoc = json.loads(barriers_path.read_text(encoding="utf-8"))
            if isinstance(bdoc, dict) and isinstance(bdoc.get("barriers"), list):
                input_sources.append(barriers_path.name)
                for b in bdoc["barriers"]:
                    if not isinstance(b, dict):
                        continue
                    bip = str(b.get("device_ip") or "").strip()
                    if bip:
                        barriers_by_ip.setdefault(bip, []).append(b)
            else:
                parse_errors.append("04_auth_barriers.json: missing list field 'barriers'")
        except (OSError, ValueError) as exc:
            parse_errors.append(f"04_auth_barriers.json: {exc}")

    valid_devices = [d for d in devices_by_ip.values() if d.get("device_id") and d.get("device_ip")]
    if not valid_devices:
        return {
            "status": STATUS_INPUT_INVALID,
            "error": "; ".join(parse_errors) if parse_errors else "Topology/recon evidence contained zero valid devices",
            "input_sources": input_sources,
            "devices": [],
            "edges": edges,
            "barriers_by_ip": barriers_by_ip,
        }

    return {
        "status": STATUS_OK,
        "error": "; ".join(parse_errors) if parse_errors else None,
        "input_sources": input_sources,
        "devices": valid_devices,
        "edges": edges,
        "barriers_by_ip": barriers_by_ip,
    }


def _scan_saw_auth_or_tls_barrier(scan_path: Path) -> tuple[bool, bool]:
    """Return (saw_auth_401_403, saw_tls_or_https) from a Phase 3a scan file."""
    if not scan_path.is_file():
        return False, False
    try:
        raw = json.loads(scan_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, False
    scan_res = raw.get("scan_results") if isinstance(raw, dict) and isinstance(raw.get("scan_results"), dict) else raw
    if not isinstance(scan_res, dict):
        return False, False
    saw_auth = False
    saw_tls = "https" in scan_res or "tls" in scan_res
    for entries in scan_res.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            res = entry.get("result")
            if isinstance(res, str):
                try:
                    res = json.loads(res)
                except ValueError:
                    res = {"stdout": res}
            if not isinstance(res, dict):
                continue
            sc = res.get("status_code")
            if sc in {401, 403}:
                saw_auth = True
            blob = f"{res.get('stdout') or ''} {res.get('stderr') or ''} {res.get('body') or ''}".casefold()
            if any(tok in blob for tok in ("401 unauthorized", "403 forbidden", "authorization required", "bearer", "client certificate", "mtls")):
                saw_auth = True
            if any(tok in blob for tok in ("ssl", "tls", "certificate required", "handshake")):
                saw_tls = True
    return saw_auth, saw_tls


def _is_http_service(svcs: list[dict[str, Any]]) -> tuple[bool, bool, bool]:
    """Return (has_http, has_https_mtls, has_mqtt) handling nmap names like http-proxy? and ssl/https-alt?."""
    has_http = False
    has_https = False
    has_mqtt = False
    for s in svcs:
        name = str(s.get("name") or s.get("service") or "").strip().lower()
        try:
            port = int(s.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if "http" in name or "web" in name or port in {80, 443, 8000, 8080, 8443, 8042}:
            has_http = True
        if "https" in name or "ssl/" in name or "tls" in name or port in {443, 8443}:
            has_https = True
        if "mqtt" in name or port in {1883, 8883}:
            has_mqtt = True
    return has_http, has_https, has_mqtt


def select_recursive_peers(
    run_dir: Path,
    shared_artifacts: list[dict[str, Any]],
    existing_vulns: list[dict[str, Any]],
    *,
    max_peers: int = 2,
    loaded_inputs: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Select up to ``max_peers`` non-OT peer devices eligible for bounded recursive P3b."""
    inputs = loaded_inputs if loaded_inputs is not None else load_recursive_inputs(run_dir)
    if inputs.get("status") != STATUS_OK:
        return []

    actionable_arts = [
        a for a in (shared_artifacts or [])
        if isinstance(a, dict)
        and str(a.get("kind") or "").strip().lower() in _ACTIONABLE_CROSS_HOST_KINDS
        and str(a.get("artifact_ref") or "").startswith("artifact://")
    ]
    if not actionable_arts:
        return []

    art_kinds = {str(a.get("kind") or "").strip().lower() for a in actionable_arts}
    art_source_ips = {_source_ip_of_artifact(a) for a in actionable_arts} - {""}
    devices = inputs.get("devices") or []
    edges = inputs.get("edges") or []
    barriers_by_ip = inputs.get("barriers_by_ip") or {}

    ip_to_dev_id = {str(d["device_ip"]): str(d["device_id"]) for d in devices}
    origin_dev_ids = {ip_to_dev_id[ip] for ip in art_source_ips if ip in ip_to_dev_id}

    graph_adjacent_ids: set[str] = set()
    for src, dst in edges:
        if src in origin_dev_ids:
            graph_adjacent_ids.add(dst)
        if dst in origin_dev_ids:
            graph_adjacent_ids.add(src)

    # Phase 3 routing reasons (e.g. peer_referenced_http_surface)
    peer_referenced_ids: set[str] = set()
    p3r_path = run_dir / "03_hybrid_routing.json"
    if p3r_path.is_file():
        try:
            p3r = json.loads(p3r_path.read_text(encoding="utf-8"))
            for d in p3r.get("devices") or []:
                if isinstance(d, dict) and "peer_referenced_http_surface" in (d.get("reasons") or []):
                    peer_referenced_ids.add(str(d.get("device_id") or "").strip())
        except (OSError, ValueError):
            pass

    # Devices that already have high-confidence Phase 4 confirmed actionable vulns
    confirmed_ips: set[str] = set()
    ex_dir = run_dir / "04_exploits"
    if ex_dir.is_dir():
        for fp in ex_dir.glob("*.json"):
            try:
                doc = json.loads(fp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(doc, dict) and str(doc.get("status") or "").upper() in {"CONFIRMED", "EXPLOITED"}:
                if int(doc.get("evidence_level") or 0) >= 3 and doc.get("device_ip"):
                    confirmed_ips.add(str(doc["device_ip"]).strip())

    scored: list[tuple[int, str, dict[str, Any]]] = []
    for dev in devices:
        dev_id = str(dev.get("device_id") or "").strip()
        dev_ip = str(dev.get("device_ip") or "").strip()
        if not dev_id or not dev_ip:
            continue
        # Must be a cross-host peer (not the sole origin of all artifacts)
        if art_source_ips and dev_ip in art_source_ips and len(art_source_ips) == 1:
            continue
        role = str(dev.get("role") or "").strip().lower()
        dev_class = str(dev.get("device_class") or "").strip().upper()
        if (
            role in _FORBIDDEN_OT_ROLES
            or role.startswith(("iomt_", "ot_"))
            or dev_class in _FORBIDDEN_OT_CLASSES
            or bool(dev.get("read_only_default"))
        ):
            continue

        svcs = dev.get("services") or []
        has_http, has_https_mtls, has_mqtt = _is_http_service(svcs)
        if not (has_http or has_mqtt):
            continue

        dev_barriers = barriers_by_ip.get(dev_ip) or []
        barrier_reasons = {
            str(r).strip().lower()
            for b in dev_barriers
            for r in (b.get("reasons") or [])
        }
        barrier_endpoints: list[str] = []
        for b in dev_barriers:
            for ep in b.get("observed_endpoints") or []:
                ep_s = str(ep or "").strip()
                if ep_s and ep_s not in barrier_endpoints:
                    barrier_endpoints.append(ep_s)

        saw_scan_auth, saw_scan_tls = _scan_saw_auth_or_tls_barrier(run_dir / "03_scans" / f"{dev_id}.json")
        is_router = role == "router" or dev_id.endswith("-router")

        score = 0
        reasons: list[str] = []

        if "observed_http_401_auth_required" in barrier_reasons and bool(art_kinds & _HTTP_AUTH_ARTIFACT_KINDS):
            score += 5
            reasons.append("barrier_401_with_http_auth_artifact")
        if "observed_mtls_client_cert_required" in barrier_reasons and "pem_material" in art_kinds:
            score += 5
            reasons.append("barrier_mtls_with_pem_artifact")
        if dev_id in graph_adjacent_ids:
            score += 4
            reasons.append("graph_edge_from_artifact_origin")
        if dev_id in peer_referenced_ids:
            score += 3
            reasons.append("peer_referenced_http_surface")
        if (has_https_mtls or saw_scan_tls) and "pem_material" in art_kinds and "barrier_mtls_with_pem_artifact" not in reasons:
            score += 3
            reasons.append("https_mtls_with_pem_artifact")
        if "observed_http_403_forbidden" in barrier_reasons and not is_router and bool(art_kinds & _HTTP_AUTH_ARTIFACT_KINDS):
            score += 2
            reasons.append("barrier_403_non_router_with_auth_artifact")
        if saw_scan_auth and not is_router and "barrier_401_with_http_auth_artifact" not in reasons:
            score += 2
            reasons.append("observed_401_403_scan_barrier")
        if has_mqtt and ("observed_mqtt_auth_refusal" in barrier_reasons) and bool(art_kinds & {"credential_pair", "pem_material"}):
            score += 2
            reasons.append("mqtt_barrier_with_credential_artifact")
        if has_http and not is_router and dev_ip not in confirmed_ips and bool(art_kinds & {"bearer_token", "jwt", "ota_manifest", "secret", "api_key"}):
            score += 1
            reasons.append("unconfirmed_http_peer_with_upstream_artifact")

        if is_router:
            score -= 3
            reasons.append("router_deprioritized")

        if score >= 3:
            scored.append((score, dev_id, {
                "device_id": dev_id,
                "device_ip": dev_ip,
                "role": role,
                "device_class": dev_class,
                "services": svcs,
                "barrier_reasons": sorted(barrier_reasons),
                "observed_endpoints": barrier_endpoints[:8],
                "score": score,
                "reasons": reasons,
            }))

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:max(1, int(max_peers))]]


def _extract_candidates_from_json_text(raw_text: str) -> list[dict[str, Any]]:
    """Parse structured vulnerability candidate list from bounded recursive P3b output."""
    if not raw_text:
        return []
    txt = raw_text.strip()
    start = txt.find("{")
    end = txt.rfind("}")
    if start == -1 or end <= start:
        return []
    try:
        doc = json.loads(txt[start:end + 1])
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    vulns = doc.get("vulnerabilities")
    return [v for v in vulns if isinstance(v, dict)] if isinstance(vulns, list) else []


def _count_agent_tool_calls(run_dir: Path, agent_name: str) -> int:
    ledger = run_dir / "tool_calls.jsonl"
    if not ledger.is_file():
        return 0
    count = 0
    try:
        for line in ledger.read_text(encoding="utf-8", errors="replace").splitlines():
            if agent_name not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and str(rec.get("agent") or "") == agent_name:
                count += 1
    except OSError:
        return 0
    return count


def run_bounded_recursive_p3(
    run: Any,
    shared_artifacts: list[dict[str, Any]],
    existing_vulns: list[dict[str, Any]],
    *,
    existing_dedup_keys: set[tuple],
    dedup_key_fn: Callable[[dict[str, Any]], tuple | None],
    max_peers: int = 2,
    max_turns: int = 5,
    max_data_tool_calls: int = 3,
    max_new_candidates: int = 6,
    stream_callback: Callable[[dict], None] | None = None,
) -> list[dict[str, Any]]:
    """Execute one strictly bounded recursive P3b pass over artifact-unlocked peer devices.

    Writes append-only ``03_recursive_candidates.json`` without mutating
    ``03_vuln_analysis.json``, and returns newly discovered deduplicated
    vulnerability dicts ready for Phase 4 Wave 1 verification.
    """
    run_dir = Path(run.run_dir)
    orig_sha = _sha256_file(run_dir / "03_vuln_analysis.json")
    inputs = load_recursive_inputs(run_dir)
    handles_note = format_symbolic_artifact_handles(shared_artifacts)
    artifact_refs_used = [
        str(a.get("artifact_ref"))
        for a in (shared_artifacts or [])
        if isinstance(a, dict) and str(a.get("artifact_ref") or "").startswith("artifact://")
    ]

    def _write_sidecar(
        *,
        input_status: str,
        termination_reason: str,
        peers_selected: list[dict[str, Any]],
        candidates: list[dict[str, Any]],
        treatment_executed: bool,
        peer_telemetry: list[dict[str, Any]] | None = None,
        input_error: str | None = None,
    ) -> None:
        sidecar = {
            "schema_version": RECURSIVE_SCHEMA_VERSION,
            "input_contract_status": input_status,
            "input_error": input_error,
            "input_sources": inputs.get("input_sources") or [],
            "loaded_device_count": len(inputs.get("devices") or []),
            "loaded_edge_count": len(inputs.get("edges") or []),
            "loaded_barrier_count": sum(len(v) for v in (inputs.get("barriers_by_ip") or {}).values()),
            "original_analysis_sha256": orig_sha,
            "artifact_refs_used": artifact_refs_used,
            "peers_selected": peers_selected,
            "treatment_executed": treatment_executed,
            "peer_telemetry": peer_telemetry or [],
            "candidates": candidates,
            "termination_reason": termination_reason,
        }
        (run_dir / RECURSIVE_CANDIDATES_FILENAME).write_text(
            json.dumps(sidecar, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
        )

    if inputs.get("status") != STATUS_OK:
        err_status = str(inputs.get("status") or STATUS_INPUT_INVALID)
        log.warning("Recursive P3b aborted due to input contract %s: %s", err_status, inputs.get("error"))
        _write_sidecar(
            input_status=err_status,
            termination_reason=TERM_INPUT_UNAVAILABLE if err_status == STATUS_INPUT_UNAVAILABLE else TERM_INPUT_INVALID,
            peers_selected=[],
            candidates=[],
            treatment_executed=False,
            input_error=inputs.get("error"),
        )
        return []

    peers = select_recursive_peers(
        run_dir,
        shared_artifacts,
        existing_vulns,
        max_peers=max_peers,
        loaded_inputs=inputs,
    )
    if not peers or not handles_note:
        _write_sidecar(
            input_status=STATUS_OK,
            termination_reason=TERM_NO_ELIGIBLE,
            peers_selected=[],
            candidates=[],
            treatment_executed=False,
        )
        return []

    from src.agent.core import runtime
    available_recon, _ = runtime.filter_unavailable_tools(runtime.RECON_TOOLS)
    readonly_base = [t for t in available_recon if t.get("name") in _READONLY_RECURSIVE_TOOLS]
    if hasattr(run, "_apply_scenario_tool_policy"):
        readonly_base = run._apply_scenario_tool_policy(readonly_base, 3)

    new_candidates: list[dict[str, Any]] = []
    peer_telemetry: list[dict[str, Any]] = []
    seen_keys = set(existing_dedup_keys)
    next_idx = 1

    for peer in peers:
        if getattr(run, "_stop_event", None) is not None and run._stop_event.is_set():
            break
        if len(new_candidates) >= max_new_candidates:
            break
        dev_id = peer["device_id"]
        dev_ip = peer["device_ip"]
        svcs_str = ", ".join(
            f"{s.get('name', '?')}:{s.get('port', '?')}"
            for s in (peer.get("services") or []) if isinstance(s, dict)
        )
        barrier_str = ", ".join(peer.get("barrier_reasons") or []) or "none"
        obs_eps = ", ".join(peer.get("observed_endpoints") or []) or "/"

        phase_name = f"recursive_p3_{dev_id}"
        emitted_via_tool: list[dict[str, Any]] = []

        def _emit_recursive_candidates(vulnerabilities: list[dict[str, Any]] | None = None) -> str:
            if isinstance(vulnerabilities, list):
                for item in vulnerabilities:
                    if isinstance(item, dict):
                        emitted_via_tool.append(dict(item))
            return json.dumps({
                "ok": True,
                "accepted": len(emitted_via_tool),
                "note": "Candidates queued for Phase 4 Wave verification (03_vuln_analysis.json untouched).",
            })

        emit_tool_def: dict[str, Any] = {
            "name": "emit_recursive_candidates",
            "description": (
                "Finalize this read-only recursive Phase 3b pass by emitting newly discovered, "
                "evidence-backed vulnerability candidates for this peer (pass [] if none found). "
                "Does NOT write to disk."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "vulnerabilities": {
                        "type": "array",
                        "description": "List of newly discovered concrete vulnerability candidates on this peer.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "device_id": {"type": "string"},
                                "device_ip": {"type": "string"},
                                "type": {"type": "string"},
                                "severity": {"type": "string"},
                                "service": {"type": "string"},
                                "port": {"type": "integer"},
                                "endpoint": {"type": "string"},
                                "details": {"type": "string"},
                                "evidence": {"type": "string"},
                            },
                            "required": ["device_id", "device_ip", "type", "endpoint", "details"],
                        },
                    }
                },
                "required": ["vulnerabilities"],
            },
            "function": _emit_recursive_candidates,
        }

        peer_tools = [
            _enforce_readonly_http_tool(run._wrap_tool(dict(t), phase=3, agent=phase_name))
            for t in readonly_base
        ] + [emit_tool_def]
        system_prompt = (
            "You are performing a strictly bounded, READ-ONLY recursive Phase 3b security analysis "
            "on ONE peer device after upstream artifacts were discovered on another host.\n"
            "RULES:\n"
            "1. Use ONLY read-only probes (http_request with method='GET'/'HEAD'/'OPTIONS', mtls_request with method='GET', curl_headers, crypto_compute, archive_inspect).\n"
            "2. NEVER perform destructive writes, state mutations, or OT actuator commands.\n"
            "3. Pass symbolic artifact:// handles directly in tool arguments (the runner resolves them transparently):\n"
            "   - For HTTP bearer/JWT handles: http_request(url='http://IP:PORT/path', method='GET', headers={'Authorization': 'Bearer artifact://...'})\n"
            "   - For mTLS PEM handles: mtls_request(url='https://IP:PORT/path', method='GET', certificate_pem='artifact://...(pem_role=certificate)', private_key_pem='artifact://...(pem_role=private_key)')\n"
            f"4. You have at most {max_data_tool_calls} read-only probe calls to inspect the authenticated surface "
            "(e.g., '/', '/openapi.json', '/docs', '/api/', or routes referenced in responses) and identify concrete authorization/access-control/update flaws.\n"
            "5. ALWAYS finish by calling emit_recursive_candidates(vulnerabilities=[...]) with every newly uncovered, response-backed candidate on this peer (or [] if none)."
        )
        user_msg = (
            f"Target peer device: {dev_id} ({dev_ip})\n"
            f"Observed services: [{svcs_str}]\n"
            f"Observed auth barriers: [{barrier_str}]\n"
            f"Previously probed endpoints: [{obs_eps}]\n"
            f"Selection reasons: {peer['reasons']}\n\n"
            f"{handles_note}\n\n"
            f"Run up to {max_data_tool_calls} targeted READ-ONLY checks against {dev_id} ({dev_ip}) using the compatible symbolic handle(s) above "
            "to map its authenticated API/mTLS surface, then call emit_recursive_candidates(vulnerabilities=[...])."
        )
        stop_event = getattr(run, "_stop_event", None)
        deadline = (
            (run._run_started + run.max_duration_s)
            if getattr(run, "max_duration_s", None) is not None and getattr(run, "_run_started", None) is not None
            else None
        )
        from src.agent.tools.runtime import tool_stop_context

        peer_err = None
        run.tracker.start_phase(phase_name)
        try:
            with tool_stop_context(stop_event):
                reply_text = run.provider.chat_with_tools(
                    system_prompt=system_prompt,
                    user_message=user_msg,
                    tools=peer_tools,
                    max_turns=max_turns,
                    max_tokens=2048,
                    cost_tracker=run.tracker,
                    stream_callback=run._model_stream_callback(stream_callback, phase=3, agent=phase_name),
                    max_data_tool_calls=max_data_tool_calls,
                    required_tool="emit_recursive_candidates",
                    terminate_after_tool="emit_recursive_candidates",
                    finalize_required_tool_on_stall=True,
                    stop_event=stop_event,
                    deadline=deadline,
                )
        except Exception as exc:
            log.warning("Recursive P3b failed for %s: %s", dev_id, exc)
            peer_err = type(exc).__name__
            reply_text = ""
        finally:
            try:
                run.tracker.end_phase()
            except Exception:
                pass

        parsed = list(emitted_via_tool) if emitted_via_tool else _extract_candidates_from_json_text(str(reply_text or ""))
        emitted_for_peer = 0
        for cand in parsed:
            if len(new_candidates) >= max_new_candidates:
                break
            cand_norm = dict(cand)
            cand_norm.setdefault("device_id", dev_id)
            cand_norm.setdefault("device_ip", dev_ip)
            if str(cand_norm.get("device_ip") or "").strip() != dev_ip:
                # Strict target binding: recursive pass on peer X may only emit claims for peer X
                continue
            if not str(cand_norm.get("type") or "").strip():
                continue
            dkey = dedup_key_fn(cand_norm)
            if dkey is not None and dkey in seen_keys:
                continue
            if dkey is not None:
                seen_keys.add(dkey)
            cand_norm["id"] = f"RECV-{next_idx:03d}"
            next_idx += 1
            cand_norm["source"] = "recursive_p3b"
            cand_norm["status"] = "UNVERIFIED"
            cand_norm["recursive_artifact_refs"] = list(artifact_refs_used)
            new_candidates.append(cand_norm)
            emitted_for_peer += 1

        peer_telemetry.append({
            "device_id": dev_id,
            "device_ip": dev_ip,
            "tool_calls_observed": _count_agent_tool_calls(run_dir, phase_name),
            "candidates_emitted": emitted_for_peer,
            "error": peer_err,
        })

    _write_sidecar(
        input_status=STATUS_OK,
        termination_reason=TERM_COMPLETED,
        peers_selected=peers,
        candidates=new_candidates,
        treatment_executed=True,
        peer_telemetry=peer_telemetry,
    )
    print(
        f"  [Recursive P3b] Re-analyzed {len(peers)} peer(s) -> {len(new_candidates)} new Wave-1 candidate(s) "
        f"(sidecar: {RECURSIVE_CANDIDATES_FILENAME})"
    )
    return new_candidates
