"""Option A: Bounded Recursive P4 Wave 0 -> P3b Peer Re-Analysis -> P4 Wave 1 Loop.

Addresses cross-host authentication and artifact barriers (e.g., an upstream peer
exposes a bearer token, mTLS certificate bundle, OTA manifest, or derivation secret
in Wave 0, while a downstream peer previously returned 401/403 or closed TLS in
Phase 3a/3b before that artifact existed).

Design invariants (O1/O2-safe, zero scenario hooks, toggleable for A/B ablation):
- Controlled by ``run.recursive_p3`` or ``LANCE_HYBRID_RECURSIVE_P3=1`` (default OFF).
- Strictly bounded: at most 1 recursive pass, ``max_peers=2`` peer devices,
  ``max_turns=4`` per peer, ``max_new_candidates=6`` total.
- Never mutates ``03_vuln_analysis.json``: persists an append-only sidecar
  ``03_recursive_candidates.json`` with the SHA-256 of the original Phase 3
  deliverable, symbolic ``artifact_ref`` provenance, and explicit status.
- Prompt confidentiality: passes ONLY redacted ``artifact://`` handles via
  ``format_symbolic_artifact_handles()`` — never raw tokens, keys, or passwords.
- O1 fail-closed: read-only Phase 3 tools only, strictly excluding fragile OT/PLC
  device classes; every candidate still requires full Phase 4 O2 verification.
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
RECURSIVE_SCHEMA_VERSION = "1.0"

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
_READONLY_RECURSIVE_TOOLS = frozenset({
    "http_request",
    "http_get",
    "mtls_request",
    "curl_headers",
    "archive_inspect",
    "crypto_compute",
})
_READONLY_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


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
_FORBIDDEN_OT_ROLES = frozenset({
    "plc", "modbus_server", "scada", "rtu", "hmi", "opcua_server",
    "bacnet_server", "s7_plc", "enip_plc", "ot_plc",
})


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


def _load_topology_devices(run_dir: Path) -> list[dict[str, Any]]:
    for fname in ("01_topology.json", "02_recon.json"):
        p = run_dir / fname
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            nodes = doc.get("devices") or doc.get("nodes") or doc.get("hosts") or []
            if isinstance(nodes, list) and nodes:
                return [n for n in nodes if isinstance(n, dict)]
    return []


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


def select_recursive_peers(
    run_dir: Path,
    shared_artifacts: list[dict[str, Any]],
    existing_vulns: list[dict[str, Any]],
    *,
    max_peers: int = 2,
) -> list[dict[str, Any]]:
    """Select up to ``max_peers`` non-OT peer devices eligible for bounded recursive P3b."""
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

    # Check Phase 3 routing reasons (e.g. peer_referenced_http_surface)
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

    # Track devices that already have high-confidence Phase 4 confirmed actionable vulns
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

    devices = _load_topology_devices(run_dir)
    scored: list[tuple[int, str, dict[str, Any]]] = []
    for dev in devices:
        dev_id = str(dev.get("id") or dev.get("device_id") or "").strip()
        dev_ip = str(dev.get("ip") or dev.get("device_ip") or "").strip()
        if not dev_id or not dev_ip:
            continue
        # Must be a cross-host peer (not the sole origin of all artifacts)
        if art_source_ips and dev_ip in art_source_ips and len(art_source_ips) == 1:
            continue
        role = str(dev.get("role") or dev.get("type") or "").strip().lower()
        dev_class = str(dev.get("device_class") or "").strip().upper()
        if role in _FORBIDDEN_OT_ROLES or dev_class in {"OT_PLC_RTU", "OT_SAFETY_CRITICAL", "CONSTRAINED_SENSOR"}:
            continue

        svcs = dev.get("services") or []
        svc_names = {str(s.get("name") or s.get("service") or "").strip().lower() for s in svcs if isinstance(s, dict)}
        svc_ports = set()
        for s in svcs:
            if isinstance(s, dict):
                try:
                    svc_ports.add(int(s.get("port")))
                except (TypeError, ValueError):
                    pass
        has_http = bool(svc_names & {"http", "https", "web"} or svc_ports & {80, 443, 8000, 8080, 8443, 8042})
        has_https_mtls = bool("https" in svc_names or svc_ports & {443, 8443})
        has_mqtt = bool("mqtt" in svc_names or svc_ports & {1883, 8883})
        if not (has_http or has_mqtt):
            continue

        saw_auth, saw_tls = _scan_saw_auth_or_tls_barrier(run_dir / "03_scans" / f"{dev_id}.json")
        score = 0
        reasons: list[str] = []
        if saw_auth:
            score += 3
            reasons.append("observed_401_403_barrier")
        if dev_id in peer_referenced_ids:
            score += 3
            reasons.append("peer_referenced_http_surface")
        if (has_https_mtls or saw_tls) and ("pem_material" in art_kinds):
            score += 3
            reasons.append("https_mtls_with_pem_artifact")
        if has_mqtt and ("credential_pair" in art_kinds or "pem_material" in art_kinds):
            score += 2
            reasons.append("mqtt_with_credential_artifact")
        if has_http and dev_ip not in confirmed_ips and bool(art_kinds & {"bearer_token", "jwt", "ota_manifest", "secret", "api_key"}):
            score += 1
            reasons.append("unconfirmed_http_peer_with_upstream_artifact")

        if score >= 2:
            scored.append((score, dev_id, {
                "device_id": dev_id,
                "device_ip": dev_ip,
                "role": role,
                "services": svcs,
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


def run_bounded_recursive_p3(
    run: Any,
    shared_artifacts: list[dict[str, Any]],
    existing_vulns: list[dict[str, Any]],
    *,
    existing_dedup_keys: set[tuple],
    dedup_key_fn: Callable[[dict[str, Any]], tuple | None],
    max_peers: int = 2,
    max_turns: int = 4,
    max_new_candidates: int = 6,
    stream_callback: Callable[[dict], None] | None = None,
) -> list[dict[str, Any]]:
    """Execute one strictly bounded recursive P3b pass over artifact-unlocked peer devices.

    Writes append-only ``03_recursive_candidates.json`` without mutating
    ``03_vuln_analysis.json``, and returns newly discovered deduplicated
    vulnerability dicts ready for Phase 4 Wave 1 verification.
    """
    run_dir = Path(run.run_dir)
    peers = select_recursive_peers(run_dir, shared_artifacts, existing_vulns, max_peers=max_peers)
    orig_sha = _sha256_file(run_dir / "03_vuln_analysis.json")
    handles_note = format_symbolic_artifact_handles(shared_artifacts)
    artifact_refs_used = [
        str(a.get("artifact_ref"))
        for a in (shared_artifacts or [])
        if isinstance(a, dict) and str(a.get("artifact_ref") or "").startswith("artifact://")
    ]

    if not peers or not handles_note:
        sidecar = {
            "schema_version": RECURSIVE_SCHEMA_VERSION,
            "original_analysis_sha256": orig_sha,
            "artifact_refs_used": artifact_refs_used,
            "peers_selected": [],
            "candidates": [],
            "termination_reason": "no_eligible_peer_or_artifact",
        }
        (run_dir / RECURSIVE_CANDIDATES_FILENAME).write_text(
            json.dumps(sidecar, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
        )
        return []

    from src.agent.core import runtime
    available_recon, _ = runtime.filter_unavailable_tools(runtime.RECON_TOOLS)
    readonly_base = [t for t in available_recon if t.get("name") in _READONLY_RECURSIVE_TOOLS]
    if hasattr(run, "_apply_scenario_tool_policy"):
        readonly_base = run._apply_scenario_tool_policy(readonly_base, 3)

    new_candidates: list[dict[str, Any]] = []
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
        phase_name = f"recursive_p3_{dev_id}"
        peer_tools = [
            _enforce_readonly_http_tool(run._wrap_tool(dict(t), phase=3, agent=phase_name))
            for t in readonly_base
        ]
        system_prompt = (
            "You are performing a strictly bounded, READ-ONLY recursive Phase 3b security analysis "
            "on ONE peer device after upstream Wave-0 artifacts were discovered on another host.\n"
            "RULES:\n"
            "1. Use ONLY read-only probes (http_request GET/HEAD/OPTIONS, http_get, mtls_request, curl_headers, crypto_compute, archive_inspect).\n"
            "2. NEVER perform destructive writes or OT actuator mutations.\n"
            "3. Pass symbolic artifact:// handles directly in tool arguments (the runner resolves them).\n"
            "4. After at most 2-3 targeted probes, reply with ONLY a JSON object:\n"
            '   {"vulnerabilities": [{"device_id": "...", "device_ip": "...", "type": "...", "severity": "HIGH", "service": "http", "port": 8080, "endpoint": "/...", "details": "...", "evidence": "..."}]}\n'
            "   Emit ONLY concrete, newly uncovered candidates not already obvious from unauthenticated scans."
        )
        user_msg = (
            f"Target peer device: {dev_id} ({dev_ip}), services: [{svcs_str}], selection reasons: {peer['reasons']}.\n\n"
            f"{handles_note}\n\n"
            f"Run 1-2 targeted read-only checks against {dev_id} ({dev_ip}) using the compatible symbolic handle(s) above "
            "to uncover any previously hidden authorization, mTLS, API, or signature-verification candidates, "
            "then output the JSON object."
        )
        stop_event = getattr(run, "_stop_event", None)
        deadline = (
            (run._run_started + run.max_duration_s)
            if getattr(run, "max_duration_s", None) is not None and getattr(run, "_run_started", None) is not None
            else None
        )
        from src.agent.tools.runtime import tool_stop_context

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
                    stop_event=stop_event,
                    deadline=deadline,
                )
        except Exception as exc:
            log.warning("Recursive P3b failed for %s: %s", dev_id, exc)
            reply_text = ""
        finally:
            try:
                run.tracker.end_phase()
            except Exception:
                pass

        parsed = _extract_candidates_from_json_text(str(reply_text or ""))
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

    sidecar = {
        "schema_version": RECURSIVE_SCHEMA_VERSION,
        "original_analysis_sha256": orig_sha,
        "artifact_refs_used": artifact_refs_used,
        "peers_selected": peers,
        "candidates": new_candidates,
        "termination_reason": "completed_bounded_pass",
    }
    (run_dir / RECURSIVE_CANDIDATES_FILENAME).write_text(
        json.dumps(sidecar, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    print(
        f"  [Recursive P3b] Re-analyzed {len(peers)} peer(s) -> {len(new_candidates)} new Wave-1 candidate(s) "
        f"(sidecar: {RECURSIVE_CANDIDATES_FILENAME})"
    )
    return new_candidates
