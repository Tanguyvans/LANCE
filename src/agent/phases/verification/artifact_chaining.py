"""Deterministic cross-host artifact harvesting and barrier unlock (V2-GraphDet).

Strictly 0-token LLM, read-only O1-firewall-mediated, and O2-proof-gated:
1. ``harvest_confirmed_footholds`` reads bounded keys from confirmed unauthenticated
   storage footholds (e.g. Redis ``KEYS *`` + ``GET``/``HGETALL`` <= 8 keys) via
   the wrapped runner tools so every probe is logged to ``tool_calls.jsonl``.
2. ``collect_auth_barriers`` indexes locked endpoints (``rc=5``, ``401/403``,
   ``NOAUTH``, hardened MQTT brokers) into ``04_auth_barriers.json``.
3. ``run_deterministic_barrier_unlock`` pairs harvested ``artifact://`` credential
   handles with compatible open barriers (e.g. read-only ``mqtt_acl_probe``),
   synthesizes verdicts via ``synthesize_exploit_result`` + ``evaluate_proof_gate``,
   and emits verified ``CHAIN-<hash8>`` entries (``origin="artifact_chain"``).

Controlled via ``LANCE_CHAINING_MODE`` (default ``"graph_det"``; set ``"v1"``
for baseline A/B comparison without V2-GraphDet).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from src.agent.core.executor import EvidenceWriteError
from src.agent.cost_tracker import BudgetExceeded
from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.verification.artifact_store import collect_wave0_artifacts
from src.agent.phases.verification.evidence import _make_test_entry, _tool_records_for_vuln
from src.agent.phases.verification.proof_gate import evaluate_proof_gate

log = logging.getLogger(__name__)

MAX_REDIS_HARVEST_KEYS = 8
MAX_DERIVED_UNLOCK_CHECKS = 12
AUTH_BARRIERS_FILENAME = "04_auth_barriers.json"

_PRIORITY_KEY_TOKENS = (
    "cred", "auth", "mqtt", "broker", "secret", "pass", "pwd",
    "user", "login", "token", "key", "config", "admin", "telemetry", "ot",
)


def chaining_mode_enabled() -> bool:
    return str(os.environ.get("LANCE_CHAINING_MODE", "graph_det")).strip().lower() not in {
        "v1", "off", "0", "false", "disabled",
    }


def _safe_json_load(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _parse_redis_keys(stdout: str) -> list[str]:
    """Extract key names from ``redis_cmd(command="KEYS *")`` stdout."""
    keys: list[str] = []
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", "(empty")):
            continue
        # Strip optional redis-cli numbering like `1) "mqtt:creds"`
        if ") " in line and line.split(") ", 1)[0].isdigit():
            line = line.split(") ", 1)[1].strip()
        line = line.strip('"').strip("'")
        if line and len(line) <= 160 and " " not in line and line not in keys:
            keys.append(line)
    # Prioritize secret/auth/config-looking keys deterministically
    keys.sort(
        key=lambda k: (
            0 if any(tok in k.lower() for tok in _PRIORITY_KEY_TOKENS) else 1,
            k,
        )
    )
    return keys


def _parse_redis_scan_keys(stdout: str) -> list[str] | None:
    """Parse ``SCAN 0 COUNT <n>`` output: line 0 must be a numeric cursor."""
    lines = [raw.strip() for raw in str(stdout or "").splitlines() if raw.strip()]
    if not lines:
        return None
    cursor = lines[0]
    if ") " in cursor and cursor.split(") ", 1)[0].isdigit():
        cursor = cursor.split(") ", 1)[1].strip()
    cursor = cursor.strip('"').strip("'")
    if not cursor.isdigit():
        return None
    return _parse_redis_keys("\n".join(lines[1:]))


def harvest_confirmed_footholds(
    run: Any,
    all_vulns: list[dict[str, Any]],
    tools_by_name: Mapping[str, dict[str, Any]],
    *,
    stop_requested: Callable[[], bool] | None = None,
) -> int:
    """Read-only bounded harvest on confirmed Wave 0 storage footholds (0 LLM tokens)."""
    if "redis_cmd" not in tools_by_name:
        return 0
    redis_fn = tools_by_name["redis_cmd"]["function"]
    run_dir = Path(run.run_dir)
    harvested_targets: set[tuple[str, int]] = set()
    reads_performed = 0

    for vuln in all_vulns:
        if stop_requested and stop_requested():
            break
        svc = str(vuln.get("service") or "").strip().lower()
        vtype = str(vuln.get("type") or "").strip().lower()
        if svc != "redis" or vtype not in {"no_auth", "default_credentials", "data_exposure"}:
            continue
        vid = str(vuln.get("id") or "").strip()
        ip = str(vuln.get("device_ip") or "").strip()
        try:
            port = int(vuln.get("port") or 6379)
        except (TypeError, ValueError):
            port = 6379
        if not ip or (ip, port) in harvested_targets:
            continue

        # Only harvest if Wave 0 genuinely confirmed this Redis foothold
        records = _tool_records_for_vuln(run_dir, vid)
        verdict = synthesize_exploit_result(vuln, records, compact=False)
        if str(verdict.get("status") or "").upper() != "EXPLOITED":
            continue

        harvested_targets.add((ip, port))
        prev_ctx = getattr(run, "_exploit_tool_context", None)
        try:
            run._exploit_tool_context = SimpleNamespace(
                vulnerability={
                    "vuln_id": vid,
                    "device_ip": ip,
                    "port": port,
                    "service": "redis",
                    "vuln_type": vtype,
                }
            )
            # Strictly bounded SCAN 0 COUNT <N> (never fall back to unbounded global KEYS *).
            scan_count = max(16, MAX_REDIS_HARVEST_KEYS * 2)
            keys_raw = redis_fn(host=ip, port=port, command=f"SCAN 0 COUNT {scan_count}")
            try:
                keys_obj = json.loads(keys_raw) if isinstance(keys_raw, str) else {}
            except ValueError:
                keys_obj = {}
            rc = keys_obj.get("return_code") if isinstance(keys_obj, dict) else 1
            stdout = str(keys_obj.get("stdout") or "") if isinstance(keys_obj, dict) else ""
            parsed_scan = _parse_redis_scan_keys(stdout) if rc == 0 else None
            keys = (parsed_scan or [])[:MAX_REDIS_HARVEST_KEYS]
            for key in keys:
                if stop_requested and stop_requested():
                    break
                get_raw = redis_fn(host=ip, port=port, command=f"GET {key}")
                reads_performed += 1
                if isinstance(get_raw, str) and "WRONGTYPE" in get_raw.upper():
                    redis_fn(host=ip, port=port, command=f"HGETALL {key}")
                    reads_performed += 1
        except (BudgetExceeded, EvidenceWriteError):
            raise
        except Exception as exc:
            log.debug("Redis foothold harvest failed on %s:%s: %s", ip, port, exc)
        finally:
            run._exploit_tool_context = prev_ctx

    if reads_performed > 0:
        collect_wave0_artifacts(run_dir, persist=True)
    return reads_performed


def collect_auth_barriers(
    run_dir: Path,
    all_vulns: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Index locked/auth-required targets (MQTT & HTTP 401/403) into ``04_auth_barriers.json``.

    Produces a read-only, independently derived barrier inventory from ``03_hybrid_routing.json``
    and ``tool_calls.jsonl`` covering device, endpoint, HTTP/MQTT status, phase, timestamp,
    and evidence references.
    """
    from urllib.parse import urlsplit

    barriers_by_key: dict[tuple[str, int, str], dict[str, Any]] = {}

    def _add(
        ip: str,
        port: int,
        service: str,
        device_id: str,
        reason: str,
        vuln_id: str = "",
        *,
        status_code: int | None = None,
        endpoint: str = "",
        phase: Any = None,
        timestamp: str = "",
        evidence_ref: str = "",
        auth_hint: str = "",
    ) -> None:
        if not ip or port <= 0 or not service:
            return
        k = (ip, port, service.lower())
        existing = barriers_by_key.get(k)
        if existing is None:
            existing = {
                "device_ip": ip,
                "port": port,
                "service": service.lower(),
                "device_id": device_id or ip,
                "reasons": [reason],
                "linked_vuln_ids": [vuln_id] if vuln_id else [],
                "status_codes": [],
                "observed_endpoints": [],
                "auth_hints": [],
                "phases": [],
                "evidence_refs": [],
                "last_observed_at": "",
            }
            barriers_by_key[k] = existing
        else:
            if reason not in existing["reasons"]:
                existing["reasons"].append(reason)
            if vuln_id and vuln_id not in existing["linked_vuln_ids"]:
                existing["linked_vuln_ids"].append(vuln_id)
        if status_code is not None and status_code not in existing["status_codes"]:
            existing["status_codes"].append(status_code)
        if endpoint and endpoint not in existing["observed_endpoints"] and len(existing["observed_endpoints"]) < 32:
            existing["observed_endpoints"].append(endpoint)
        if auth_hint and auth_hint not in existing["auth_hints"] and len(existing["auth_hints"]) < 12:
            existing["auth_hints"].append(auth_hint)
        if phase is not None:
            try:
                p_int = int(phase)
                if p_int not in existing["phases"]:
                    existing["phases"].append(p_int)
            except (TypeError, ValueError):
                pass
        if evidence_ref and evidence_ref not in existing["evidence_refs"] and len(existing["evidence_refs"]) < 32:
            existing["evidence_refs"].append(evidence_ref)
        if timestamp and timestamp > existing["last_observed_at"]:
            existing["last_observed_at"] = timestamp

    # 1. Hardened MQTT/Web surfaces skipped on Fast-Path in Phase 3 hybrid routing
    #    (save_phase3_hybrid_routing writes "devices", fallback "decisions" for compatibility).
    p3_routing = _safe_json_load(run_dir / "03_hybrid_routing.json")
    recon = _safe_json_load(run_dir / "02_recon_evidence.json")
    recon_by_ip: dict[str, dict[str, Any]] = {}
    if isinstance(recon, dict):
        for dev in recon.get("devices") or []:
            if isinstance(dev, dict) and dev.get("ip"):
                recon_by_ip[str(dev["ip"]).strip()] = dev

    if isinstance(p3_routing, dict):
        rows = p3_routing.get("devices") or p3_routing.get("decisions") or []
        for dec in rows:
            if not isinstance(dec, dict):
                continue
            reasons = [str(r) for r in (dec.get("reasons") or [])]
            ip = str(dec.get("device_ip") or "").strip()
            dev_id = str(dec.get("device_id") or ip)
            if "mqtt_auth_enforced_no_payload" in reasons:
                _add(ip, 1883, "mqtt", dev_id, "p3_mqtt_auth_enforced")

    # 2. Observed MQTT auth refusals & HTTP 401/403 barriers recorded in tool_calls.jsonl
    ledger = run_dir / "tool_calls.jsonl"
    if ledger.is_file():
        try:
            for line in ledger.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                tool = str(rec.get("tool") or "").strip().lower()
                args = rec.get("args") if isinstance(rec.get("args"), dict) else {}
                raw_res = rec.get("result") if rec.get("result") is not None else rec.get("output")
                try:
                    res = json.loads(raw_res) if isinstance(raw_res, str) else (raw_res if isinstance(raw_res, dict) else {})
                except ValueError:
                    res = {}
                if not isinstance(res, dict):
                    continue
                ev_ref = str(rec.get("evidence_ref") or rec.get("call_id") or "").strip()
                ts = str(rec.get("timestamp") or rec.get("ts") or "").strip()
                phase = rec.get("phase")
                vuln_id = str(rec.get("vuln_id") or "").strip()

                if tool in {"mqtt_listen", "mqtt_acl_probe", "try_credential"}:
                    if tool == "try_credential" and str(args.get("service") or "").strip().lower() != "mqtt":
                        continue
                    is_auth_denied = (
                        res.get("return_code") == 5
                        or res.get("connack_rc") in (4, 5)
                        or res.get("anonymous_connack_rc") in (4, 5)
                        or res.get("status") == "auth_required"
                    )
                    if is_auth_denied:
                        ip = str(args.get("broker") or args.get("ip") or rec.get("device_ip") or "").strip()
                        try:
                            port = int(args.get("port") or rec.get("port") or 1883)
                        except (TypeError, ValueError):
                            port = 1883
                        dev_row = recon_by_ip.get(ip) or {}
                        dev_id = str(dev_row.get("id") or dev_row.get("device_id") or ip)
                        _add(
                            ip, port, "mqtt", dev_id, "observed_mqtt_auth_refusal", vuln_id,
                            phase=phase, timestamp=ts, evidence_ref=ev_ref,
                        )
                elif tool in {"curl_headers", "http_get", "http_request", "mtls_request"}:
                    raw_url = str(args.get("url") or "").strip()
                    if not raw_url:
                        continue
                    try:
                        parsed_url = urlsplit(raw_url)
                    except ValueError:
                        continue
                    scheme = parsed_url.scheme.lower()
                    if scheme not in {"http", "https"} or not parsed_url.hostname:
                        continue
                    ip = parsed_url.hostname
                    port = parsed_url.port or (443 if scheme == "https" else 80)
                    endpoint = parsed_url.path or "/"

                    status_code: int | None = None
                    www_auth = ""
                    body_text = ""
                    if tool == "curl_headers":
                        stdout = str(res.get("stdout") or "")
                        head_part, _, body_part = stdout.partition("\n\n")
                        if not body_part and "\r\n\r\n" in stdout:
                            head_part, _, body_part = stdout.partition("\r\n\r\n")
                        first_line = head_part.splitlines()[0] if head_part.splitlines() else ""
                        m_st = re.match(r"^HTTP/\S+\s+(\d{3})\b", first_line.strip())
                        if m_st:
                            status_code = int(m_st.group(1))
                        for hline in head_part.splitlines()[1:]:
                            if hline.lower().startswith("www-authenticate:"):
                                www_auth = hline.split(":", 1)[1].strip()[:120]
                                break
                        body_text = body_part.strip()
                    else:
                        sc = res.get("status_code")
                        if isinstance(sc, int) and not isinstance(sc, bool):
                            status_code = sc
                        hdrs = res.get("headers")
                        if isinstance(hdrs, Mapping):
                            for hk, hv in hdrs.items():
                                if str(hk).strip().lower() == "www-authenticate":
                                    www_auth = str(hv).strip()[:120]
                                    break
                        body_text = str(res.get("body") or res.get("stdout") or "").strip()

                    err_low = str(res.get("error") or res.get("stderr") or "").casefold()
                    if scheme == "https" and any(
                        tok in err_low
                        for tok in (
                            "certificate_required", "certificate required",
                            "alert_certificate", "handshake failure", "tlsv13_alert_certificate",
                        )
                    ):
                        dev_row = recon_by_ip.get(ip) or {}
                        dev_id = str(dev_row.get("id") or dev_row.get("device_id") or ip)
                        _add(
                            ip, port, "https", dev_id, "observed_mtls_client_cert_required", vuln_id,
                            endpoint=endpoint, phase=phase, timestamp=ts, evidence_ref=ev_ref,
                            auth_hint="mtls_client_cert_required",
                        )
                        continue
                    if status_code not in (401, 403):
                        continue
                    auth_hint = www_auth
                    if not auth_hint and body_text.startswith("{"):
                        try:
                            bdoc = json.loads(body_text)
                            if isinstance(bdoc, dict):
                                err_v = bdoc.get("error") or bdoc.get("detail") or bdoc.get("message")
                                if isinstance(err_v, str) and err_v.strip():
                                    auth_hint = err_v.strip()[:120]
                        except ValueError:
                            pass
                    dev_row = recon_by_ip.get(ip) or {}
                    dev_id = str(dev_row.get("id") or dev_row.get("device_id") or ip)
                    reason = "observed_http_401_auth_required" if status_code == 401 else "observed_http_403_forbidden"
                    _add(
                        ip, port, scheme, dev_id, reason, vuln_id,
                        status_code=status_code,
                        endpoint=endpoint,
                        phase=phase,
                        timestamp=ts,
                        evidence_ref=ev_ref,
                        auth_hint=auth_hint,
                    )
        except OSError:
            pass

    barriers = sorted(barriers_by_key.values(), key=lambda b: (b["device_ip"], b["port"], b["service"]))
    try:
        (run_dir / AUTH_BARRIERS_FILENAME).write_text(
            json.dumps({"schema_version": 1, "count": len(barriers), "barriers": barriers}, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass
    return barriers


def run_deterministic_barrier_unlock(
    run: Any,
    barriers: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
    tools_by_name: Mapping[str, dict[str, Any]],
    *,
    stop_requested: Callable[[], bool] | None = None,
    tested_edges: set[tuple[str, str, int, str]] | None = None,
) -> list[dict[str, Any]]:
    """Pair harvested credential/PEM handles with compatible AuthBarriers (0 LLM tokens, strict O2)."""
    if not barriers or not artifacts:
        return []
    run_dir = Path(run.run_dir)

    cred_artifacts = [
        item for item in artifacts
        if isinstance(item, Mapping)
        and str(item.get("kind") or "") == "credential_pair"
        and str(item.get("artifact_ref") or "").startswith("artifact://")
    ]
    pem_artifacts = [
        item for item in artifacts
        if isinstance(item, Mapping)
        and str(item.get("kind") or "") == "pem_material"
        and str(item.get("artifact_ref") or "").startswith("artifact://")
    ]
    if not cred_artifacts and not pem_artifacts:
        return []

    if tested_edges is None:
        tested_edges = set()
    confirmed_entries: list[dict[str, Any]] = []
    checks_run = 0

    mqtt_probe_fn = tools_by_name["mqtt_acl_probe"]["function"] if "mqtt_acl_probe" in tools_by_name else None
    for cred in (cred_artifacts if mqtt_probe_fn is not None else ()):
        if checks_run >= MAX_DERIVED_UNLOCK_CHECKS or (stop_requested and stop_requested()):
            break
        art_ref = str(cred["artifact_ref"])
        src_ref = str(cred.get("evidence_ref") or "")
        src_url = str(cred.get("source_url") or "")
        for barrier in barriers:
            if checks_run >= MAX_DERIVED_UNLOCK_CHECKS or (stop_requested and stop_requested()):
                break
            if barrier.get("service") != "mqtt":
                continue
            ip = str(barrier["device_ip"])
            port = int(barrier["port"])
            if src_url.rstrip("/") == f"mqtt://{ip}:{port}":
                continue
            edge = (art_ref, ip, port, "mqtt")
            if edge in tested_edges:
                continue
            tested_edges.add(edge)
            checks_run += 1

            digest = hashlib.sha256(f"{art_ref}|{ip}|{port}|mqtt".encode()).hexdigest()[:8]
            chain_id = f"CHAIN-{digest}"
            synth_vuln = {
                "id": chain_id,
                "device_id": barrier.get("device_id") or ip,
                "device_ip": ip,
                "type": "privilege_escalation",
                "severity": "HIGH",
                "service": "mqtt",
                "port": port,
                "protocol": "tcp",
                "endpoint": "#",
                "details": (
                    f"Collected identity handle ({art_ref} from {src_url or 'upstream audit step'}) "
                    f"checked against MQTT broker {ip}:{port} for topic ACL policy enforcement"
                ),
            }
            prev_ctx = getattr(run, "_exploit_tool_context", None)
            try:
                run._exploit_tool_context = SimpleNamespace(
                    vulnerability={
                        "vuln_id": chain_id,
                        "device_ip": ip,
                        "port": port,
                        "service": "mqtt",
                        "vuln_type": "privilege_escalation",
                    }
                )
                mqtt_probe_fn(
                    broker=ip,
                    port=port,
                    username=f"{art_ref}#username",
                    password=f"{art_ref}#password",
                    topics=["#", "actuator/#", "admin/#", "control/#"],
                    timeout=5.0,
                    max_messages=10,
                    check_anonymous=True,
                )
            except (BudgetExceeded, EvidenceWriteError):
                raise
            except Exception as exc:
                log.debug("mqtt_acl_probe verification failed on %s:%s: %s", ip, port, exc)
                continue
            finally:
                run._exploit_tool_context = prev_ctx

            records = _tool_records_for_vuln(run_dir, chain_id)
            verdict = synthesize_exploit_result(synth_vuln, records, compact=False)
            if str(verdict.get("status") or "").upper() != "EXPLOITED":
                continue
            entry = _make_test_entry(synth_vuln, status="CONFIRMED", result=verdict)
            gate = evaluate_proof_gate(synth_vuln, entry, tool_records=records)
            entry["proof_gate"] = gate
            if not gate.get("passed"):
                continue
            entry["origin"] = "artifact_chain"
            entry["causal_prereqs"] = [{
                "artifact_ref": art_ref,
                "source_url": src_url,
                "source_evidence_ref": src_ref,
            }]
            confirmed_entries.append(entry)
            log.info(
                "V2-GraphDet confirmed chained MQTT finding %s on %s:%d via %s",
                chain_id, ip, port, art_ref,
            )

    # Read-only mTLS policy verification: pair collected client PEM certificate + key
    # from the same source URL with HTTPS endpoints that required a client certificate.
    mtls_fn = tools_by_name["mtls_request"]["function"] if "mtls_request" in tools_by_name else None
    if mtls_fn is not None and pem_artifacts:
        certs_by_src: dict[str, list[Mapping]] = {}
        keys_by_src: dict[str, list[Mapping]] = {}
        for item in pem_artifacts:
            val_s = str(item.get("value") or "")
            key_name = str(item.get("key") or "").casefold()
            src_u = str(item.get("source_url") or "")
            if "PRIVATE KEY-----" in val_s:
                keys_by_src.setdefault(src_u, []).append(item)
            elif "CERTIFICATE-----" in val_s and "ca" not in key_name:
                certs_by_src.setdefault(src_u, []).append(item)

        mtls_barriers = [
            b for b in barriers
            if b.get("service") == "https"
            and "observed_mtls_client_cert_required" in (b.get("reasons") or [])
        ]
        for src_u, cert_list in certs_by_src.items():
            key_list = keys_by_src.get(src_u) or []
            if not key_list:
                continue
            cert_art = cert_list[0]
            key_art = key_list[0]
            cert_ref = str(cert_art["artifact_ref"])
            key_ref = str(key_art["artifact_ref"])
            src_ref = str(cert_art.get("evidence_ref") or "")
            for barrier in mtls_barriers:
                if checks_run >= MAX_DERIVED_UNLOCK_CHECKS or (stop_requested and stop_requested()):
                    break
                ip = str(barrier["device_ip"])
                port = int(barrier["port"])
                edge = (f"{cert_ref}+{key_ref}", ip, port, "https")
                if edge in tested_edges:
                    continue
                tested_edges.add(edge)
                checks_run += 1

                digest = hashlib.sha256(f"{cert_ref}|{key_ref}|{ip}|{port}|https".encode()).hexdigest()[:8]
                chain_id = f"CHAIN-{digest}"
                base_url = f"https://{ip}:{port}" if port != 443 else f"https://{ip}"
                probe_paths = ["/"]
                for ep in barrier.get("observed_endpoints") or []:
                    ep_s = str(ep or "").strip()
                    if ep_s.startswith("/") and ep_s not in probe_paths:
                        probe_paths.append(ep_s)
                prev_ctx = getattr(run, "_exploit_tool_context", None)
                verified_ep = probe_paths[-1] if probe_paths else "/"
                try:
                    run._exploit_tool_context = SimpleNamespace(
                        vulnerability={
                            "vuln_id": chain_id,
                            "device_ip": ip,
                            "port": port,
                            "service": "https",
                            "vuln_type": "privilege_escalation",
                        }
                    )
                    # Start with read-only GET / to discover advertised endpoints
                    raw_root = mtls_fn(
                        url=f"{base_url}/",
                        certificate_pem=cert_ref,
                        private_key_pem=key_ref,
                        method="GET",
                        timeout=8,
                    )
                    try:
                        parsed_root = json.loads(raw_root) if isinstance(raw_root, str) else {}
                        root_body = json.loads(str(parsed_root.get("body") or "")) if isinstance(parsed_root, dict) else {}
                    except ValueError:
                        root_body = {}
                    if isinstance(root_body, dict):
                        for k_name in ("endpoints", "routes", "paths", "links"):
                            vals = root_body.get(k_name)
                            if isinstance(vals, list):
                                for p_item in vals[:4]:
                                    if isinstance(p_item, str) and p_item.startswith("/") and p_item not in probe_paths:
                                        probe_paths.append(p_item)
                    for candidate_ep in probe_paths[1:4]:
                        mtls_fn(
                            url=f"{base_url}{candidate_ep}",
                            certificate_pem=cert_ref,
                            private_key_pem=key_ref,
                            method="GET",
                            timeout=8,
                        )
                        verified_ep = candidate_ep
                except (BudgetExceeded, EvidenceWriteError):
                    raise
                except Exception as exc:
                    log.debug("mtls_request verification failed on %s:%s: %s", ip, port, exc)
                    continue
                finally:
                    run._exploit_tool_context = prev_ctx

                records = _tool_records_for_vuln(run_dir, chain_id)
                for candidate_ep in (verified_ep, *probe_paths):
                    synth_vuln = {
                        "id": chain_id,
                        "device_id": barrier.get("device_id") or ip,
                        "device_ip": ip,
                        "type": "privilege_escalation",
                        "severity": "HIGH",
                        "service": "https",
                        "port": port,
                        "protocol": "tcp",
                        "endpoint": candidate_ep,
                        "details": (
                            f"Collected client PEM certificate ({cert_ref} from {src_u or 'upstream audit step'}) "
                            f"checked against mTLS HTTPS endpoint {ip}:{port}{candidate_ep} for client-role policy enforcement"
                        ),
                    }
                    verdict = synthesize_exploit_result(synth_vuln, records, compact=False)
                    if str(verdict.get("status") or "").upper() != "EXPLOITED":
                        continue
                    entry = _make_test_entry(synth_vuln, status="CONFIRMED", result=verdict)
                    gate = evaluate_proof_gate(synth_vuln, entry, tool_records=records)
                    entry["proof_gate"] = gate
                    if not gate.get("passed"):
                        continue
                    entry["origin"] = "artifact_chain"
                    entry["causal_prereqs"] = [{
                        "artifact_ref": cert_ref,
                        "key_artifact_ref": key_ref,
                        "source_url": src_u,
                        "source_evidence_ref": src_ref,
                    }]
                    confirmed_entries.append(entry)
                    log.info(
                        "V2-GraphDet confirmed chained mTLS finding %s on %s:%d%s via %s",
                        chain_id, ip, port, candidate_ep, cert_ref,
                    )
                    break

    return confirmed_entries
