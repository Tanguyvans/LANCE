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
    "terrapin",
    "self_signed_cert",
    "insecure_protocol",
    "cleartext_protocol",
    "network_exposure",
    "info_disclosure",
    "banner_disclosure",
    "version_disclosure",
    "directory_listing",
})

WEB_API_SERVICES = frozenset({
    "http", "https", "http-alt", "https-alt", "http-proxy",
    "nodered", "node-red", "api", "grafana", "web", "websocket", "ws", "wss",
})
WEB_API_PORTS = frozenset({80, 443, 1880, 3000, 5000, 8000, 8042, 8080, 8443, 8888, 9000})

SEMANTIC_IOT_SERVICES = frozenset({
    "coap", "coaps", "opcua", "opc-ua", "bacnet", "lorawan",
    "dicom", "hl7", "hl7-mllp", "mllp", "fhir",
})
SEMANTIC_IOT_PORTS = frozenset({2575, 4242, 5683, 5684, 4840, 47808})

MQTT_SERVICES = frozenset({"mqtt", "mqtts"})
MQTT_PORTS = frozenset({1883, 8883})

# Non-web, non-semantic services with exhaustive deterministic probes in Phase 3a.
SIGNATURE_COVERED_SERVICES = frozenset({
    "ssh", "redis", "ftp", "telnet", "mysql", "mariadb", "snmp", "modbus", "ldap", "dns", "ntp",
})
SIGNATURE_COVERED_PORTS = frozenset({21, 22, 23, 53, 123, 161, 389, 502, 3306, 6379})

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


def is_hybrid_enabled(decision_policy: str | None, hybrid_routing: bool | None = None) -> bool:
    """Return True when hybrid Fast-Path/Deep-Path routing is active."""
    policy = str(decision_policy or "llm").strip().lower()
    if policy == "rules":
        return False
    if policy == "hybrid":
        return True
    if hybrid_routing is not None:
        return bool(hybrid_routing)
    env_flag = os.environ.get("LANCE_HYBRID_ROUTING", "").strip().lower()
    return env_flag in {"1", "true", "yes", "on"}


def _iter_scan_entries(scan_data: Mapping | None):
    """Yield individual probe dicts from scan_data['scan_results'] (dict-of-lists or list)."""
    if not isinstance(scan_data, Mapping):
        return
    results = scan_data.get("scan_results")
    if isinstance(results, Mapping):
        for bucket in results.values():
            if isinstance(bucket, list):
                for item in bucket:
                    if isinstance(item, Mapping):
                        yield item
            elif isinstance(bucket, Mapping):
                yield bucket
    elif isinstance(results, list):
        for item in results:
            if isinstance(item, Mapping):
                yield item


def _parse_entry_payload(entry: Mapping) -> Mapping:
    raw = entry.get("result")
    if isinstance(raw, Mapping):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, Mapping):
                return parsed
        except ValueError:
            return {"stdout": raw}
    return entry


def _has_clean_deterministic_probes(scan_data: Mapping | None) -> bool:
    """Return True when Phase 3a executed deterministic probes without a top-level scan error."""
    if not isinstance(scan_data, Mapping) or scan_data.get("error"):
        return False
    return any(True for _ in _iter_scan_entries(scan_data))


def _mqtt_surface_is_hardened(scan_data: Mapping | None, findings_count: int) -> bool:
    """Return True when MQTT probes ran cleanly, saw explicit auth denial (rc=5), and captured 0 messages."""
    if findings_count > 0 or not _has_clean_deterministic_probes(scan_data):
        return False
    saw_auth_denied = False
    for entry in _iter_scan_entries(scan_data):
        tool = str(entry.get("tool") or "").strip().lower()
        if tool not in {"mqtt_listen", "mqtt_ws_listen"}:
            continue
        payload = _parse_entry_payload(entry)
        rc = payload.get("return_code")
        stdout = str(payload.get("stdout") or "").strip()
        stderr = str(payload.get("stderr") or "").casefold()
        msgs = payload.get("messages") or payload.get("topics") or []
        if msgs or stdout:
            return False
        if payload.get("timed_out") is True or rc == -1:
            return False
        if rc == 5 or "not authorised" in stderr or "not authorized" in stderr:
            saw_auth_denied = True
    return saw_auth_denied


def _web_surface_is_hardened(
    scan_data: Mapping | None,
    findings_count: int,
    *,
    peer_referenced: bool = False,
) -> bool:
    """Strictly conservative check: return True ONLY when HTTP probes prove hardening.

    A plain 404 or generic 200 MUST return False (escalate to Deep-Path).
    Returns True only when:
    - The device is NOT peer-referenced by another service's documentation,
    - Phase 3a ran clean HTTP/header probes with 0 findings and no timeouts/errors,
    - EITHER every probed HTTP response enforced authentication (401/403) or login
      redirect with at least two core security headers,
    - OR ``scan_results`` has strictly pure HTTP keys (no role-specific probe sections)
      AND either:
      (a) every HTTP probe failed to connect (curl rc=7, unreachable directly), or
      (b) root ``/`` returns a tiny (<=256 bytes) JSON stub carrying all 4 core security
          headers with no key/token/URL/route/auth/firmware hints, and every other
          non-``/health`` probed path is 401/403/404 or ``catch_all_fallback``.
    """
    if peer_referenced or findings_count > 0 or not _has_clean_deterministic_probes(scan_data):
        return False

    scan_res = (
        scan_data.get("scan_results")
        if isinstance(scan_data, Mapping) and isinstance(scan_data.get("scan_results"), Mapping)
        else {}
    )
    pure_http_only = bool(scan_res) and set(scan_res.keys()).issubset({"http", "https", "http_discovered"})

    saw_http_probe = False
    all_auth_enforced = True
    saw_auth_enforced = False
    all_conn_refused = True
    security_headers_seen: set[str] = set()
    core_headers = (
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
    )
    stub_disqualifiers = (
        "key", "token", "secret", "password", "passwd", "cred", "url",
        "http://", "https://", "route", "endpoint", "path", "admin",
        "user", "cert", "pem", "firmware", "sign", "hmac", "salt",
        "jwt", "auth", "api", "bucket", "ssh", "mqtt", "redis",
    )
    saw_root_stub = False
    non_root_stub_ok = True

    import re as _re
    from urllib.parse import urlsplit as _urlsplit

    for entry in _iter_scan_entries(scan_data):
        tool = str(entry.get("tool") or "").strip().lower()
        if tool not in {"http_get", "http_request", "curl_headers"}:
            continue
        saw_http_probe = True
        payload = _parse_entry_payload(entry)
        if payload.get("error") or payload.get("timed_out") is True:
            return False

        rc = payload.get("return_code")
        stdout = str(payload.get("stdout") or "")
        body = str(payload.get("body") or "")
        status_raw = payload.get("status_code") if payload.get("status_code") is not None else payload.get("status")
        try:
            status_code = int(status_raw) if status_raw is not None and not isinstance(status_raw, bool) else None
        except (TypeError, ValueError):
            status_code = None
        if status_code is None and stdout:
            m_sc = _re.search(r"(?im)^HTTP/\S+\s+(\d{3})\b", stdout[:256])
            if m_sc:
                status_code = int(m_sc.group(1))

        if not (rc == 7 and status_code is None):
            all_conn_refused = False

        headers_raw = payload.get("headers")
        headers_blob = (
            json.dumps(headers_raw, ensure_ascii=False).casefold()
            if isinstance(headers_raw, Mapping)
            else stdout.casefold()
        )
        for hdr in core_headers:
            if hdr in headers_blob:
                security_headers_seen.add(hdr)

        if status_code in {401, 403}:
            saw_auth_enforced = True
        elif status_code in {301, 302, 303, 307, 308} and "login" in headers_blob:
            saw_auth_enforced = True
        else:
            all_auth_enforced = False

        if pure_http_only:
            kwargs = entry.get("kwargs") if isinstance(entry.get("kwargs"), Mapping) else {}
            url_str = str(kwargs.get("url") or "").strip()
            path = (_urlsplit(url_str).path or "/") if url_str else "/"
            is_fallback = entry.get("http_response_class") == "catch_all_fallback"
            raw_body = body.strip() if body.strip() else (
                stdout.split("\r\n\r\n", 1)[1].strip() if "\r\n\r\n" in stdout
                else (stdout.split("\n\n", 1)[1].strip() if "\n\n" in stdout else stdout.strip())
            )
            if path == "/" and status_code == 200:
                if tool == "curl_headers":
                    pass
                elif len(raw_body) <= 256 and raw_body.startswith("{") and raw_body.endswith("}"):
                    try:
                        parsed_stub = json.loads(raw_body)
                    except ValueError:
                        parsed_stub = None
                    if isinstance(parsed_stub, dict) and not any(
                        tok in raw_body.casefold() for tok in stub_disqualifiers
                    ):
                        saw_root_stub = True
                    else:
                        non_root_stub_ok = False
                else:
                    non_root_stub_ok = False
            elif path == "/health" and status_code in {200, 401, 403, 404}:
                if status_code == 200 and (len(raw_body) > 256 or any(tok in raw_body.casefold() for tok in stub_disqualifiers)):
                    non_root_stub_ok = False
            elif status_code in {401, 403, 404} or is_fallback:
                pass
            else:
                non_root_stub_ok = False

    if not saw_http_probe:
        return False
    if all_auth_enforced and saw_auth_enforced and len(security_headers_seen) >= 2:
        return True
    if pure_http_only and all_conn_refused:
        return True
    if (
        pure_http_only
        and saw_root_stub
        and non_root_stub_ok
        and len(security_headers_seen) >= len(core_headers)
    ):
        return True
    return False


_SERVICE_ALIASES = {
    "domain": "dns",
    "mbap": "modbus",
    "mosquitto": "mqtt",
    "mariadb": "mysql",
}


def _normalize_service_name(name: str) -> str:
    cleaned = name.strip().lower().rstrip("?")
    return _SERVICE_ALIASES.get(cleaned, cleaned)


def _service_names_and_ports(device: Mapping) -> tuple[set[str], set[int], tuple[str, ...]]:
    names: set[str] = set()
    ports: set[int] = set()
    labels: list[str] = []
    for svc in device.get("services") or ():
        if not isinstance(svc, Mapping):
            continue
        name = _normalize_service_name(str(svc.get("name") or svc.get("service") or ""))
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


def classify_device(
    device: Mapping,
    scan_data: Mapping | None,
    *,
    peer_referenced: bool = False,
) -> HybridDecision:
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

    def _finding_service_port(f: Mapping) -> tuple[str, int | None]:
        svc_l = _normalize_service_name(str(f.get("service") or ""))
        try:
            p_i = int(f.get("port")) if f.get("port") not in (None, "") else None
        except (TypeError, ValueError):
            p_i = None
        return svc_l, p_i

    web_findings_count = sum(
        1 for f in findings
        if isinstance(f, Mapping)
        and (
            _finding_service_port(f)[0] in WEB_API_SERVICES
            or _finding_service_port(f)[1] in WEB_API_PORTS
        )
    )
    mqtt_findings_count = sum(
        1 for f in findings
        if isinstance(f, Mapping)
        and (
            _finding_service_port(f)[0] in MQTT_SERVICES
            or _finding_service_port(f)[1] in MQTT_PORTS
        )
    )

    reasons: list[str] = []

    has_web = bool((names & WEB_API_SERVICES) or (ports & WEB_API_PORTS))
    if not has_web and isinstance(scan_data, Mapping):
        scan_res = scan_data.get("scan_results") if isinstance(scan_data.get("scan_results"), Mapping) else {}
        if any(k in scan_res and scan_res[k] for k in ("http", "https", "http_discovered")):
            has_web = True
    web_hardened = False
    if has_web:
        if _web_surface_is_hardened(scan_data, web_findings_count, peer_referenced=peer_referenced):
            web_hardened = True
        else:
            reasons.append("web_or_api_surface")
    if peer_referenced and "peer_referenced_http_surface" not in reasons:
        reasons.append("peer_referenced_http_surface")

    if (names & SEMANTIC_IOT_SERVICES) or (ports & SEMANTIC_IOT_PORTS):
        reasons.append("semantic_iot_payload")

    has_mqtt = bool((names & MQTT_SERVICES) or (ports & MQTT_PORTS))
    mqtt_hardened = False
    if has_mqtt:
        if _mqtt_surface_is_hardened(scan_data, mqtt_findings_count):
            mqtt_hardened = True
        else:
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

    allowed_names = (
        SIGNATURE_COVERED_SERVICES
        | (MQTT_SERVICES if mqtt_hardened else frozenset())
        | (WEB_API_SERVICES if web_hardened else frozenset())
    )
    allowed_ports = (
        SIGNATURE_COVERED_PORTS
        | (MQTT_PORTS if mqtt_hardened else frozenset())
        | (WEB_API_PORTS if web_hardened else frozenset())
    )
    has_uncovered_service = bool(names - (allowed_names | WEB_API_SERVICES | SEMANTIC_IOT_SERVICES | MQTT_SERVICES))
    if has_uncovered_service and not reasons:
        reasons.append("uncovered_service_surface")

    fast_reason = "standard_signature_surface_covered"
    if not reasons and not names and not ports:
        fast_reason = "no_open_services"
    elif not reasons and (names or ports) and findings_count == 0:
        clean_probes = _has_clean_deterministic_probes(scan_data)
        all_names_covered = bool(names) and names.issubset(allowed_names)
        all_ports_covered = (not names) and bool(ports) and ports.issubset(allowed_ports)
        if clean_probes and (all_names_covered or all_ports_covered):
            fast_reason = (
                "web_auth_and_headers_enforced"
                if web_hardened
                else "mqtt_auth_enforced_no_payload"
                if mqtt_hardened
                else "hardened_signature_surface_clean"
            )
        else:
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
        reasons=(fast_reason,),
        services=service_labels,
        fast_path_findings_count=findings_count,
    )


def route_devices(
    devices: list[dict],
    observations: Mapping[str, Mapping],
    *,
    peer_referenced_ids: set[str] | frozenset[str] | None = None,
) -> HybridRoutingPlan:
    """Build a deterministic Fast-Path / Deep-Path routing plan for Phase 3b."""
    peer_ids = peer_referenced_ids or frozenset()
    decisions = tuple(
        classify_device(
            device,
            observations.get(str(device.get("id") or ""), {}),
            peer_referenced=str(device.get("id") or "") in peer_ids,
        )
        for device in devices
    )
    return HybridRoutingPlan(decisions=decisions)


def save_routing_plan(
    run_dir: Path,
    plan: HybridRoutingPlan,
    *,
    bonus_turns_spent: int = 0,
) -> Path:
    """Persist ``03_hybrid_routing.json`` atomically in ``run_dir``."""
    payload = plan.to_dict()
    if bonus_turns_spent > 0:
        payload["summary"]["bonus_turns_spent"] = int(bonus_turns_spent)
    out_path = Path(run_dir) / HYBRID_ROUTING_ARTIFACT
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path


def is_phase4_fast_path_conclusive_type(
    vuln_type: str | None,
    vuln: Mapping | None = None,
) -> bool:
    """Return True if a clean negative deterministic probe suffices without LLM escalation."""
    vtype = str(vuln_type or "").strip().lower()
    if vtype not in PHASE4_FAST_PATH_CONCLUSIVE_TYPES:
        return False
    # Carve out mTLS / HTTP derived-key / HMAC weak_cipher candidates: tls_inspect
    # cannot verify client-certificate policy or API signature derivation.
    # Never apply this carve-out to SSH weak_cipher (ssh_audit prose mentions "signature").
    if vtype == "weak_cipher" and isinstance(vuln, Mapping):
        svc_l = str(vuln.get("service") or "").strip().lower()
        raw_port = str(vuln.get("port") or "").strip()
        if svc_l == "ssh" or raw_port == "22":
            return True
        # Plaintext HTTP has no TLS cipher list: tls_inspect returns not_tls and
        # cannot evaluate application-layer cryptographic or signing weaknesses.
        if svc_l == "http" and raw_port not in {"443", "8443", "8883"}:
            return False
        blob = " ".join(
            str(vuln.get(k) or "") for k in ("details", "description", "evidence", "endpoint", "service")
        ).casefold()
        if any(
            tok in blob
            for tok in (
                "mtls", "mutual tls", "client cert", "client_cert", "x509", "x.509",
                "hmac", "derived key", "derived_key", "key derivation", "deterministic",
                "hardcoded salt", "signature", "signed post", "replay",
            )
        ):
            return False
    return True


def is_phase4_fast_path_refuted(
    vuln: Mapping,
    verdict: Mapping,
    tool_records: list[Mapping] | None,
    *,
    extra_baseline_digests: set[str] | frozenset[str] | None = None,
    has_compatible_creds: bool = False,
) -> bool:
    """Return True when a clean deterministic Phase 4 probe conclusively refutes the claim.

    Conservative anti-waste guard: inspects the actual recorded tool payloads
    (not just verdict prose) to avoid launching a full LLM micro-agent when a
    single-endpoint deterministic probe already observed an explicit hard
    refutation:
    - ``no_auth``: HTTP status_code 401/403/404, MQTT auth refusal (rc=5),
      or Redis NOAUTH response.
    - ``data_exposure``: HTTP status_code 404 (never 401/403, since Wave-1
      credentials might unlock it; never HTTP 200 containing "not found").
    Never refutes multi-endpoint findings, ``known_cve``, or
    injection/escalation/BAC/credential claims.
    """
    if not tool_records:
        return False
    if str(verdict.get("status") or "").strip().upper() != "FAILED":
        return False
    vtype = str(vuln.get("type") or vuln.get("vuln_type") or "").strip().lower()
    if vtype not in {"no_auth", "data_exposure", "default_credentials", "insecure_update", "known_cve"}:
        return False

    # Never refute a finding with a template placeholder endpoint (e.g.
    # /public/plugins/<plugin_id>/), or a non-known_cve finding with explicit
    # valid CVE IDs on a 404 probe.
    from src.agent.proof_types import has_endpoint_template, valid_cve_ids
    if has_endpoint_template(str(vuln.get("endpoint") or "")):
        return False
    if vtype != "known_cve" and valid_cve_ids(vuln):
        return False

    # Never refute if the finding lists multiple distinct endpoints (deterministic
    # probe only checks the primary singular endpoint).
    raw_endpoints = vuln.get("endpoints")
    if isinstance(raw_endpoints, (list, tuple, set)):
        distinct_eps = {str(ep).strip().rstrip("/") for ep in raw_endpoints if str(ep).strip()}
        if len(distinct_eps) > 1:
            return False

    evidence = str(verdict.get("evidence") or "").casefold()
    if any(tok in evidence for tok in ("timed out", "timeout", "connection refused", "no route to host")):
        return False

    # Conservative Ablation B budget-pruning guard for non-verifiable known_cve escalations:
    # avoids burning 10-14 LLM turns after deterministic probes cleanly completed with explicit
    # exit codes and zero matches on SSH/MQTT/Nuclei-covered HTTP CVEs.
    if vtype == "known_cve":
        import re as _re
        svc = str(vuln.get("service") or "").strip().lower()
        raw_port = vuln.get("port")
        details_blob = " ".join(
            str(vuln.get(k) or "") for k in ("details", "description")
        ).casefold()
        has_clean_probe = False
        has_clean_ssh_audit = False
        has_clean_mqtt_or_nmap = False
        has_clean_nuclei_zero_match = False
        for rec in tool_records:
            tool = str(rec.get("tool") or "").strip().lower()
            payload = _parse_entry_payload(rec)
            if payload.get("timed_out") is True or payload.get("error") or payload.get("error_kind"):
                return False
            rc = payload.get("return_code")
            valid_int_rc = isinstance(rc, int) and not isinstance(rc, bool)
            if tool == "ssh_audit" and valid_int_rc and rc in (0, 3):
                has_clean_ssh_audit = True
                has_clean_probe = True
            elif tool in {"nmap_scan", "mqtt_listen", "mqtt_acl_probe"} and valid_int_rc and rc in (0, 5, 27):
                has_clean_mqtt_or_nmap = True
                has_clean_probe = True
            elif tool == "nuclei_scan" and valid_int_rc and rc == 0:
                matches_val = payload.get("matches")
                findings_val = payload.get("findings")
                explicit_empty_matches = isinstance(matches_val, list) and len(matches_val) == 0
                explicit_empty_findings = isinstance(findings_val, list) and len(findings_val) == 0
                has_any_hit = (
                    (isinstance(matches_val, list) and len(matches_val) > 0)
                    or (isinstance(findings_val, list) and len(findings_val) > 0)
                )
                rec_args = rec.get("args") if isinstance(rec.get("args"), Mapping) else {}
                has_template_selector = bool(
                    str(rec_args.get("template_id") or "").strip()
                    or str(rec_args.get("tags") or "").strip()
                    or str(rec_args.get("templates") or "").strip()
                )
                raw_stdout = payload.get("stdout")
                has_explicit_stdout = isinstance(raw_stdout, str)
                stdout_str = raw_stdout.strip() if has_explicit_stdout else ""
                stderr_low = str(payload.get("stderr") or "").casefold()
                cli_clean_zero_match = (
                    not has_any_hit
                    and has_template_selector
                    and has_explicit_stdout
                    and stdout_str == ""
                    and not any(
                        bad in stderr_low
                        for bad in ("no templates provided", "could not find", "error", "fatal")
                    )
                )
                if ((explicit_empty_matches or explicit_empty_findings) and not has_any_hit) or cli_clean_zero_match:
                    has_clean_nuclei_zero_match = True
                has_clean_probe = True
            elif tool in {"http_get", "http_request", "curl_headers"}:
                sc_val = payload.get("status_code") if payload.get("status_code") is not None else payload.get("status")
                if isinstance(sc_val, int) and not isinstance(sc_val, bool):
                    has_clean_probe = True
        if not has_clean_probe:
            return False
        if _re.search(
            r"\b(?:not\s+affected|no\s+direct\s+cve\s+applies|none\s+are\s+applicable|not\s+vulnerable|mitigated\s+by)\b",
            details_blob,
        ):
            return True
        if (svc == "ssh" or raw_port == 22 or str(raw_port) == "22") and has_clean_ssh_audit:
            return True
        if (svc == "mqtt" or raw_port in (1883, 8883) or str(raw_port) in {"1883", "8883"}) and has_clean_mqtt_or_nmap:
            return True
        if svc in {"http", "https"} and has_clean_nuclei_zero_match:
            active_http_cve = bool(
                _re.search(
                    r"\b(?:traversal|file\s+read|lfi|rce|remote\s+code|command\s+execution|command\s+injection|ssrf|sql\s+injection)\b",
                    details_blob,
                )
            )
            if not active_http_cve:
                return True
        # Unanchored non-scoring speculative CVE hypotheses that already had clean
        # deterministic probes without any active exploit class do not warrant LLM escalation.
        cve_claim_status = str(vuln.get("cve_claim_status") or "").strip().lower()
        if (
            cve_claim_status in {"unverified", "uncertain", "unreviewed_catalog", "conditional"}
            and vuln.get("accepted_for_scoring") is False
            and not _re.search(
                r"\b(?:traversal|file\s+read|lfi|rce|remote\s+code|command\s+execution|command\s+injection|ssrf|sql\s+injection)\b",
                details_blob,
            )
        ):
            return True
        return False

    ssh_rejected_pairs: set[tuple[str, str]] = set()
    ssh_transient_reset_pairs: set[tuple[str, str]] = set()
    ssh_hard_error = False

    def _extract_ssh_pair(record: Mapping) -> tuple[str, str] | None:
        args = record.get("args") if isinstance(record.get("args"), Mapping) else {}
        u = args.get("user")
        p = args.get("password")
        if isinstance(u, str) and isinstance(p, str):
            return (u, p)
        cmd_str = str(args.get("command_string") or "")
        import re as _re
        m_pw = _re.search(r"sshpass\s+-p\s+['\"]?([^\s'\"]+)['\"]?", cmd_str)
        m_usr = _re.search(r"([A-Za-z0-9._-]+)@[0-9A-Fa-f.:]+", cmd_str)
        if m_pw and m_usr:
            return (m_usr.group(1), m_pw.group(1))
        return None

    for rec in tool_records:
        tool = str(rec.get("tool") or "").strip().lower()
        payload = _parse_entry_payload(rec)
        if payload.get("timed_out") is True or payload.get("error"):
            if vtype == "default_credentials" and tool in {"ssh_login", "ssh_exec", "try_credential"}:
                ssh_hard_error = True
                continue
            return False
        blob = f"{payload.get('stdout', '')} {payload.get('stderr', '')}".casefold()
        if tool in {"http_get", "http_request", "curl_headers", "mtls_request"}:
            status_raw = payload.get("status_code") if payload.get("status_code") is not None else payload.get("status")
            try:
                status_code = int(status_raw) if status_raw is not None and not isinstance(status_raw, bool) else None
            except (TypeError, ValueError):
                status_code = None
            if status_code is None:
                import re as _re_http
                m_http = _re_http.search(r"(?m)^HTTP/\S+\s+(\d{3})\b", str(payload.get("stdout") or ""))
                if m_http:
                    status_code = int(m_http.group(1))
            if vtype == "no_auth" and status_code in {401, 403, 404}:
                return True
            if vtype == "data_exposure" and status_code == 404:
                return True
            if vtype == "insecure_update" and status_code in {404, 405}:
                ep_l = str(vuln.get("endpoint") or "").strip().lower()
                if not any(ep_l.endswith(ext) for ext in (".tar.gz", ".tgz", ".tar", ".zip", ".bin", ".img")):
                    return True
            # Soft-404 / SPA catch-all fallback observed on a single-endpoint probe
            if vtype in {"no_auth", "data_exposure", "insecure_update"}:
                if str(payload.get("http_response_class") or "").strip().lower() == "catch_all_fallback":
                    return True
                if extra_baseline_digests:
                    from src.agent.phases.analysis.surface_web import canonical_http_body_digest

                    body_val = payload.get("body")
                    if body_val is None:
                        body_val = payload.get("stdout")
                    if isinstance(body_val, str) and body_val:
                        digest = canonical_http_body_digest(body_val)
                        if digest in extra_baseline_digests:
                            return True
        elif vtype in {"no_auth", "data_exposure"} and tool in {"mqtt_listen", "mqtt_ws_listen"}:
            rc = payload.get("return_code")
            if (rc == 5 or payload.get("status") == "auth_required") and (
                vtype == "no_auth" or not has_compatible_creds
            ):
                return True
        elif vtype in {"no_auth", "data_exposure"} and tool == "redis_cmd":
            if ("noauth" in blob or "authentication required" in blob) and (
                vtype == "no_auth" or not has_compatible_creds
            ):
                return True
        elif vtype in {"no_auth", "data_exposure"} and tool == "ftp_list":
            if ("530" in blob or "login incorrect" in blob or "authentication required" in blob) and (
                vtype == "no_auth" or not has_compatible_creds
            ):
                return True
        elif vtype == "no_auth" and tool == "mysql_query":
            if "access denied" in blob or "1045" in blob:
                return True
        elif vtype in {"no_auth", "data_exposure"} and tool in {"dicom_probe", "hl7_probe", "opcua_probe", "bacnet_probe"}:
            status_str = str(payload.get("status") or "").strip().lower()
            if tool == "dicom_probe" and (
                "a-associate-rj" in blob
                or str(payload.get("association") or "").strip().lower() == "rejected"
                or "rejected" in status_str
            ):
                return True
            if tool == "hl7_probe" and (
                "msa|ar" in blob
                or "msa|ae" in blob
                or payload.get("tls_required") is True
                or "tls required" in blob
                or "tls_required" in status_str
            ):
                return True
            if tool == "opcua_probe" and any(
                tok in blob
                for tok in ("baduseraccessdenied", "badsecuritychecksfailed", "badsecuritymode", "anonymous_disabled")
            ):
                return True
            if tool == "bacnet_probe" and any(
                tok in blob or tok in status_str
                for tok in ("access_denied", "access denied", "rejected", "error-class")
            ):
                return True
        elif vtype == "default_credentials" and tool in {"ssh_login", "ssh_exec", "try_credential"}:
            # Pubkey-only SSH server explicitly advertises no password auth method;
            # retrying password pairs in an LLM loop can never succeed.
            if "permission denied (publickey)" in blob and "password" not in blob.split("permission denied", 1)[-1][:40]:
                return True
            # Track cleanly rejected ssh-weak-credentials-v1 pairs so exhaustive
            # deterministic Phase 4a testing refutes SSH default_credentials at 0 tokens.
            pair = _extract_ssh_pair(rec)
            if any(err_tok in blob for err_tok in ("connection refused", "timed out", "no route to host", "too many authentication failures")):
                ssh_hard_error = True
                continue
            if (
                "connection reset" in blob
                or "kex_exchange_identification" in blob
                or "connection closed by" in blob
            ):
                if pair is not None:
                    ssh_transient_reset_pairs.add(pair)
                else:
                    ssh_hard_error = True
                continue
            rc = payload.get("return_code")
            # Require explicit SSH auth-denial evidence ("permission denied" or
            # sshpass rc=5); never treat bare `authenticated: False` alone as a
            # conclusive auth refusal.
            clean_auth_denied = (
                "permission denied" in blob
                or rc == 5
            )
            if clean_auth_denied and pair is not None:
                ssh_rejected_pairs.add(pair)
                ssh_transient_reset_pairs.discard(pair)

    ssh_unrecovered_errors = ssh_hard_error or bool(ssh_transient_reset_pairs)
    if vtype == "default_credentials" and not ssh_unrecovered_errors and ssh_rejected_pairs:
        svc = str(vuln.get("service") or "").strip().lower()
        raw_port = vuln.get("port")
        if svc == "ssh" or raw_port == 22 or str(raw_port) == "22":
            from src.agent.evidence.credentials import SSH_WEAK_CREDENTIALS
            required_pairs = {(u, p) for u, p in SSH_WEAK_CREDENTIALS if p}
            if required_pairs and required_pairs.issubset(ssh_rejected_pairs):
                return True
    return False


def save_phase4_hybrid_routing(
    run_dir: Path,
    decisions: list[dict],
    *,
    bonus_turns_spent: int = 0,
    total_invocations: int | None = None,
) -> Path:
    """Persist ``04_hybrid_routing.json`` summarizing Phase 4 Fast-Path vs Deep-Path."""
    # Deduplicate by vuln_id (keeping the latest decision from Wave 2/3 re-runs)
    deduped: list[dict] = []
    idx_by_vid: dict[str, int] = {}
    for item in decisions:
        if not isinstance(item, dict):
            continue
        vid = str(item.get("vuln_id") or "").strip()
        if vid and vid in idx_by_vid:
            deduped[idx_by_vid[vid]] = item
        else:
            if vid:
                idx_by_vid[vid] = len(deduped)
            deduped.append(item)

    total = len(deduped)
    confirmed = sum(1 for d in deduped if d.get("route") == "fast_path_confirmed")
    conclusive = sum(1 for d in deduped if d.get("route") == "fast_path_conclusive")
    refuted = sum(1 for d in deduped if d.get("route") == "fast_path_refuted")
    escalated = sum(1 for d in deduped if d.get("route") == "deep_path_escalated")
    paced = sum(1 for d in deduped if d.get("route") == "deep_path_paced")
    saved = confirmed + conclusive + refuted
    saved_pct = round((saved / total) * 100.0, 1) if total > 0 else 0.0
    summary = {
        "total_candidates": total,
        "fast_path_confirmed": confirmed,
        "fast_path_conclusive": conclusive,
        "fast_path_refuted": refuted,
        "deep_path_escalated": escalated,
        "deep_path_paced": paced,
        "llm_candidates_saved_pct": saved_pct,
    }
    if bonus_turns_spent > 0:
        summary["bonus_turns_spent"] = int(bonus_turns_spent)
    if total_invocations is not None:
        summary["total_invocations"] = int(total_invocations)
        summary["wave_reexecutions"] = max(0, int(total_invocations) - total)
    payload = {
        "schema_version": 1,
        "summary": summary,
        "candidates": deduped,
    }
    out_path = Path(run_dir) / HYBRID_PHASE4_ROUTING_ARTIFACT
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path
