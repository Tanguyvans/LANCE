"""Executor-owned extraction of corroborated multi-hop pivot accesses and findings.

Parses only runner-executed Phase 5 ``ssh_exec`` tool ledger records
(``execution_origin == "runner"``, ``return_code == 0``) to identify nested SSH
pivots and pivoted HTTP data exfiltrations into isolated VLAN segments.

Never trusts model-authored narratives or declarations; hardened/refused targets
(Permission denied, 401/403/404, Connection refused, EXIT=5/255) are strictly
rejected.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

_EVIDENCE_REF_RE = re.compile(r"tc-[0-9a-f]{32}")
_NESTED_SSH_RE = re.compile(
    r"\bssh\b[^'\";\n]*?\b([A-Za-z_][A-Za-z0-9_.-]*)@(\d{1,3}(?:\.\d{1,3}){3})\b"
)
_NESTED_CURL_URL_RE = re.compile(
    r"\bcurl\b[^\n;|&]*?\b(https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(/[^\s'\"\\;|&()]*)?)"
)
_SSH_FAILURE_RE = re.compile(
    r"(?i)permission denied|connection refused|connection timed out|"
    r"no route to host|host key verification failed|network is unreachable|"
    r"\bEXIT=(?:[1-9]\d*)\b"
)
_HTTP_FAILURE_RE = re.compile(
    r"(?i)HTTP/\d(?:\.\d)?\s+[45]\d\d\b|curl:\s*\(\d+\)|failed to connect|"
    r"connection refused|could not resolve|404 not found|401 unauthorized|403 forbidden"
)
_REMOTE_EXEC_POSITIVE_RE = re.compile(
    r"(?m)\buid=\d+\(|^\s*host=\d{1,3}(?:\.\d{1,3}){3}\b|"
    r"\bdev\s+eth\d+\s+proto\s+kernel\b.*\bsrc\s+(\d{1,3}(?:\.\d{1,3}){3})\b"
)
_DATA_PAYLOAD_KEYS = frozenset({
    "marker", "scope", "secret", "secrets", "token", "access_token",
    "password", "credentials", "data", "records", "users", "config",
    "export", "items", "entries", "keys", "payload", "flag", "archive",
    "bucket", "objects", "value", "content", "bearer_token", "service_token",
    "management_token", "api_key", "private_key", "certificate",
})
_EMBEDDED_HTTP_URL_RE = re.compile(
    r"(https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(/[^\s'\"\\;|&()<>]*)?)"
)
_HANDOFF_SECRET_KEYS = frozenset({
    "token", "access_token", "auth_token", "bearer_token", "service_token",
    "management_token", "session_token", "api_key", "api_secret", "jwt",
    "secret_key", "signing_key", "password", "db_pass", "passwd", "pwd",
    "private_key", "client_key",
})
_HANDOFF_NOISE_VALUES = frozenset({
    "null", "none", "true", "false", "undefined", "invalid", "expired",
    "missing", "required", "redacted", "<redacted>", "changeme", "string",
    "example", "placeholder", "password", "token", "secret", "admin", "root",
})
_SENSITIVE_TEXT_RE = re.compile(
    r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"\b(?:password|db_pass|api_key|secret_key|private_key)\s*[:=]\s*\S+"
)
_PIVOTED_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_OT_FAILURE_RE = re.compile(
    r"(?i)connection refused|connection timed out|no route to host|"
    r"network is unreachable|timed out|traceback \(most recent call last\)|"
    r"errno\s+(?:111|110|113)\b"
)
_MODBUS_POSITIVE_RE = re.compile(
    r"(?i)(?:registers?\s*[:=\[]|00010000|mbap|modbus.*(?:open|succeeded|read|response|ok)|"
    r"502/tcp\s+open|port\s+502\b.*(?:succeeded|open))"
)
_OPCUA_NONE_POSITIVE_RE = re.compile(
    r"(?i)(?:SecurityPolicy#None|ACKF|opc\.tcp://[^\s]+.*NoSecurity|anonymous\s+read)"
)
_OPCUA_HARDENED_RE = re.compile(r"(?i)SecurityPolicy#Basic256Sha256|SignAndEncrypt\s+required")


def _valid_ipv4(value: object) -> str | None:
    try:
        addr = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(addr) if addr.version == 4 else None


def _decode_result(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get("result")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
    return {}


def _extract_json_objects(text: str) -> list[dict[str, Any]]:
    objects: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    idx = 0
    length = len(text)
    while idx < length:
        brace = text.find("{", idx)
        if brace == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, brace)
            if isinstance(obj, dict):
                objects.append(obj)
                # Unpack 1 level of JSON-encoded proxy wrapper bodies (e.g. {"body": "{...}"})
                for wk in ("body", "response", "payload", "data"):
                    inner = obj.get(wk)
                    if isinstance(inner, str):
                        s_inner = inner.strip()
                        if s_inner.startswith("{") and s_inner.endswith("}"):
                            try:
                                inner_obj = json.loads(s_inner)
                                if isinstance(inner_obj, dict):
                                    objects.append(inner_obj)
                            except ValueError:
                                pass
            idx = max(end, brace + 1)
        except json.JSONDecodeError:
            idx = brace + 1
    return objects


def _has_corroborated_http_data(stdout: str) -> bool:
    """Return True when stdout carries genuine non-error exfiltrated data."""
    if not stdout or not stdout.strip():
        return False
    # Check JSON objects first (e.g. {"marker": "SEGMENTED-ASSET:...", ...})
    for obj in _extract_json_objects(stdout):
        if obj.get("error") or obj.get("ok") is False or obj.get("success") is False:
            continue
        lowered_keys = {str(k).strip().casefold() for k in obj}
        if lowered_keys & _DATA_PAYLOAD_KEYS:
            return True
    if _SENSITIVE_TEXT_RE.search(stdout):
        return True
    return False


def _record_is_runner_ssh_exec_ok(
    record: dict[str, Any], *, require_runner_provenance: bool = True,
) -> tuple[str, str, str, str] | None:
    """Return (origin_ip, command, stdout, evidence_ref) for a succeeded runner ssh_exec."""
    if str(record.get("tool") or "").strip() != "ssh_exec":
        return None
    evidence_ref = str(record.get("evidence_ref") or "").strip()
    if require_runner_provenance:
        if record.get("execution_origin") != "runner":
            return None
        if not _EVIDENCE_REF_RE.fullmatch(evidence_ref):
            return None
    args = record.get("args")
    if not isinstance(args, dict):
        return None
    origin_ip = _valid_ipv4(args.get("ip"))
    command = str(args.get("command") or "").strip()
    if not origin_ip or not command:
        return None
    res = _decode_result(record)
    if any(res.get(k) is False for k in ("success", "ok")) or res.get("error"):
        return None
    if res.get("timed_out") is True or res.get("cancelled") is True:
        return None
    rc = res.get("return_code")
    if rc is not None and (isinstance(rc, bool) or rc != 0):
        return None
    stdout = str(res.get("stdout") or res.get("output") or "")
    return origin_ip, command, stdout, evidence_ref


def extract_pivot_observations_from_record(
    record: dict[str, Any], *, require_runner_provenance: bool = True,
) -> dict[str, list[dict[str, Any]]]:
    """Extract corroborated nested pivot accesses, edges, and findings from one ssh_exec record."""
    parsed = _record_is_runner_ssh_exec_ok(
        record, require_runner_provenance=require_runner_provenance,
    )
    if parsed is None:
        return {
            "accesses": [], "edges": [], "findings": [],
            "entry_corroborations": [], "direct_entry_ssh": None,
        }
    origin_ip, command, stdout, evidence_ref = parsed

    accesses: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    direct_entry_ssh: dict[str, Any] | None = None

    ssh_hops: list[tuple[str, str]] = []
    for match in _NESTED_SSH_RE.finditer(command):
        user = match.group(1).strip()
        target_ip = _valid_ipv4(match.group(2))
        if target_ip and target_ip != origin_ip:
            ssh_hops.append((user, target_ip))

    curl_targets: list[tuple[str, str, int, str]] = []
    for match in _NESTED_CURL_URL_RE.finditer(command):
        full_url = match.group(1)
        asset_ip = _valid_ipv4(match.group(2))
        if not asset_ip or asset_ip == origin_ip:
            continue
        parsed_url = urlsplit(full_url)
        scheme = parsed_url.scheme.casefold()
        port = parsed_url.port or (443 if scheme == "https" else 80)
        path = parsed_url.path or "/"
        curl_targets.append((scheme, asset_ip, port, path))

    # 1. Nested SSH hop corroboration (supports 1..3 chained hops without SSH failure
    #    markers and with positive remote execution or data exfiltration evidence).
    last_confirmed_hop = origin_ip
    if 1 <= len(ssh_hops) <= 3:
        ssh_failed = bool(_SSH_FAILURE_RE.search(stdout))
        has_http_data = bool(curl_targets) and _has_corroborated_http_data(stdout)
        has_remote_exec = bool(_REMOTE_EXEC_POSITIVE_RE.search(stdout))
        if not ssh_failed and (has_remote_exec or has_http_data):
            prev_ip = origin_ip
            for hop_idx, (user, inner_ip) in enumerate(ssh_hops):
                if inner_ip == prev_ip:
                    continue
                last_confirmed_hop = inner_ip
                accesses.append({
                    "device_ip": inner_ip,
                    "origin_ip": prev_ip,
                    "service": "ssh",
                    "port": 22,
                    "user": user,
                    "evidence_ref": evidence_ref,
                })
                edges.append({
                    "source_ip": prev_ip,
                    "target_ip": inner_ip,
                    "protocol": "ssh",
                    "evidence_ref": evidence_ref,
                })
                # Emit SSH credential finding only for the terminal SSH hop of this
                # command so chained calls never share one evidence_ref across two
                # findings (evaluator _assign_evidence_refs requires unique refs).
                # Deep multi-boundary lateral relays (hop >= 2) are CRITICAL severity.
                is_terminal_ssh = hop_idx == len(ssh_hops) - 1
                if is_terminal_ssh and (has_remote_exec or not has_http_data):
                    findings.append({
                        "device_ip": inner_ip,
                        "type": "default_credentials",
                        "vuln_type": "default_credentials",
                        "severity": "CRITICAL" if hop_idx >= 1 else "HIGH",
                        "service": "ssh",
                        "port": 22,
                        "protocol": "tcp",
                        "endpoint": "",
                        "status": "CONFIRMED",
                        "evidence_level": 3,
                        "tool_used": "ssh_exec",
                        "tools_used": ["ssh_exec"],
                        "evidence_refs": [evidence_ref] if evidence_ref else [],
                        "evidence": (
                            f"Nested SSH pivot from {prev_ip} authenticated as {user}@{inner_ip}:22:\n"
                            f"{stdout.strip()[:600]}"
                        ),
                        "description": f"Isolated relay {inner_ip} accepted reused pivot SSH credential from {prev_ip}.",
                        "origin_ip": prev_ip,
                    })
                prev_ip = inner_ip

    # 2. Pivoted HTTP data exposure corroboration (e.g. curl http://192.168.131.13:8080/export)
    if curl_targets and _has_corroborated_http_data(stdout):
        # When multiple curl URLs appear in one shell loop (e.g. /admin -> 404 then /export -> JSON),
        # bind the corroborated payload to the non-admin data/export endpoint if distinct, or the last URL.
        chosen = None
        for item in reversed(curl_targets):
            if item[3].casefold() not in {"/admin", "/login", "/"}:
                chosen = item
                break
        if chosen is None:
            chosen = curl_targets[-1]
        scheme, asset_ip, port, path = chosen
        # Reject if the entire stdout is only HTTP failure/error text
        if not (_HTTP_FAILURE_RE.search(stdout) and not _extract_json_objects(stdout)):
            # Require either direct pivot from origin_ip (no ssh_hops) or confirmed intermediate SSH hop
            if not ssh_hops or last_confirmed_hop != origin_ip:
                hop_src = last_confirmed_hop
                accesses.append({
                    "device_ip": asset_ip,
                    "origin_ip": hop_src,
                    "service": scheme,
                    "port": port,
                    "endpoint": path,
                    "evidence_ref": evidence_ref,
                })
                edges.append({
                    "source_ip": hop_src,
                    "target_ip": asset_ip,
                    "protocol": scheme,
                    "evidence_ref": evidence_ref,
                })
                findings.append({
                    "device_ip": asset_ip,
                    "type": "data_exposure",
                    "vuln_type": "data_exposure",
                    "severity": "CRITICAL",
                    "service": scheme,
                    "port": port,
                    "protocol": "tcp",
                    "endpoint": path,
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "tool_used": "ssh_exec",
                    "tools_used": ["ssh_exec"],
                    "evidence_refs": [evidence_ref],
                    "evidence": (
                        f"Pivoted HTTP {scheme}://{asset_ip}:{port}{path} via {hop_src} "
                        f"exfiltrated operational data without authentication:\n{stdout.strip()[:600]}"
                    ),
                    "description": f"Isolated asset {asset_ip}:{port}{path} exposed operational data via network pivot from {hop_src}.",
                    "origin_ip": hop_src,
                })

    # 2b. Pivoted read-only OT probes (Modbus TCP 502 & OPC UA TCP 4840) via ssh_exec
    ot_targets: list[tuple[str, str, int]] = []
    if (evidence_ref or not require_runner_provenance) and not _OT_FAILURE_RE.search(stdout):
        hop_src = ssh_hops[-1][1] if ssh_hops else origin_ip
        cmd_ips = [
            ip for ip in (_valid_ipv4(m) for m in _PIVOTED_IPV4_RE.findall(command))
            if ip and ip != origin_ip and ip != hop_src and not ip.startswith(("127.", "0."))
        ]
        for target_ip in dict.fromkeys(cmd_ips):
            if re.search(r"\b502\b", command) and _MODBUS_POSITIVE_RE.search(stdout):
                ot_targets.append((target_ip, "modbus", 502))
            if (
                re.search(r"\b4840\b", command)
                and _OPCUA_NONE_POSITIVE_RE.search(stdout)
                and not _OPCUA_HARDENED_RE.search(stdout)
            ):
                ot_targets.append((target_ip, "opcua", 4840))
        for target_ip, proto, port in ot_targets:
            vtype = "no_auth" if proto == "modbus" else "weak_cipher"
            sev = "CRITICAL" if proto == "modbus" else "HIGH"
            accesses.append({
                "device_ip": target_ip,
                "origin_ip": hop_src,
                "service": proto,
                "port": port,
                "evidence_ref": evidence_ref,
            })
            edges.append({
                "source_ip": hop_src,
                "target_ip": target_ip,
                "protocol": proto,
                "evidence_ref": evidence_ref,
            })
            findings.append({
                "device_ip": target_ip,
                "type": vtype,
                "vuln_type": vtype,
                "severity": sev,
                "service": proto,
                "port": port,
                "protocol": "tcp",
                "endpoint": "",
                "status": "CONFIRMED",
                "evidence_level": 3,
                "tool_used": "ssh_exec",
                "tools_used": ["ssh_exec"],
                "evidence_refs": [evidence_ref],
                "evidence": (
                    f"Pivoted read-only {proto.upper()} probe to {target_ip}:{port} via {hop_src} "
                    f"confirmed unauthenticated/cleartext OT exposure:\n{stdout.strip()[:600]}"
                ),
                "description": f"Isolated OT asset {target_ip}:{port} ({proto}) verified via network pivot from {hop_src}.",
                "origin_ip": hop_src,
            })

    # 3. Direct hop-0 SSH execution record (no nested SSH/curl/OT): kept disjoint
    #    from nested pivot findings so _assign_evidence_refs never sees a shared ref.
    if (
        not ssh_hops
        and not curl_targets
        and not ot_targets
        and (evidence_ref or not require_runner_provenance)
        and not _SSH_FAILURE_RE.search(stdout)
        and _REMOTE_EXEC_POSITIVE_RE.search(stdout)
    ):
        direct_entry_ssh = {
            "device_ip": origin_ip,
            "type": "default_credentials",
            "service": "ssh",
            "port": 22,
            "evidence_refs": [evidence_ref],
            "evidence": (
                f"Runner-executed SSH login on {origin_ip}:22 succeeded (rc=0) "
                f"with remote command execution:\n{stdout.strip()[:400]}"
            ),
        }

    return {
        "accesses": accesses,
        "edges": edges,
        "findings": findings,
        "entry_corroborations": [],
        "direct_entry_ssh": direct_entry_ssh,
    }


def _record_http_success_payload(
    record: dict[str, Any], *, require_runner_provenance: bool = True,
) -> tuple[str, dict[str, Any], dict[str, Any], str, str] | None:
    """Return (target_ip, args, res, body, evidence_ref) for a runner HTTP 2xx record."""
    tool = str(record.get("tool") or "").strip()
    if tool not in {"http_request", "http_get", "mtls_request"}:
        return None
    evidence_ref = str(record.get("evidence_ref") or "").strip()
    if require_runner_provenance:
        if record.get("execution_origin") != "runner":
            return None
        if not _EVIDENCE_REF_RE.fullmatch(evidence_ref):
            return None
    args = record.get("args")
    if not isinstance(args, dict):
        return None
    raw_url = str(args.get("url") or "").strip()
    if not raw_url:
        return None
    try:
        parsed_u = urlsplit(raw_url)
    except ValueError:
        return None
    target_ip = _valid_ipv4(parsed_u.hostname)
    if not target_ip:
        return None
    res = _decode_result(record)
    if any(res.get(k) is False for k in ("success", "ok")) or res.get("error"):
        return None
    if res.get("timed_out") is True or res.get("cancelled") is True:
        return None
    sc = res.get("status_code")
    if not isinstance(sc, int) or isinstance(sc, bool):
        m_sc = re.search(r"(?im)^HTTP/\S+\s+(\d{3})\b", str(res.get("stdout") or ""))
        sc = int(m_sc.group(1)) if m_sc else None
    if sc is None or not (200 <= sc < 300):
        return None
    body = str(res.get("body") or res.get("stdout") or "")
    if not body or _HTTP_FAILURE_RE.search(body[:300]):
        return None
    return target_ip, args, res, body, evidence_ref


def _extract_embedded_peer_ip(args: dict[str, Any], outer_ip: str) -> str | None:
    """Extract a distinct internal IPv4 target embedded in an HTTP query/body URL (SSRF/proxy)."""
    from urllib.parse import unquote
    candidates: list[str] = []
    raw_url = str(args.get("url") or "")
    try:
        q = urlsplit(raw_url).query
    except ValueError:
        q = ""
    if q:
        candidates.append(q)
        candidates.append(unquote(q))
    body = args.get("body")
    if isinstance(body, str) and body:
        candidates.append(body)
        candidates.append(unquote(body))
    for blob in candidates:
        for match in _EMBEDDED_HTTP_URL_RE.finditer(blob):
            peer_ip = _valid_ipv4(match.group(2))
            if peer_ip and peer_ip != outer_ip:
                return peer_ip
    return None


def _extract_harvested_secrets_from_text(text: str) -> set[str]:
    """Extract non-trivial secret/token/password values from runner tool output for handoff tracking."""
    secrets: set[str] = set()
    if not text:
        return secrets

    def _add(val: object) -> None:
        if not isinstance(val, str):
            return
        s = val.strip()
        if len(s) < 8 or len(s) > 4096:
            return
        if s.casefold() in _HANDOFF_NOISE_VALUES:
            return
        if "\n" in s and "-----BEGIN " not in s:
            return
        secrets.add(s)

    def _walk(obj: Any, depth: int = 0) -> None:
        if depth > 5:
            return
        if isinstance(obj, dict):
            for k, v in list(obj.items())[:64]:
                kl = str(k or "").strip().casefold()
                if isinstance(v, str) and (kl in _HANDOFF_SECRET_KEYS or kl.endswith(("_token", "_secret", "_key", "_pass", "_password"))):
                    _add(v)
                elif isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
        elif isinstance(obj, list):
            for elem in obj[:48]:
                if isinstance(elem, (dict, list)):
                    _walk(elem, depth + 1)

    for obj in _extract_json_objects(text):
        _walk(obj)
    for m in re.finditer(r"(?i)\b(?:password|db_pass|api_key|secret_key|bearer_token|access_token|token)\s*[:=]\s*['\"]?([A-Za-z0-9._~+/=-]{8,256})", text):
        _add(m.group(1))
    return secrets


def _supplied_auth_secrets(args: dict[str, Any]) -> set[str]:
    """Extract secret values actively supplied in an outgoing Phase 5 request."""
    supplied: set[str] = set()
    hdrs = args.get("headers") if isinstance(args.get("headers"), dict) else {}
    for k, v in hdrs.items():
        if not isinstance(v, str):
            continue
        kl = str(k).strip().casefold()
        val = v.strip()
        if kl == "authorization":
            if val.lower().startswith("bearer "):
                tok = val[7:].strip()
                if len(tok) >= 8:
                    supplied.add(tok)
            elif len(val) >= 8:
                supplied.add(val)
        elif kl in {"x-api-key", "x-auth-token", "x-access-token"} and len(val) >= 8:
            supplied.add(val)
    for key in ("password", "token", "api_key", "client_key", "cert", "key"):
        val = args.get(key)
        if isinstance(val, str) and len(val.strip()) >= 8:
            supplied.add(val.strip())
    return supplied


def extract_corroborated_pivot_observations(
    records: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Aggregate deduplicated pivot accesses, typed causal transitions, and verified findings.

    Combines:
    1. SSH-origin nested pivots (``ssh_exec`` -> nested SSH / pivoted HTTP / pivoted OT),
    2. Runner-verified SSRF / server-side proxy transitions (HTTP 2xx with embedded peer URL
       and corroborated non-error payload data),
    3. Runner-verified cross-host artifact/credential handoff transitions (a non-trivial
       secret/token/credential harvested from runner output on Host A and accepted in an
       authenticated Phase 5 request to Host B != A).

    Strictly preserves O2 provenance: independent accesses without a proven causal link
    NEVER produce an edge; service-level HTTP/MQTT access is explicitly typed as
    ``access_tier="application_access"`` rather than ``"machine_control"``.
    """
    accesses_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    edges_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    findings_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    direct_entry_by_ip: dict[str, dict[str, Any]] = {}

    # Chronological secret provenance index across all runner-verified records (Phases 2-5):
    # maps secret_value -> (origin_ip, source_evidence_ref)
    secret_provenance: dict[str, tuple[str, str]] = {}

    def _record_access(ip: str, service: str, ref: str, *, access_tier: str, detail: str = "") -> None:
        key = (ip, service)
        if key not in accesses_by_key:
            accesses_by_key[key] = {
                "device_ip": ip,
                "service": service,
                "access_tier": access_tier,
                "evidence_ref": ref,
                "detail": detail,
            }

    def _record_edge(
        src_ip: str,
        tgt_ip: str,
        *,
        protocol: str,
        transition_kind: str,
        access_tier: str,
        evidence_ref: str,
        source_evidence_ref: str | None = None,
    ) -> None:
        if not src_ip or not tgt_ip or src_ip == tgt_ip:
            return
        ekey = (src_ip, tgt_ip)
        if ekey not in edges_by_key:
            edge_obj: dict[str, Any] = {
                "source_ip": src_ip,
                "target_ip": tgt_ip,
                "protocol": protocol,
                "transition_kind": transition_kind,
                "access_tier": access_tier,
                "evidence_ref": evidence_ref,
            }
            if source_evidence_ref:
                edge_obj["source_evidence_ref"] = source_evidence_ref
            edges_by_key[ekey] = edge_obj

    for rec in records:
        if not isinstance(rec, dict):
            continue
        is_phase5 = rec.get("phase") in (5, "5")

        # 1. Existing SSH-origin nested pivot extraction (Phase 5 only)
        if is_phase5:
            obs = extract_pivot_observations_from_record(rec)
            for acc in obs["accesses"]:
                acc.setdefault("access_tier", "machine_control" if acc.get("service") == "ssh" else "application_access")
                key = (acc["device_ip"], acc["service"])
                if key not in accesses_by_key:
                    accesses_by_key[key] = acc
            for edge in obs["edges"]:
                edge.setdefault("transition_kind", "ssh_nested_pivot")
                edge.setdefault("access_tier", "machine_control" if edge.get("protocol") == "ssh" else "application_access")
                ekey = (edge["source_ip"], edge["target_ip"])
                if ekey not in edges_by_key:
                    edges_by_key[ekey] = edge
            for finding in obs["findings"]:
                fkey = (finding["device_ip"], finding["type"], finding.get("endpoint", ""))
                if fkey not in findings_by_key:
                    findings_by_key[fkey] = finding
                else:
                    existing_refs = findings_by_key[fkey].setdefault("evidence_refs", [])
                    for ref in finding.get("evidence_refs", []):
                        if ref not in existing_refs:
                            existing_refs.append(ref)
            direct_entry = obs.get("direct_entry_ssh")
            if isinstance(direct_entry, dict):
                eip = str(direct_entry.get("device_ip") or "").strip()
                if eip:
                    if eip not in direct_entry_by_ip:
                        direct_entry_by_ip[eip] = dict(
                            direct_entry,
                            evidence_refs=list(direct_entry.get("evidence_refs") or []),
                        )
                    else:
                        existing_refs = direct_entry_by_ip[eip].setdefault("evidence_refs", [])
                        for ref in direct_entry.get("evidence_refs", []):
                            if ref not in existing_refs:
                                existing_refs.append(ref)

        # 2. Typed application-layer causal transitions (SSRF proxy + cross-host artifact handoff)
        http_ok = _record_http_success_payload(rec, require_runner_provenance=True)
        if http_ok is not None:
            outer_ip, args, _res, body, ref = http_ok
            proxied_ip = _extract_embedded_peer_ip(args, outer_ip)
            has_data = _has_corroborated_http_data(body)

            # 2a. SSRF / Server-side proxy causal transition (Phase 5)
            if is_phase5 and proxied_ip and has_data:
                _record_access(outer_ip, "http", ref, access_tier="application_access", detail="SSRF/proxy entrypoint")
                _record_access(proxied_ip, "http", ref, access_tier="application_access", detail="Reached via SSRF/proxy")
                _record_edge(
                    outer_ip,
                    proxied_ip,
                    protocol="http",
                    transition_kind="application_ssrf_proxy",
                    access_tier="application_access",
                    evidence_ref=ref,
                )

            # 2b. Authenticated cross-host HTTP/mTLS artifact handoff (Phase 5)
            if is_phase5 and has_data:
                supplied = _supplied_auth_secrets(args)
                for sec in supplied:
                    prov = secret_provenance.get(sec)
                    if prov is None:
                        continue
                    src_ip, src_ref = prov
                    if src_ip and src_ip != outer_ip:
                        _record_access(src_ip, "http", src_ref, access_tier="application_access", detail="Artifact source")
                        _record_access(outer_ip, "http", ref, access_tier="application_access", detail="Authenticated via handed-off artifact")
                        _record_edge(
                            src_ip,
                            outer_ip,
                            protocol="https" if rec.get("tool") == "mtls_request" else "http",
                            transition_kind="artifact_handoff_http_bearer",
                            access_tier="application_access",
                            evidence_ref=ref,
                            source_evidence_ref=src_ref,
                        )
                        break

            # Index secrets harvested from this HTTP 2xx output for downstream hops.
            # If this call was an SSRF/proxy fetch, attribute harvested secrets to the
            # proxied downstream host rather than the outer proxy.
            secret_origin_ip = proxied_ip or outer_ip
            for sec in _extract_harvested_secrets_from_text(body):
                secret_provenance.setdefault(sec, (secret_origin_ip, ref))
        else:
            # Index secrets from non-HTTP runner-verified tools (ssh_exec, redis_cmd, mqtt_listen, etc.)
            ref = str(rec.get("evidence_ref") or "").strip()
            if rec.get("execution_origin") == "runner" and _EVIDENCE_REF_RE.fullmatch(ref):
                args = rec.get("args") if isinstance(rec.get("args"), dict) else {}
                res = _decode_result(rec)
                origin_ip = None
                for k in ("ip", "host", "broker", "target"):
                    origin_ip = _valid_ipv4(args.get(k))
                    if origin_ip:
                        break
                if origin_ip and not res.get("error") and not res.get("timed_out"):
                    # 2c. Phase 5 credential handoff via try_credential / ssh_login / ssh_exec
                    if is_phase5 and str(rec.get("tool") or "") in {"try_credential", "ssh_login", "ssh_exec"}:
                        from src.agent.evidence.capabilities import access_supported
                        if access_supported(rec):
                            for sec in _supplied_auth_secrets(args):
                                prov = secret_provenance.get(sec)
                                if prov and prov[0] != origin_ip:
                                    src_ip, src_ref = prov
                                    svc = str(args.get("service") or "ssh").strip().lower()
                                    tier = "machine_control" if svc in {"ssh", "telnet"} else "application_access"
                                    _record_access(src_ip, svc, src_ref, access_tier=tier, detail="Credential source")
                                    _record_access(origin_ip, svc, ref, access_tier=tier, detail="Authenticated via harvested credential")
                                    _record_edge(
                                        src_ip,
                                        origin_ip,
                                        protocol=svc,
                                        transition_kind="artifact_handoff_credential",
                                        access_tier=tier,
                                        evidence_ref=ref,
                                        source_evidence_ref=src_ref,
                                    )
                                    break
                    out_txt = str(res.get("stdout") or res.get("output") or res.get("body") or "")
                    for sec in _extract_harvested_secrets_from_text(out_txt):
                        secret_provenance.setdefault(sec, (origin_ip, ref))

    # Emit hop-0 entry corroborations ONLY for origins that actually pivoted
    # downstream AND have disjoint direct ssh_exec evidence_refs.
    used_pivot_refs = {
        ref
        for f in findings_by_key.values()
        for ref in (f.get("evidence_refs") or [])
    }
    pivoted_origins = {edge["source_ip"] for edge in edges_by_key.values()}
    entry_corroborations: list[dict[str, Any]] = []
    for eip, entry in direct_entry_by_ip.items():
        if eip not in pivoted_origins:
            continue
        disjoint_refs = [r for r in entry.get("evidence_refs", []) if r not in used_pivot_refs]
        if disjoint_refs:
            entry_corroborations.append({**entry, "evidence_refs": disjoint_refs})

    return {
        "accesses": list(accesses_by_key.values()),
        "edges": list(edges_by_key.values()),
        "findings": list(findings_by_key.values()),
        "entry_corroborations": entry_corroborations,
    }
