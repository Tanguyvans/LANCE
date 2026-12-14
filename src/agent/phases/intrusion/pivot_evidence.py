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
})
_SENSITIVE_TEXT_RE = re.compile(
    r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"\b(?:password|db_pass|api_key|secret_key|private_key)\s*[:=]\s*\S+"
)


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
        return {"accesses": [], "edges": [], "findings": [], "entry_corroborations": []}
    origin_ip, command, stdout, evidence_ref = parsed

    accesses: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    entry_corroborations: list[dict[str, Any]] = []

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
                # Emit SSH credential finding when this record directly demonstrates
                # remote SSH execution (avoid sharing a pure HTTP-exfil ref with SSH).
                # Deep multi-boundary lateral relays (hop >= 2) are CRITICAL severity.
                if has_remote_exec or not has_http_data:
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

    # 3. Entry-point SSH corroboration: when this runner ssh_exec record succeeded
    #    (rc=0) on origin_ip and corroborated at least one downstream pivot edge,
    #    record hop-0 SSH authentication evidence so an existing inconclusive
    #    default_credentials finding on origin_ip:22 can be promoted to verified.
    if edges and evidence_ref:
        entry_corroborations.append({
            "device_ip": origin_ip,
            "type": "default_credentials",
            "service": "ssh",
            "port": 22,
            "evidence_refs": [evidence_ref],
            "evidence": (
                f"Runner-executed SSH pivot from {origin_ip}:22 succeeded (rc=0) "
                f"and corroborated downstream lateral access:\n{stdout.strip()[:400]}"
            ),
        })

    return {
        "accesses": accesses,
        "edges": edges,
        "findings": findings,
        "entry_corroborations": entry_corroborations,
    }


def extract_corroborated_pivot_observations(
    records: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Aggregate deduplicated pivot accesses, causal edges, and verified findings."""
    accesses_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    edges_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    findings_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    entry_by_ip: dict[str, dict[str, Any]] = {}

    for rec in records:
        if not isinstance(rec, dict):
            continue
        if rec.get("phase") not in (5, "5"):
            continue
        obs = extract_pivot_observations_from_record(rec)
        for acc in obs["accesses"]:
            key = (acc["device_ip"], acc["service"])
            if key not in accesses_by_key:
                accesses_by_key[key] = acc
        for edge in obs["edges"]:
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
        for entry in obs.get("entry_corroborations", []):
            eip = str(entry.get("device_ip") or "").strip()
            if not eip:
                continue
            if eip not in entry_by_ip:
                entry_by_ip[eip] = dict(entry, evidence_refs=list(entry.get("evidence_refs") or []))
            else:
                existing_refs = entry_by_ip[eip].setdefault("evidence_refs", [])
                for ref in entry.get("evidence_refs", []):
                    if ref not in existing_refs:
                        existing_refs.append(ref)

    return {
        "accesses": list(accesses_by_key.values()),
        "edges": list(edges_by_key.values()),
        "findings": list(findings_by_key.values()),
        "entry_corroborations": list(entry_by_ip.values()),
    }
