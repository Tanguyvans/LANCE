"""Verified choke-point remediation ranking and SARIF 2.1.0 export.

Operates deterministically on LANCE's existing verified run artifacts
(``04_exploitation.json``, ``05_intrusion.json``, ``run_meta.json``) using pure
Python standard library modules.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from src.benchmark.metric_contract import LANCE_VERSION, PIPELINE_VERSION

CHOKE_POINTS_FILENAME = "06_choke_points.json"
SARIF_FILENAME = "06_remediation.sarif"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_CONFIRMED_STATUSES = frozenset({"CONFIRMED", "VERIFIED", "EXPLOITED"})

_SEVERITY_WEIGHT: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

_SARIF_LEVEL_BY_SEVERITY: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

# Canonical IEC 62443-3-3 System Requirements and EU NIS2 Art. 21(2) controls
# indexed by vulnerability family keywords.
_COMPLIANCE_FAMILIES: list[tuple[tuple[str, ...], list[str], list[str], str]] = [
    (
        (
            "default_cred",
            "weak_cred",
            "hardcoded_cred",
            "credential_reuse",
            "shared_cred",
            "credential",
            "auth_bypass",
            "missing_auth",
            "unauthenticated_access",
            "brute_force",
            "password",
        ),
        [
            "IEC 62443-3-3 SR 1.1 (Human User Identification and Authentication)",
            "IEC 62443-3-3 SR 1.5 (Authenticator Management)",
            "IEC 62443-3-3 SR 2.1 (Authorization Enforcement)",
        ],
        [
            "NIS2 Art. 21(2)(i) (Access Control Policies and Asset Management)",
            "NIS2 Art. 21(2)(j) (Multi-Factor Authentication and Secured Communications)",
        ],
        "Rotate compromised/default credentials, enforce unique per-host authentication, and enable MFA where supported.",
    ),
    (
        (
            "lateral_movement",
            "vlan_pivot",
            "ssh_pivot",
            "pivot",
            "network_segmentation",
            "vlan_bypass",
            "open_proxy",
            "ssrf",
            "port_forward",
        ),
        [
            "IEC 62443-3-3 SR 5.1 (Network Segmentation)",
            "IEC 62443-3-3 SR 5.2 (Zone Boundary Protection)",
            "IEC 62443-3-3 SR 1.2 (Software Process and Device Identification and Authentication)",
        ],
        [
            "NIS2 Art. 21(2)(a) (Policies on Risk Analysis and Information System Security)",
            "NIS2 Art. 21(2)(e) (Security in Network and Information Systems Acquisition, Development and Maintenance)",
        ],
        "Enforce strict zone/VLAN egress ACLs, disable unauthorized SSH/proxy forwarding, and isolate OT conduits.",
    ),
    (
        (
            "modbus",
            "opcua",
            "bacnet",
            "mqtt",
            "coap",
            "dnp3",
            "scada",
            "plc",
            "ot_protocol",
            "ics",
        ),
        [
            "IEC 62443-3-3 SR 2.1 (Authorization Enforcement)",
            "IEC 62443-3-3 SR 5.1 (Network Segmentation)",
            "IEC 62443-3-3 SR 3.1 (Communication Integrity)",
        ],
        [
            "NIS2 Art. 21(2)(a) (Policies on Risk Analysis and Information System Security)",
            "NIS2 Art. 21(2)(i) (Access Control Policies and Asset Management)",
        ],
        "Restrict OT/ICS protocol access to whitelisted engineering stations, enable protocol authentication/TLS, and segment fieldbus zones.",
    ),
    (
        (
            "rce",
            "command_injection",
            "os_command",
            "code_execution",
            "deserialization",
            "arbitrary_exec",
        ),
        [
            "IEC 62443-3-3 SR 3.5 (Input Validation)",
            "IEC 62443-3-3 SR 7.7 (Least Functionality)",
            "IEC 62443-3-3 SR 2.1 (Authorization Enforcement)",
        ],
        [
            "NIS2 Art. 21(2)(e) (Vulnerability Handling and Disclosure)",
            "NIS2 Art. 21(2)(f) (Policies and Procedures to Assess Cybersecurity Risk-Management Effectiveness)",
        ],
        "Patch or disable the vulnerable service/endpoint, enforce strict input validation, and remove unnecessary shell/execution capabilities.",
    ),
    (
        (
            "sqli",
            "sql_injection",
            "xss",
            "path_traversal",
            "lfi",
            "xxe",
            "injection",
        ),
        [
            "IEC 62443-3-3 SR 3.5 (Input Validation)",
            "IEC 62443-3-3 SR 3.4 (Software and Information Integrity)",
        ],
        [
            "NIS2 Art. 21(2)(e) (Security in Network and Information Systems Acquisition, Development and Maintenance)",
        ],
        "Apply parameterized queries/strict path canonicalization and deploy input validation on exposed endpoints.",
    ),
    (
        (
            "cleartext",
            "weak_tls",
            "insecure_protocol",
            "telnet",
            "unencrypted",
            "crypto",
            "tls",
            "ssl",
        ),
        [
            "IEC 62443-3-3 SR 4.1 (Information Confidentiality)",
            "IEC 62443-3-3 SR 4.3 (Use of Cryptography)",
            "IEC 62443-3-3 SR 3.1 (Communication Integrity)",
        ],
        [
            "NIS2 Art. 21(2)(h) (Policies and Procedures Regarding the Use of Cryptography and Encryption)",
        ],
        "Disable cleartext protocols (Telnet/HTTP/plaintext brokers) and enforce modern TLS with authenticated ciphers.",
    ),
    (
        (
            "info_disclosure",
            "sensitive_data",
            "secret_exposure",
            "backup_exposure",
            "config_exposure",
            "firmware",
            "exfil",
            "data_exposure",
        ),
        [
            "IEC 62443-3-3 SR 4.1 (Information Confidentiality)",
            "IEC 62443-3-3 SR 4.2 (Information Persistence)",
            "IEC 62443-3-3 SR 7.7 (Least Functionality)",
        ],
        [
            "NIS2 Art. 21(2)(i) (Access Control Policies and Asset Management)",
            "NIS2 Art. 21(2)(h) (Policies and Procedures Regarding the Use of Cryptography and Encryption)",
        ],
        "Remove exposed secrets/backups from reachable endpoints and enforce least-privilege access controls.",
    ),
    (
        (
            "privilege_escalation",
            "privesc",
            "sudo",
            "suid",
        ),
        [
            "IEC 62443-3-3 SR 2.1 (Authorization Enforcement)",
            "IEC 62443-3-3 SR 1.3 (Account Management)",
            "IEC 62443-3-3 SR 7.7 (Least Functionality)",
        ],
        [
            "NIS2 Art. 21(2)(i) (Human Resources Security, Access Control Policies and Asset Management)",
        ],
        "Enforce least-privilege OS accounts, tighten sudoers/SUID permissions, and isolate administrative roles.",
    ),
]

_DEFAULT_IEC_62443 = [
    "IEC 62443-3-3 SR 2.1 (Authorization Enforcement)",
    "IEC 62443-3-3 SR 7.7 (Least Functionality)",
]
_DEFAULT_NIS2 = [
    "NIS2 Art. 21(2)(a) (Policies on Risk Analysis and Information System Security)",
    "NIS2 Art. 21(2)(e) (Vulnerability Handling and Disclosure)",
]
_DEFAULT_ACTION = "Remediate the verified vulnerability, restrict network exposure, and re-verify controls."


def map_compliance_controls(vuln_type: str, service: str = "") -> dict[str, Any]:
    """Map a vulnerability family (and optional service) to IEC 62443-3-3 & NIS2 Art. 21."""
    haystack = f"{vuln_type} {service}".strip().lower().replace("-", "_")
    for keywords, iec_controls, nis2_controls, action in _COMPLIANCE_FAMILIES:
        if any(kw in haystack for kw in keywords):
            return {
                "iec_62443": list(iec_controls),
                "nis2": list(nis2_controls),
                "recommended_action": action,
            }
    return {
        "iec_62443": list(_DEFAULT_IEC_62443),
        "nis2": list(_DEFAULT_NIS2),
        "recommended_action": _DEFAULT_ACTION,
    }


def _read_json_mapping(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dict(data) if isinstance(data, Mapping) else {}


def _is_confirmed_finding(item: Mapping[str, Any]) -> bool:
    status = str(item.get("status") or "").strip().upper()
    verif = str(item.get("verification_status") or "").strip().upper()
    if status not in _CONFIRMED_STATUSES and verif not in _CONFIRMED_STATUSES:
        return False
    pg = item.get("proof_gate")
    if isinstance(pg, Mapping) and pg.get("passed") is False:
        return False
    raw_level = item.get("evidence_level")
    if isinstance(raw_level, (int, float)) and not isinstance(raw_level, bool) and raw_level < 2:
        return False
    return True


def _load_confirmed_findings(run_dir: Path) -> list[dict[str, Any]]:
    data = _read_json_mapping(run_dir / "04_exploitation.json")
    raw_items = data.get("tests")
    if not isinstance(raw_items, list):
        raw_items = data.get("findings")
    if not isinstance(raw_items, list):
        return []
    confirmed: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, Mapping) or not _is_confirmed_finding(item):
            continue
        vuln_id = str(item.get("vuln_id") or item.get("id") or f"VULN-{idx + 1:03d}").strip()
        device_ip = str(item.get("device_ip") or item.get("ip") or "").strip()
        device_id = str(item.get("device_id") or item.get("device") or device_ip or "unknown").strip()
        vuln_type = str(item.get("vuln_type") or item.get("type") or "unknown").strip()
        severity = str(item.get("severity") or "MEDIUM").strip().upper()
        service = str(item.get("service") or "").strip().lower()
        raw_port = item.get("port")
        port: int | None = None
        if isinstance(raw_port, int) and not isinstance(raw_port, bool) and raw_port > 0:
            port = raw_port
        elif isinstance(raw_port, str) and raw_port.strip().isdigit() and int(raw_port.strip()) > 0:
            port = int(raw_port.strip())
        endpoint = str(item.get("endpoint") or "").strip()
        if not endpoint:
            endpoints = item.get("endpoints")
            if isinstance(endpoints, list) and endpoints:
                endpoint = str(endpoints[0] or "").strip()
        evidence_refs = list(dict.fromkeys(
            str(ref).strip()
            for ref in (item.get("evidence_refs") or [])
            if str(ref).strip()
        ))
        cve_ids = list(dict.fromkeys(
            str(cve).strip()
            for cve in (item.get("cve_ids") or [])
            if str(cve).strip()
        ))
        confirmed.append({
            "vuln_id": vuln_id,
            "device_id": device_id,
            "device_ip": device_ip,
            "vuln_type": vuln_type,
            "severity": severity,
            "service": service,
            "port": port,
            "protocol": str(item.get("protocol") or "").strip().lower(),
            "endpoint": endpoint,
            "status": str(item.get("status") or item.get("verification_status") or "CONFIRMED").strip().upper(),
            "evidence": str(item.get("evidence") or "").strip(),
            "evidence_level": item.get("evidence_level"),
            "evidence_refs": evidence_refs,
            "description": str(item.get("description") or item.get("details") or "").strip(),
            "cve_ids": cve_ids,
        })
    return confirmed


def _extract_attack_paths(intrusion: Mapping[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str], list[dict[str, Any]]]:
    """Extract normalized directed attack paths, ip->device_id map, and edge metadata."""
    ip_to_device_id: dict[str, str] = {}
    for dev in (intrusion.get("compromised_devices") or []):
        if isinstance(dev, Mapping):
            ip = str(dev.get("device_ip") or dev.get("ip") or "").strip()
            did = str(dev.get("device_id") or dev.get("device") or "").strip()
            if ip and did:
                ip_to_device_id[ip] = did

    edges: dict[tuple[str, str], dict[str, Any]] = {}
    explicit_paths: list[list[dict[str, Any]]] = []

    def _record_edge(
        src_ip: str,
        tgt_ip: str,
        *,
        protocol: str = "",
        service: str = "",
        credential: str = "",
        access_method: str = "",
        evidence_ref: str = "",
    ) -> None:
        if not src_ip or not tgt_ip or src_ip == tgt_ip:
            return
        key = (src_ip, tgt_ip)
        existing = edges.get(key)
        if existing is None:
            edges[key] = {
                "source_ip": src_ip,
                "target_ip": tgt_ip,
                "protocol": protocol,
                "service": service or protocol,
                "credential": credential,
                "access_method": access_method,
                "evidence_refs": [evidence_ref] if evidence_ref else [],
            }
        else:
            if not existing["protocol"] and protocol:
                existing["protocol"] = protocol
            if not existing["service"] and (service or protocol):
                existing["service"] = service or protocol
            if not existing["credential"] and credential:
                existing["credential"] = credential
            if not existing["access_method"] and access_method:
                existing["access_method"] = access_method
            if evidence_ref and evidence_ref not in existing["evidence_refs"]:
                existing["evidence_refs"].append(evidence_ref)

    # 1. Transitions list (corroborated edges)
    for tr in (intrusion.get("transitions") or []):
        if not isinstance(tr, Mapping):
            continue
        src_ip = str(tr.get("source_ip") or tr.get("from_ip") or tr.get("src_ip") or "").strip()
        tgt_ip = str(tr.get("target_ip") or tr.get("to_ip") or tr.get("dst_ip") or "").strip()
        if src_ip and tr.get("source_device_id"):
            ip_to_device_id.setdefault(src_ip, str(tr["source_device_id"]).strip())
        if tgt_ip and tr.get("target_device_id"):
            ip_to_device_id.setdefault(tgt_ip, str(tr["target_device_id"]).strip())
        _record_edge(
            src_ip,
            tgt_ip,
            protocol=str(tr.get("protocol") or "").strip().lower(),
            service=str(tr.get("service") or "").strip().lower(),
            credential=str(tr.get("credential") or tr.get("credential_used") or tr.get("username") or "").strip(),
            access_method=str(tr.get("access_method") or "").strip(),
            evidence_ref=str(tr.get("evidence_ref") or "").strip(),
        )

    # 2. Chains / attack_chains list
    raw_chains: list[Any] = []
    for key in ("chains", "attack_chains"):
        val = intrusion.get(key)
        if isinstance(val, list):
            raw_chains.extend(val)

    for chain in raw_chains:
        if not isinstance(chain, Mapping):
            continue
        hops = chain.get("hops")
        if not isinstance(hops, list) or not hops:
            continue
        norm_hops: list[dict[str, Any]] = []
        for hop in hops:
            if not isinstance(hop, Mapping):
                continue
            ip = str(hop.get("device_ip") or hop.get("ip") or "").strip()
            if not ip:
                continue
            did = str(hop.get("device_id") or hop.get("device") or ip_to_device_id.get(ip) or ip).strip()
            ip_to_device_id.setdefault(ip, did)
            norm_hops.append({
                "device_ip": ip,
                "device_id": did,
                "service": str(hop.get("service") or "").strip().lower(),
                "access_method": str(hop.get("access_method") or "").strip(),
                "credential": str(hop.get("credential") or hop.get("credential_used") or "").strip(),
                "evidence_ref": str(hop.get("evidence_ref") or "").strip(),
            })
        if len(norm_hops) >= 2:
            explicit_paths.append(norm_hops)
            for a, b in zip(norm_hops, norm_hops[1:]):
                _record_edge(
                    a["device_ip"],
                    b["device_ip"],
                    service=b["service"] or a["service"],
                    credential=b["credential"] or a["credential"],
                    access_method=b["access_method"],
                    evidence_ref=b["evidence_ref"] or a["evidence_ref"],
                )

    # 3. Reconstruct maximal simple paths from the directed edge graph
    adj: dict[str, list[str]] = {}
    in_degree: dict[str, int] = {}
    all_nodes: set[str] = set()
    for src_ip, tgt_ip in sorted(edges.keys()):
        adj.setdefault(src_ip, []).append(tgt_ip)
        in_degree[tgt_ip] = in_degree.get(tgt_ip, 0) + 1
        in_degree.setdefault(src_ip, 0)
        all_nodes.add(src_ip)
        all_nodes.add(tgt_ip)

    roots = sorted(n for n in all_nodes if in_degree.get(n, 0) == 0)
    if not roots and all_nodes:
        roots = sorted(all_nodes)

    maximal_ip_paths: list[list[str]] = []

    def _dfs(node: str, current: list[str], visited: set[str]) -> None:
        if len(maximal_ip_paths) >= 256:
            return
        neighbors = [nxt for nxt in adj.get(node, []) if nxt not in visited]
        if not neighbors:
            if len(current) >= 2:
                maximal_ip_paths.append(list(current))
            return
        for nxt in neighbors:
            if len(maximal_ip_paths) >= 256:
                return
            visited.add(nxt)
            current.append(nxt)
            _dfs(nxt, current, visited)
            current.pop()
            visited.remove(nxt)

    for root in roots:
        _dfs(root, [root], {root})

    # Deduplicate and ensure any explicit path not already a subpath is retained
    seen_tuples: set[tuple[str, ...]] = {tuple(p) for p in maximal_ip_paths}
    for exp in explicit_paths:
        seq = tuple(h["device_ip"] for h in exp)
        if seq in seen_tuples:
            continue
        is_subpath = any(
            any(existing[i:i + len(seq)] == list(seq) for i in range(len(existing) - len(seq) + 1))
            for existing in maximal_ip_paths
        )
        if not is_subpath:
            maximal_ip_paths.append(list(seq))
            seen_tuples.add(seq)

    # Materialize structured paths with edge metadata
    structured_paths: list[dict[str, Any]] = []
    for idx, ip_seq in enumerate(sorted(maximal_ip_paths), start=1):
        path_edges: list[dict[str, Any]] = []
        path_creds: list[str] = []
        for src_ip, tgt_ip in zip(ip_seq, ip_seq[1:]):
            edge_info = edges.get((src_ip, tgt_ip), {"source_ip": src_ip, "target_ip": tgt_ip})
            path_edges.append(dict(edge_info))
            cred = str(edge_info.get("credential") or "").strip()
            if cred and cred not in path_creds:
                path_creds.append(cred)
        structured_paths.append({
            "path_id": f"path-{idx}",
            "nodes": [
                {
                    "hop_index": hop_idx,
                    "device_ip": ip,
                    "device_id": ip_to_device_id.get(ip, ip),
                }
                for hop_idx, ip in enumerate(ip_seq)
            ],
            "node_ips": list(ip_seq),
            "hops_count": max(0, len(ip_seq) - 1),
            "credentials_used": path_creds,
            "edges": path_edges,
        })

    return structured_paths, ip_to_device_id, list(edges.values())


def compute_choke_points(run_dir: Path) -> dict[str, Any]:
    """Compute greedy set-cover remediation choke points and write ``06_choke_points.json``."""
    run_path = Path(run_dir)
    run_meta = _read_json_mapping(run_path / "run_meta.json")
    intrusion = _read_json_mapping(run_path / "05_intrusion.json")
    confirmed_findings = _load_confirmed_findings(run_path)

    attack_paths, ip_to_device_id, edges = _extract_attack_paths(intrusion)

    # Enrich device_id map from confirmed findings
    for finding in confirmed_findings:
        if finding["device_ip"] and finding["device_id"]:
            ip_to_device_id.setdefault(finding["device_ip"], finding["device_id"])

    # Build candidate choke points:
    # 1) Host/service remediation points from confirmed findings (grouped by device_ip + service + port)
    candidates: list[dict[str, Any]] = []
    findings_by_key: dict[tuple[str, str, int | None], list[dict[str, Any]]] = {}
    covered_ips_by_findings: set[str] = set()

    for f in confirmed_findings:
        key = (f["device_ip"], f["service"], f["port"])
        findings_by_key.setdefault(key, []).append(f)
        if f["device_ip"]:
            covered_ips_by_findings.add(f["device_ip"])

    for (ip, service, port), group in sorted(
        findings_by_key.items(),
        key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or 0),
    ):
        top = max(group, key=lambda item: (_SEVERITY_WEIGHT.get(item["severity"], 0), item["vuln_id"]))
        vuln_ids = [item["vuln_id"] for item in group]
        evidence_refs = list(dict.fromkeys(ref for item in group for ref in item["evidence_refs"]))
        compliance = map_compliance_controls(top["vuln_type"], service)

        paths_hit: set[str] = set()
        downstream_hops_by_path: dict[str, int] = {}
        downstream_hosts_by_path: dict[str, set[str]] = {}
        for path in attack_paths:
            node_ips = path["node_ips"]
            if ip and ip in node_ips:
                pos = node_ips.index(ip)
                pid = path["path_id"]
                paths_hit.add(pid)
                downstream_hops_by_path[pid] = len(node_ips) - 1 - pos
                downstream_hosts_by_path[pid] = set(node_ips[pos + 1:])

        label_port = f":{port}" if port is not None else ""
        label_svc = f"/{service}" if service else ""
        candidates.append({
            "choke_point_id": f"host:{ip}{label_port}{label_svc}",
            "kind": "host_service",
            "device_id": ip_to_device_id.get(ip, top["device_id"]),
            "device_ip": ip,
            "service": service or top["protocol"] or "unknown",
            "port": port,
            "vuln_ids": vuln_ids,
            "vuln_type": top["vuln_type"],
            "severity": top["severity"],
            "evidence_refs": evidence_refs,
            "iec_62443": compliance["iec_62443"],
            "nis2": compliance["nis2"],
            "recommended_action": compliance["recommended_action"],
            "_paths_hit": paths_hit,
            "_downstream_hops_by_path": downstream_hops_by_path,
            "_downstream_hosts_by_path": downstream_hosts_by_path,
        })

    # 2) Intrusion-only pivot hosts that appeared in corroborated paths without a Phase 4 finding
    path_ips: set[str] = {ip for p in attack_paths for ip in p["node_ips"]}
    for ip in sorted(path_ips - covered_ips_by_findings):
        incoming_edges = [e for e in edges if e.get("target_ip") == ip]
        outgoing_edges = [e for e in edges if e.get("source_ip") == ip]
        inferred_service = ""
        evidence_refs: list[str] = []
        for edge in incoming_edges + outgoing_edges:
            if not inferred_service and edge.get("service"):
                inferred_service = str(edge["service"])
            for ref in (edge.get("evidence_refs") or []):
                if ref not in evidence_refs:
                    evidence_refs.append(ref)
        vuln_type = "lateral_movement" if outgoing_edges else "unauthorized_access"
        compliance = map_compliance_controls(vuln_type, inferred_service)

        paths_hit = set()
        downstream_hops_by_path = {}
        downstream_hosts_by_path = {}
        for path in attack_paths:
            node_ips = path["node_ips"]
            if ip in node_ips:
                pos = node_ips.index(ip)
                pid = path["path_id"]
                paths_hit.add(pid)
                downstream_hops_by_path[pid] = len(node_ips) - 1 - pos
                downstream_hosts_by_path[pid] = set(node_ips[pos + 1:])

        candidates.append({
            "choke_point_id": f"host:{ip}/{inferred_service or 'pivot'}",
            "kind": "host_service",
            "device_id": ip_to_device_id.get(ip, ip),
            "device_ip": ip,
            "service": inferred_service or "pivot",
            "port": None,
            "vuln_ids": [],
            "vuln_type": vuln_type,
            "severity": "HIGH" if outgoing_edges else "MEDIUM",
            "evidence_refs": evidence_refs,
            "iec_62443": compliance["iec_62443"],
            "nis2": compliance["nis2"],
            "recommended_action": compliance["recommended_action"],
            "_paths_hit": paths_hit,
            "_downstream_hops_by_path": downstream_hops_by_path,
            "_downstream_hosts_by_path": downstream_hosts_by_path,
        })

    # 3) Shared credential choke points observed across corroborated edges
    cred_to_edges: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        cred = str(edge.get("credential") or "").strip()
        if cred:
            cred_to_edges.setdefault(cred, []).append(edge)

    for cred, cred_edges in sorted(cred_to_edges.items()):
        paths_hit = set()
        downstream_hops_by_path = {}
        downstream_hosts_by_path = {}
        for path in attack_paths:
            node_ips = path["node_ips"]
            for edge_idx, pe in enumerate(path["edges"]):
                if str(pe.get("credential") or "").strip() == cred:
                    pid = path["path_id"]
                    paths_hit.add(pid)
                    downstream_hops_by_path[pid] = len(node_ips) - 1 - edge_idx
                    downstream_hosts_by_path[pid] = set(node_ips[edge_idx + 1:])
                    break
        if not paths_hit:
            continue
        evidence_refs = list(dict.fromkeys(
            ref for e in cred_edges for ref in (e.get("evidence_refs") or [])
        ))
        compliance = map_compliance_controls("credential_reuse")
        candidates.append({
            "choke_point_id": f"credential:{cred}",
            "kind": "credential",
            "device_id": "shared-credential",
            "device_ip": "",
            "service": cred_edges[0].get("service") or "auth",
            "port": None,
            "vuln_ids": [],
            "vuln_type": "credential_reuse",
            "severity": "CRITICAL" if len(paths_hit) > 1 else "HIGH",
            "evidence_refs": evidence_refs,
            "iec_62443": compliance["iec_62443"],
            "nis2": compliance["nis2"],
            "recommended_action": compliance["recommended_action"],
            "_paths_hit": paths_hit,
            "_downstream_hops_by_path": downstream_hops_by_path,
            "_downstream_hosts_by_path": downstream_hosts_by_path,
        })

    # Greedy set-cover ranking over verified attack paths
    uncovered_paths: set[str] = {p["path_id"] for p in attack_paths}
    remaining = list(candidates)
    ranked: list[dict[str, Any]] = []
    min_fixes_for_full_coverage = 0

    while remaining:
        def _score(cand: dict[str, Any]) -> tuple[int, int, int, int, int, str]:
            marginal_paths = cand["_paths_hit"] & uncovered_paths
            marginal_hops = sum(cand["_downstream_hops_by_path"][pid] for pid in marginal_paths)
            total_paths = len(cand["_paths_hit"])
            total_hops = sum(cand["_downstream_hops_by_path"].values())
            sev_w = _SEVERITY_WEIGHT.get(cand["severity"], 0)
            # Maximize all numeric criteria; break final ties deterministically by choke_point_id
            return (
                len(marginal_paths),
                marginal_hops,
                total_paths,
                total_hops,
                sev_w,
                "",
            )

        best = max(
            remaining,
            key=lambda c: (*_score(c)[:-1], tuple(-ord(ch) for ch in c["choke_point_id"])),
        )
        remaining.remove(best)

        marginal_paths = best["_paths_hit"] & uncovered_paths
        if marginal_paths:
            uncovered_paths -= marginal_paths
            if not uncovered_paths and min_fixes_for_full_coverage == 0:
                min_fixes_for_full_coverage = len(ranked) + 1

        all_downstream_hosts = sorted({
            host
            for hosts in best["_downstream_hosts_by_path"].values()
            for host in hosts
        })
        ranked.append({
            "rank": len(ranked) + 1,
            "choke_point_id": best["choke_point_id"],
            "kind": best["kind"],
            "device_id": best["device_id"],
            "device_ip": best["device_ip"],
            "service": best["service"],
            "port": best["port"],
            "vuln_ids": best["vuln_ids"],
            "vuln_type": best["vuln_type"],
            "severity": best["severity"],
            "paths_eliminated": sorted(best["_paths_hit"]),
            "paths_eliminated_count": len(best["_paths_hit"]),
            "marginal_paths_eliminated_count": len(marginal_paths),
            "downstream_hops_eliminated": sum(best["_downstream_hops_by_path"].values()),
            "unique_downstream_hosts": all_downstream_hosts,
            "evidence_refs": best["evidence_refs"],
            "iec_62443": best["iec_62443"],
            "nis2": best["nis2"],
            "recommended_action": best["recommended_action"],
        })

    pipeline_version = str(run_meta.get("pipeline_version") or PIPELINE_VERSION)
    result: dict[str, Any] = {
        "lance_version": LANCE_VERSION,
        "pipeline_version": pipeline_version,
        "run_id": str(run_meta.get("run_id") or run_path.name),
        "summary": {
            "verified_findings_count": len(confirmed_findings),
            "attack_paths_count": len(attack_paths),
            "total_hops_count": sum(p["hops_count"] for p in attack_paths),
            "choke_points_count": len(ranked),
            "min_fixes_for_full_path_coverage": min_fixes_for_full_coverage,
        },
        "attack_paths": attack_paths,
        "choke_points": ranked,
    }

    run_path.mkdir(parents=True, exist_ok=True)
    out_path = run_path / CHOKE_POINTS_FILENAME
    out_path.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return result


def _format_target_uri(device_ip: str, port: int | None, endpoint: str) -> str:
    base = device_ip or "unknown-host"
    if port is not None:
        base = f"{base}:{port}"
    ep = endpoint.strip()
    if not ep:
        return base
    if ep.startswith("http://") or ep.startswith("https://"):
        return ep
    if not ep.startswith("/"):
        ep = f"/{ep}"
    return f"{base}{ep}"


def _rule_id_for_vuln(vuln_type: str) -> str:
    slug = "".join(
        ch if ch.isalnum() or ch in ("_", "-") else "_"
        for ch in (vuln_type or "unknown").strip().lower()
    ).strip("_")
    return f"LANCE/{slug or 'unknown'}"


def export_sarif_report(run_dir: Path) -> Path:
    """Emit a standards-compliant SARIF 2.1.0 report at ``06_remediation.sarif``."""
    run_path = Path(run_dir)
    run_meta = _read_json_mapping(run_path / "run_meta.json")
    confirmed_findings = _load_confirmed_findings(run_path)

    choke_path = run_path / CHOKE_POINTS_FILENAME
    if choke_path.is_file():
        choke_data = _read_json_mapping(choke_path)
    else:
        choke_data = compute_choke_points(run_path)

    rank_by_vuln_id: dict[str, int] = {}
    rank_by_ip: dict[str, int] = {}
    for cp in (choke_data.get("choke_points") or []):
        if not isinstance(cp, Mapping):
            continue
        rank = cp.get("rank")
        if not isinstance(rank, int):
            continue
        for vid in (cp.get("vuln_ids") or []):
            rank_by_vuln_id.setdefault(str(vid), rank)
        ip = str(cp.get("device_ip") or "").strip()
        if ip:
            rank_by_ip.setdefault(ip, rank)

    pipeline_version = str(run_meta.get("pipeline_version") or PIPELINE_VERSION)

    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for finding in confirmed_findings:
        rule_id = _rule_id_for_vuln(finding["vuln_type"])
        compliance = map_compliance_controls(finding["vuln_type"], finding["service"])
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": finding["vuln_type"],
                "shortDescription": {
                    "text": f"LANCE verified finding: {finding['vuln_type']}",
                },
                "help": {
                    "text": compliance["recommended_action"],
                },
                "properties": {
                    "iec_62443": compliance["iec_62443"],
                    "nis2": compliance["nis2"],
                },
            }

        target_uri = _format_target_uri(
            finding["device_ip"],
            finding["port"],
            finding["endpoint"],
        )
        level = _SARIF_LEVEL_BY_SEVERITY.get(finding["severity"], "warning")
        choke_rank = rank_by_vuln_id.get(finding["vuln_id"]) or rank_by_ip.get(finding["device_ip"])
        message_parts = [
            f"[{finding['severity']}] {finding['vuln_type']} on {finding['device_id']} ({target_uri})",
        ]
        if finding["description"]:
            message_parts.append(finding["description"])
        elif finding["evidence"]:
            message_parts.append(finding["evidence"])

        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": " — ".join(message_parts),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": target_uri,
                        },
                    },
                    "logicalLocations": [
                        {
                            "name": finding["device_id"],
                            "fullyQualifiedName": target_uri,
                            "kind": "host",
                        },
                    ],
                },
            ],
            "properties": {
                "vuln_id": finding["vuln_id"],
                "device_id": finding["device_id"],
                "device_ip": finding["device_ip"],
                "service": finding["service"],
                "port": finding["port"],
                "severity": finding["severity"],
                "status": finding["status"],
                "evidence_level": finding["evidence_level"],
                "evidence_refs": finding["evidence_refs"],
                "cve_ids": finding["cve_ids"],
                "iec_62443": compliance["iec_62443"],
                "nis2": compliance["nis2"],
                "choke_point_rank": choke_rank,
            },
        })

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LANCE",
                        "version": pipeline_version,
                        "semanticVersion": LANCE_VERSION,
                        "informationUri": "https://github.com/tanguyvans/NATO-SmartCity-IoT",
                        "rules": list(rules_by_id.values()),
                    },
                },
                "results": sarif_results,
                "properties": {
                    "run_id": str(run_meta.get("run_id") or run_path.name),
                    "scenario": str(run_meta.get("scenario") or ""),
                    "pipeline_version": pipeline_version,
                },
            },
        ],
    }

    run_path.mkdir(parents=True, exist_ok=True)
    out_path = run_path / SARIF_FILENAME
    out_path.write_text(
        json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path
