"""External non-LLM baseline adapter: Nmap + Nuclei -> LANCE strict-v3 run artifacts.

Normalizes ``nuclei -jsonl`` findings into ``03_vuln_analysis.json``,
``04_exploitation.json``, ``tool_calls.jsonl``, and ``run_meta.json`` (with
current ``metric_contract_metadata``) so that Nmap+Nuclei can be evaluated
under the exact same ``strict-v3`` benchmark contract as LANCE ``rules``,
``hybrid``, and ``llm`` policies.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def _infer_vuln_type(template_id: str, name: str, tags: list[str]) -> str:
    blob = f"{template_id} {name} {' '.join(tags)}".casefold()
    if any(k in blob for k in ("default-login", "default-cred", "weak-password")):
        return "default_credentials"
    if any(k in blob for k in ("sqli", "sql-injection")):
        return "sql_injection"
    if any(k in blob for k in ("ssrf", "rce", "cmd-injection", "command-injection")):
        return "code_injection"
    if any(k in blob for k in ("lfi", "path-traversal", "directory-traversal")):
        return "path_traversal"
    if any(k in blob for k in ("unauth", "no-auth", "anonymous")):
        return "no_auth"
    if any(k in blob for k in ("tls", "ssl", "weak-cipher", "cbc")):
        return "weak_cipher"
    if any(k in blob for k in ("header", "csp", "hsts", "x-frame")):
        return "missing_header"
    if any(k in blob for k in ("exposure", "disclosure", "env", "backup", "git-config")):
        return "data_exposure"
    if any(k in blob for k in ("cve-",)):
        return "known_cve"
    return "misconfiguration"


_NON_HTTP_PORT_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    102: "s7comm",
    161: "snmp",
    389: "ldap",
    502: "modbus",
    1883: "mqtt",
    2404: "iec104",
    2575: "hl7",
    3306: "mysql",
    4242: "dicom",
    4840: "opcua",
    5432: "postgresql",
    5683: "coap",
    6379: "redis",
    8883: "mqtts",
    44818: "enip",
    47808: "bacnet",
}


def _extract_host_port_service(entry: dict[str, Any]) -> tuple[str, int | None, str, str]:
    matched = str(entry.get("matched-at") or entry.get("host") or "")
    ip = str(entry.get("ip") or "")
    scheme = ""
    port: int | None = None
    path = ""
    if "://" in matched:
        parsed = urlparse(matched)
        scheme = parsed.scheme.lower()
        if not ip and parsed.hostname:
            ip = parsed.hostname
        port = parsed.port
        path = parsed.path or "/"
    elif ":" in matched:
        host_part, _, port_part = matched.rpartition(":")
        if not ip:
            ip = host_part
        if port_part.isdigit():
            port = int(port_part)
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    raw_type = str(entry.get("type") or "").strip().lower()
    if scheme:
        service = scheme
    elif port in _NON_HTTP_PORT_SERVICES:
        service = _NON_HTTP_PORT_SERVICES[port]
    elif raw_type and raw_type not in {"network", "unknown"}:
        service = raw_type
    else:
        service = ""
    return ip or "unknown", port, service, path


def parse_nuclei_jsonl(jsonl_text: str) -> list[dict[str, Any]]:
    """Parse ``nuclei -jsonl`` output into normalized LANCE vulnerability dicts."""
    vulns: list[dict[str, Any]] = []
    for idx, line in enumerate(jsonl_text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
        template_id = str(entry.get("template-id") or f"nuclei-{idx}")
        name = str(info.get("name") or template_id)
        tags_raw = info.get("tags") or []
        tags = tags_raw if isinstance(tags_raw, list) else [t.strip() for t in str(tags_raw).split(",") if t.strip()]
        severity = _SEVERITY_MAP.get(str(info.get("severity") or "info").lower(), "INFO")
        ip, port, service, endpoint = _extract_host_port_service(entry)

        cves = sorted({m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f"{template_id} {name}", re.IGNORECASE)})
        extracted = entry.get("extracted-results")
        extracted_str = ", ".join(str(x) for x in extracted[:5]) if isinstance(extracted, list) and extracted else ""
        matcher_name = str(entry.get("matcher-name") or "").strip()
        matched_at = str(entry.get("matched-at") or "").strip()
        resp_snippet = str(entry.get("response") or "")[:400].strip()
        ev_parts = [p for p in (matcher_name, matched_at, extracted_str, resp_snippet) if p]
        evidence_text = " | ".join(ev_parts) if ev_parts else template_id
        # Active Nuclei proof: non-INFO template returning extracted results, response body,
        # or non-version/non-banner matcher on an active HTTP/protocol probe.
        is_banner_only_matcher = bool(
            matcher_name and re.search(r"\b(version|banner|detect|tech)\b", matcher_name, re.IGNORECASE)
        ) and not extracted_str and not resp_snippet
        active_nuclei_proof = severity != "INFO" and (
            bool(extracted_str) or bool(resp_snippet) or (bool(matcher_name or matched_at) and not is_banner_only_matcher)
        )
        vuln: dict[str, Any] = {
            "id": f"NUCLEI-{idx:04d}",
            "device_id": f"host-{ip.replace('.', '-')}",
            "device_ip": ip,
            "port": port,
            "service": service,
            "endpoint": endpoint,
            "type": _infer_vuln_type(template_id, name, tags),
            "severity": severity,
            "title": name,
            "details": str(info.get("description") or name),
            "evidence": evidence_text,
            "source_tool": "nuclei",
            "template_id": template_id,
            "cve_ids": cves,
            "active_nuclei_proof": active_nuclei_proof,
        }
        if cves:
            vuln["cve"] = cves[0]
        vulns.append(vuln)
    return vulns


def export_nmap_nuclei_run(
    out_dir: Path,
    nuclei_jsonl: str,
    *,
    extra_vulns: list[dict[str, Any]] | None = None,
    extra_tool_records: list[dict[str, Any]] | None = None,
    scenario_id: int | str | None = None,
    duration_s: float | None = None,
    baseline_tool_versions: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Write strict-v3 compatible LANCE run artifacts for a Nmap+Nuclei baseline run."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    vulns = parse_nuclei_jsonl(nuclei_jsonl)
    if extra_vulns:
        vulns.extend(extra_vulns)

    tests: list[dict[str, Any]] = []
    tool_records: list[dict[str, Any]] = [
        {"execution_origin": "runner", **dict(r)}
        for r in (extra_tool_records or [])
    ]
    for idx, v in enumerate(vulns, start=1):
        source = str(v.get("source_tool") or "nuclei")
        ev_ref = str(v.get("evidence_ref") or f"{source}-{idx:04d}")
        # Version-only / INFO detections stay E1/DETECTED; active Nuclei/NSE matches
        # carrying concrete response evidence (including active CVE PoC templates)
        # are promoted to E2/CONFIRMED so evaluator.py judges them fairly.
        has_active_nuclei = source == "nuclei" and bool(v.get("active_nuclei_proof"))
        is_version_only = (
            v["severity"] == "INFO"
            or v["type"] == "version_leak"
            or (v["type"] == "known_cve" and not has_active_nuclei)
        )
        evidence_level = 1 if is_version_only else 2
        has_active_proof = (not is_version_only) and bool(str(v.get("evidence") or "").strip())
        tests.append({
            "vuln_id": v["id"],
            "device_id": v["device_id"],
            "device_ip": v["device_ip"],
            "type": v["type"],
            "port": v["port"],
            "service": v["service"],
            "cve_ids": v.get("cve_ids", []),
            "status": "CONFIRMED" if has_active_proof else "DETECTED",
            "verified": has_active_proof,
            "evidence_level": evidence_level,
            "evidence": v["evidence"],
            "evidence_refs": [ev_ref],
            "tools_used": [source],
        })
        if not any(r.get("evidence_ref") == ev_ref for r in tool_records):
            res_dict = {
                "ok": True,
                "return_code": 0,
                "matched": v["evidence"],
                "severity": v["severity"],
            }
            args_dict: dict[str, Any] = {
                "ip": v["device_ip"],
                "target": v["device_ip"],
                "port": v["port"],
                "service": v.get("service") or "",
                "template_id": v.get("template_id", source),
            }
            if v.get("endpoint"):
                args_dict["endpoint"] = v["endpoint"]
            tool_records.append({
                "phase": 4,
                "tool": source,
                "vuln_id": v["id"],
                "evidence_ref": ev_ref,
                "execution_origin": "runner",
                "args": args_dict,
                "ok": True,
                "return_code": 0,
                "result": res_dict,
                "output": json.dumps(res_dict, ensure_ascii=False),
            })

    confirmed_count = sum(1 for t in tests if t["status"] == "CONFIRMED")
    inconclusive_count = len(tests) - confirmed_count

    (root / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in tool_records) + ("\n" if tool_records else ""),
        encoding="utf-8",
    )
    (root / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": vulns, "source": "nmap+nuclei"}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (root / "04_exploitation.json").write_text(
        json.dumps(
            {
                "summary": {
                    "total_tested": len(tests),
                    "candidate_count": len(tests),
                    "confirmed": confirmed_count,
                    "inconclusive": inconclusive_count,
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
    meta_path = root / "run_meta.json"
    existing_meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    nuclei_present = bool((baseline_tool_versions or {}).get("nuclei")) or bool(nuclei_jsonl.strip())
    baseline_model = "nmap+nuclei" if nuclei_present else "nmap+nse"
    baseline_policy = "external_baseline_nmap_nuclei" if nuclei_present else "external_baseline_nmap_nse"
    def _norm_sid(val: Any) -> str:
        s = str(val).strip()
        m = re.fullmatch(r"[Ss](\d+)", s)
        return m.group(1) if m else s

    ctrl_sid = existing_meta.get("scenario_id")
    sid_conflict = (
        f"controller={ctrl_sid!r} != adapter={scenario_id!r}"
        if (ctrl_sid is not None and scenario_id is not None and _norm_sid(ctrl_sid) != _norm_sid(scenario_id))
        else None
    )
    existing_meta.update({
        "policy_schema_version": 2,
        "pipeline_version": PIPELINE_VERSION,
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "provider": None,
        "model": baseline_model,
        "decision_policy": baseline_policy,
        "scenario_id": ctrl_sid if ctrl_sid is not None else scenario_id,
        **({"scenario_id_conflict": sid_conflict} if sid_conflict else {}),
        "total_tokens": 0,
        "duration_s": duration_s,
    })
    if baseline_tool_versions:
        existing_meta["baseline_tool_versions"] = baseline_tool_versions
        if baseline_tool_versions.get("pacing_profile"):
            existing_meta["baseline_pacing_profile"] = str(baseline_tool_versions["pacing_profile"])
    meta_path.write_text(json.dumps(existing_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"run_dir": str(root), "findings": len(vulns), "confirmed": confirmed_count}
