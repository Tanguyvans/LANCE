"""External non-LLM baseline adapter: Nmap + Nuclei -> LANCE strict-v3 run artifacts.

Normalizes ``nuclei -jsonl`` findings into ``03_vuln_analysis.json``,
``04_exploitation.json``, and ``run_meta.json`` so that Nmap+Nuclei can be
evaluated under the exact same ``strict-v3`` benchmark contract as LANCE
``rules``, ``hybrid``, and ``llm`` policies.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from src.benchmark.metric_contract import PIPELINE_VERSION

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


def _extract_host_port_service(entry: dict[str, Any]) -> tuple[str, int, str, str]:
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
        port = 443 if scheme == "https" else 80 if scheme == "http" else 0
    service = scheme or str(entry.get("type") or "http").lower()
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

        cve_match = re.search(r"\bCVE-\d{4}-\d{4,7}\b", f"{template_id} {name}", re.IGNORECASE)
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
            "evidence": str(entry.get("matcher-name") or entry.get("matched-at") or template_id),
            "source_tool": "nuclei",
            "template_id": template_id,
        }
        if cve_match:
            vuln["cve"] = cve_match.group(0).upper()
        vulns.append(vuln)
    return vulns


def export_nmap_nuclei_run(
    out_dir: Path,
    nuclei_jsonl: str,
    *,
    scenario_id: str | None = None,
    duration_s: float | None = None,
) -> dict[str, Any]:
    """Write normalized LANCE run artifacts for a Nmap+Nuclei baseline run."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    vulns = parse_nuclei_jsonl(nuclei_jsonl)

    tests = [
        {
            "vuln_id": v["id"],
            "device_id": v["device_id"],
            "device_ip": v["device_ip"],
            "type": v["type"],
            "port": v["port"],
            "service": v["service"],
            "status": "CONFIRMED",
            "verified": True,
            "evidence": v["evidence"],
            "evidence_refs": [f"nuclei:{v['template_id']}"],
            "tools_used": ["nmap", "nuclei"],
        }
        for v in vulns
    ]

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
                    "confirmed": len(tests),
                    "inconclusive": 0,
                    "errors": 0,
                },
                "tests": tests,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    meta = {
        "pipeline_version": PIPELINE_VERSION,
        "provider": "none",
        "model": "nmap+nuclei",
        "decision_policy": "external_baseline_nmap_nuclei",
        "scenario_id": scenario_id,
        "total_tokens": 0,
        "duration_s": duration_s,
    }
    (root / "run_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"run_dir": str(root), "findings": len(vulns), "confirmed": len(tests)}
