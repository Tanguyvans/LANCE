"""Load ordered candidates and archived evidence without writing projections."""
from __future__ import annotations

import json
import ipaddress
import logging
from pathlib import Path
import re
from urllib.parse import urlsplit

from src.agent.finding_identity import finding_identity_key
from src.agent.finding_schema import finding_structure_issue
from src.agent.tools.deliverable import _extract_json
from src.agent.phases.analysis.aggregation_context import AggregationContext, AggregationInputs
from src.agent.phases.analysis.mqtt_grouping import load_authoritative_mqtt_observations

log = logging.getLogger(__name__)


class CandidateRegistry:
    """Keep original candidate values separate from mutable working findings."""
    def __init__(self):
        self.sequence = 0
        self.findings: list[dict] = []
        self.records: list[dict] = []

    def add(self, vulns: list, source_file: str, source_kind: str) -> None:
        for source_index, raw in enumerate(vulns):
            self.sequence += 1
            candidate_id = f"CAND-{self.sequence:04d}"
            record = {
                "candidate_id": candidate_id,
                "source_file": source_file,
                "source_kind": source_kind,
                "source_index": source_index,
                "raw_finding": raw,
                "accepted_for_canonical": False,
                "decision": "pending",
                "decision_reason": "",
                "canonical_finding_id": None,
            }
            self.records.append(record)
            issue = finding_structure_issue(raw)
            if issue:
                record["decision"] = "rejected_malformed"
                record["decision_reason"] = issue
                continue
            working = json.loads(json.dumps(raw, ensure_ascii=False, default=str))
            working["_candidate_id"] = candidate_id
            working["_source_kind"] = source_kind
            self.findings.append(working)


def load_cve_search_evidence(run_dir: Path) -> dict[tuple[str, str], dict]:
    """Index deterministic CVE compatibility results from the raw tool ledger."""
    evidence: dict[tuple[str, str], dict] = {}
    log_path = run_dir / "tool_calls.jsonl"
    if not log_path.exists():
        return evidence
    for line in log_path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if entry.get("tool") != "cve_search":
            continue
        query = str((entry.get("args") or {}).get("query", "")).strip()
        if not query:
            continue
        raw_result = entry.get("result", "")
        try:
            results = json.loads(raw_result) if isinstance(raw_result, str) else raw_result
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(results, list):
            continue
        for item in results:
            if not isinstance(item, dict):
                continue
            metadata = item.get("metadata")
            metadata = metadata if isinstance(metadata, dict) else {}
            cve_id = str(
                item.get("cve_id") or item.get("id")
                or metadata.get("cve_id") or metadata.get("id") or ""
            ).upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                continue
            compatibility = item.get("compatibility")
            compatibility = compatibility if isinstance(compatibility, dict) else {}
            status = str(
                compatibility.get("status")
                or item.get("compatibility_status")
                or metadata.get("compatibility_status")
                or "indeterminate"
            ).casefold()
            reason = str(
                compatibility.get("reason")
                or item.get("compatibility_reason")
                or metadata.get("compatibility_reason")
                or ""
            )
            evidence[(query.casefold(), cve_id)] = {
                "status": status,
                "reason": reason,
                "evidence_ref": entry.get("evidence_ref", ""),
            }
    return evidence


def add_scanner_candidates(
    context: AggregationContext, registry: CandidateRegistry,
    device_id: str, model_vulns: list[dict]
) -> None:
    """Promote scanner candidates according to the existing profile contracts."""
    scan_path = context.run_dir / "03_scans" / f"{device_id}.json"
    if not scan_path.exists():
        return
    try:
        from src.agent.scanner import extract_findings
        scan_data = json.loads(scan_path.read_text(encoding="utf-8"))
        model_device = next(
            (
                {
                    "id": device_id,
                    "ip": item.get("device_ip", ""),
                    "role": item.get("device_role", item.get("role", "")),
                }
                for item in model_vulns
                if isinstance(item, dict)
            ),
            {"id": device_id, "ip": "", "role": ""},
        )
        scanner_device = next(
            (d for d in context.surface_nodes if d.get("id") == device_id),
            model_device,
        )
        findings = extract_findings(
            scan_data, scanner_device, compact=context.compact_local
        )
        if context.compact_local:
            findings = [
                finding for finding in findings
                if finding.get("type") in {"default_credentials", "insecure_update"}
            ]
            source_kind = "scanner_compact"
        else:
            # Promote only high-confidence scanner contracts in full
            # mode. This recovers direct S8 findings when an LLM times
            # out, without promoting speculative banners or port-only
            # observations.
            scanner_role = str(scanner_device.get("role") or "").casefold()
            findings = [
                finding for finding in findings
                if (
                    (
                        finding.get("type") in {
                            "no_auth", "default_credentials", "data_exposure",
                            "code_injection", "insecure_update",
                            "broken_access_control",
                        }
                        or (
                            scanner_role in {
                                "pki_ca_server", "pki_enrollment_server",
                                "pki_mtls_server", "pki_device",
                                "ota_device", "ot_opcua_server",
                            }
                            and finding.get("type") in {"weak_cipher", "misconfiguration"}
                        )
                        or (
                            scanner_role == "ot_bacnet_server"
                            and finding.get("type") == "info_disclosure"
                        )
                        or (
                            scanner_role == "cloud_metadata_server"
                            and finding.get("type") == "privilege_escalation"
                        )
                    )
                    and str(finding.get("exploitation_status") or finding.get("status") or "").casefold() == "confirmed"
                )
                or (
                    str(scanner_device.get("role") or "").casefold().startswith("exploit_")
                    and finding.get("type") in {
                        "broken_access_control", "code_injection",
                        "data_exposure", "privilege_escalation",
                    }
                )
            ]
            source_kind = "scanner_full"
        registry.add(findings, scan_path.name, source_kind)
    except Exception as exc:
        log.warning("Scanner findings unavailable for %s: %s", device_id, exc)


def add_pki_candidates(context: AggregationContext, registry: CandidateRegistry) -> None:
    # A single PKI fingerprint is metadata. Promote a cloned identity only
    # after the same SHA-256 value is observed on two declared devices.
    pki_fingerprints: dict[str, dict[str, dict]] = {}
    for node in context.surface_nodes:
        if not isinstance(node, dict) or str(node.get("role") or "").casefold() != "pki_device":
            continue
        device_id = node.get("id")
        if not isinstance(device_id, str) or not device_id.strip():
            continue
        try:
            device_ip = str(ipaddress.ip_address(node.get("ip")))
        except ValueError:
            continue
        scan_path = context.run_dir / "03_scans" / f"{device_id}.json"
        try:
            scan_data = json.loads(scan_path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(scan_data, dict):
            continue
        entries = [
            entry for values in scan_data.values() if isinstance(values, list)
            for entry in values
        ]
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("tool") != "http_request":
                continue
            kwargs = entry.get("kwargs")
            if not isinstance(kwargs, dict):
                continue
            try:
                url = urlsplit(str(kwargs.get("url") or ""))
                if (
                    url.scheme not in {"http", "https"}
                    or url.path != "/identity/fingerprint"
                    or str(ipaddress.ip_address(url.hostname)) != device_ip
                ):
                    continue
                result = json.loads(str(entry.get("result") or ""))
                if not isinstance(result, dict) or result.get("error"):
                    continue
                status = result.get("status_code")
                if type(status) is not int or not 200 <= status < 300:
                    continue
                # The archive filename alone cannot bind a response to a device.
                # Redirects are disabled by the HTTP tool; reject any other origin.
                final_url = urlsplit(str(result.get("final_url") or url.geturl()))
                if (
                    final_url.scheme != url.scheme
                    or final_url.hostname != url.hostname
                    or final_url.port != url.port
                    or final_url.path != url.path
                    or result.get("redirect_chain")
                ):
                    continue
                payload = json.loads(str(result.get("body") or ""))
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            fingerprint = str(payload.get("public_key_fingerprint") or "").strip().casefold()
            if re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                devices = pki_fingerprints.setdefault(fingerprint, {})
                # Repeated requests, duplicate topology rows and aliases for one
                # IP must not become independent device observations.
                if device_id not in devices and not any(item["ip"] == device_ip for item in devices.values()):
                    obs_port = url.port or (443 if url.scheme == "https" else 80)
                    devices[device_id] = {
                        "id": device_id,
                        "ip": device_ip,
                        "service": url.scheme,
                        "port": obs_port,
                        "endpoint": url.path,
                    }
    for fingerprint, devices in pki_fingerprints.items():
        observations = list(devices.values())
        if len(observations) < 2:
            continue
        ordered = sorted(observations, key=lambda item: (str(item.get("ip") or ""), str(item.get("id") or "")))
        clone = ordered[-1]
        peer_ids = [str(item.get("id") or item.get("ip") or "") for item in ordered]
        registry.add([{
            "device_id": clone["id"],
            "device_ip": clone["ip"],
            "type": "weak_cipher",
            "severity": "CRITICAL",
            "service": str(clone.get("service") or "http"),
            "port": int(clone.get("port") or 8080),
            "protocol": "tcp",
            "endpoint": str(clone.get("endpoint") or "/identity/fingerprint"),
            "details": "Device identity public-key fingerprint is identical across multiple devices; shared key material observed",
            "evidence": f"/identity/fingerprint returned the same SHA-256 value {fingerprint} for {len(observations)} devices ({', '.join(peer_ids)})",
            "status": "confirmed", "exploitation_status": "confirmed",
            "suggested_tools": ["http_request"],
        }], "03_scans/cross_device_pki.json", "scanner_full")


def load_observed_udp_ports(run_dir: Path) -> dict[str, set[int]]:
    """Collect corroborated live UDP ports observed via ``udp_send`` in Phase 2/3 artifacts.

    Phase 2 Nmap primarily scans TCP; when Phase 3 discovers an active UDP
    service via ``udp_send`` and receives a genuine non-empty response payload,
    admitting that verified ``(ip, port)`` prevents normalization from falsely
    purging live UDP findings while keeping normalization pure (zero filesystem I/O).
    """
    observed: dict[str, set[int]] = {}

    def _has_live_udp_reply(raw_result: object) -> bool:
        if isinstance(raw_result, dict):
            parsed = raw_result
        elif isinstance(raw_result, str) and raw_result.strip():
            try:
                parsed = json.loads(raw_result)
            except (ValueError, TypeError):
                lower = raw_result.casefold()
                if any(tok in lower for tok in ("timed out", "timeout", "unreachable", "error", "refused", "no response")):
                    return False
                return bool(raw_result.strip())
        else:
            return False
        if not isinstance(parsed, dict):
            return False
        if parsed.get("firewall_decision") == "denied" or parsed.get("ok") is False:
            return False
        for key in (
            "received_ascii",
            "received_hex",
            "response",
            "response_hex",
            "hex_response",
            "reply",
            "stdout",
            "data",
            "body",
        ):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                low = val.casefold()
                if not any(tok in low for tok in ("timed out", "timeout", "no response", "connection refused")):
                    return True
        for count_key in ("received_bytes", "bytes_received"):
            raw_count = parsed.get(count_key)
            if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0:
                return True
        return False

    def _register(ip_val: object, port_val: object, raw_result: object) -> None:
        ip = str(ip_val or "").strip()
        if not ip:
            return
        try:
            port = int(port_val) if port_val not in (None, "") and not isinstance(port_val, bool) else 0
        except (TypeError, ValueError):
            port = 0
        if port <= 0 or port > 65535:
            return
        if _has_live_udp_reply(raw_result):
            observed.setdefault(ip, set()).add(port)

    scans_dir = run_dir / "03_scans"
    if scans_dir.is_dir():
        for scan_file in sorted(scans_dir.glob("*.json")):
            try:
                scan_doc = json.loads(scan_file.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if not isinstance(scan_doc, dict):
                continue
            dev_ip = str(scan_doc.get("device_ip") or scan_doc.get("ip") or "").strip()
            scan_res = scan_doc.get("scan_results") if isinstance(scan_doc.get("scan_results"), dict) else scan_doc
            if not isinstance(scan_res, dict):
                continue
            for entries in scan_res.values():
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, dict) or entry.get("tool") != "udp_send":
                        continue
                    kw = entry.get("kwargs") or entry.get("args") or {}
                    if isinstance(kw, dict):
                        _register(kw.get("host") or kw.get("ip") or dev_ip, kw.get("port"), entry.get("result"))

    ledger_path = run_dir / "tool_calls.jsonl"
    if ledger_path.is_file():
        try:
            ledger_lines = ledger_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            ledger_lines = []
        for line in ledger_lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(entry, dict) or entry.get("tool") != "udp_send":
                continue
            kw = entry.get("args") or {}
            if isinstance(kw, dict):
                _register(kw.get("host") or kw.get("ip"), kw.get("port"), entry.get("result") or entry.get("output"))

    return observed


def load_previous_ids(run_dir: Path) -> dict[tuple, str]:
    previous_ids: dict[tuple, str] = {}
    previous_path = run_dir / "03_vuln_analysis.json"
    try:
        previous = json.loads(previous_path.read_text(encoding="utf-8"))
        for previous_finding in previous.get("vulnerabilities", []):
            previous_id = str(previous_finding.get("id") or "")
            if re.fullmatch(r"VULN-\d+", previous_id):
                previous_ids[finding_identity_key(previous_finding)] = previous_id
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return previous_ids


def load_inputs(context: AggregationContext) -> AggregationInputs:
    registry = CandidateRegistry()
    for f in sorted(context.run_dir.glob("03_device_*.json")):
        device_id = f.stem.replace("03_device_", "")
        try:
            content = _extract_json(f.read_text(encoding="utf-8"))
            data = json.loads(content)
            if isinstance(data, dict):
                vulns = data.get("vulnerabilities", [])
            elif isinstance(data, list):
                vulns = data
            else:
                vulns = []
            model_vulns = vulns if isinstance(vulns, list) else []
            registry.add(model_vulns, f.name, "rules" if context.decision_policy == "rules" else "model")
            add_scanner_candidates(context, registry, device_id, model_vulns)
        except Exception as exc:
            log.warning(
                "Failed to parse %s — falling back to scanner findings: %s",
                f.name, exc,
            )
            add_scanner_candidates(context, registry, device_id, [])

    add_pki_candidates(context, registry)
    return AggregationInputs(
        registry.findings, registry.records,
        load_cve_search_evidence(context.run_dir),
        load_authoritative_mqtt_observations(context.run_dir),
        load_previous_ids(context.run_dir),
        observed_udp_ports=load_observed_udp_ports(context.run_dir),
    )
