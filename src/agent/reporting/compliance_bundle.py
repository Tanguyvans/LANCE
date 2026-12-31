"""Proof-Carrying Compliance exporter (NIST OSCAL 1.1.2 + OpenVEX v0.2.0 + EU CRA Annexe I).

Deterministically links confirmed findings (04_exploitation.json) to exact SHA-256
digests of runner ledger lines (tool_calls.jsonl), OOB safety attestations
(target_health.json / oob_watchdog.json), and signed RoE metadata (roe_signed.json).
Zero LLM tokens consumed; 100% verifiable offline via scripts/verify_compliance_bundle.py.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

log = logging.getLogger(__name__)

from src.agent.report_evidence import phase4_evidence_level
from src.agent.reporting.choke_points import map_compliance_controls
from src.benchmark.metric_contract import LANCE_VERSION

OSCAL_FILENAME = "06_oscal_assessment_results.json"
VEX_FILENAME = "06_vex.json"
COMPLIANCE_MANIFEST_FILENAME = "06_compliance_manifest.json"
COVERAGE_SCOPE = "technical_network_observable_only"
EVIDENCE_VERIFICATION_SCOPE = "cryptographic_integrity_and_runner_linkage_only"

_CRA_ANNEX_I_MAP: dict[str, list[str]] = {
    "default_credentials": ["EU CRA Annex I Part I (2)(b) (No default exploitable credentials)"],
    "weak_credentials": ["EU CRA Annex I Part I (2)(d) (Protection from unauthorised access)"],
    "no_auth": ["EU CRA Annex I Part I (2)(d) (Authentication and access control mechanisms)"],
    "auth_bypass": ["EU CRA Annex I Part I (2)(d) (Authentication and access control mechanisms)"],
    "broken_access_control": ["EU CRA Annex I Part I (2)(d) (Least privilege and access control)"],
    "privilege_escalation": ["EU CRA Annex I Part I (2)(d) (Least privilege and access control)"],
    "cleartext_auth": ["EU CRA Annex I Part I (2)(e) (Confidentiality of stored/transmitted data)"],
    "weak_cipher": ["EU CRA Annex I Part I (2)(e) (State-of-the-art encryption)"],
    "insecure_protocol": ["EU CRA Annex I Part I (2)(e) (Protect data in transit)"],
    "known_cve": ["EU CRA Annex I Part I (1) (Delivered without known exploitable vulnerabilities)"],
    "insecure_update": ["EU CRA Annex I Part I (2)(c) (Secure-by-default automatic security updates)"],
    "command_injection": ["EU CRA Annex I Part I (2)(j) (Limit attack surfaces and input validation)"],
    "code_injection": ["EU CRA Annex I Part I (2)(j) (Limit attack surfaces and input validation)"],
    "sql_injection": ["EU CRA Annex I Part I (2)(j) (Limit attack surfaces and input validation)"],
    "ssrf": ["EU CRA Annex I Part I (2)(j) (Limit attack surfaces and external interfaces)"],
    "data_exposure": ["EU CRA Annex I Part I (2)(e) (Confidentiality of sensitive data)"],
    "misconfiguration": ["EU CRA Annex I Part I (2)(b) (Secure-by-default configuration)"],
    "missing_header": ["EU CRA Annex I Part I (2)(b) (Secure-by-default HTTP hardening)"],
    "info_disclosure": ["EU CRA Annex I Part I (2)(e) (Minimise unintended information exposure)"],
    "terrapin": ["EU CRA Annex I Part I (2)(e) (Protect SSH transport integrity against prefix truncation)"],
    "version_leak": ["EU CRA Annex I Part I (2)(j) (Minimise attack surface disclosure)"],
    "directory_listing": ["EU CRA Annex I Part I (2)(b) (Disable unintended directory indexing)"],
    "network_exposure": ["EU CRA Annex I Part I (2)(j) (Limit exposed network interfaces)"],
}

_CONFIRMED_STATUSES = frozenset({"CONFIRMED", "VERIFIED", "EXPLOITED", "COMPROMISED"})
_REFUTED_STATUSES = frozenset({"REFUTED", "NOT_VULNERABLE", "FALSE_POSITIVE"})


def map_cra_controls(vuln_type: str, service: str = "") -> list[str]:
    """Return EU Cyber Resilience Act (CRA) Annex I essential requirements for a vuln_type."""
    key = str(vuln_type or "").strip().lower()
    if key in _CRA_ANNEX_I_MAP:
        return list(_CRA_ANNEX_I_MAP[key])
    if any(tok in str(service or "").lower() for tok in ("dicom", "hl7", "mllp", "fhir", "orthanc")):
        return [
            "EU CRA Annex I Part I (2)(d) (Clinical interface access control)",
            "IEC 80001-1 / FDA 524B (Medical device network security)",
        ]
    return ["EU CRA Annex I Part I (2)(j) (Minimise attack surfaces)"]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _is_valid_runner_evidence_record(rec: Mapping[str, Any]) -> bool:
    """Return True only for runner-executed records that were not firewall-denied or errored."""
    if str(rec.get("execution_origin") or "").strip().lower() != "runner":
        return False
    res = rec.get("result") if rec.get("result") is not None else rec.get("output")
    if isinstance(res, Mapping):
        if res.get("firewall_decision") == "denied" or res.get("ok") is False or res.get("exception_type"):
            return False
    elif isinstance(res, str):
        stripped = res.lstrip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict) and (
                    parsed.get("firewall_decision") == "denied"
                    or parsed.get("ok") is False
                    or parsed.get("exception_type")
                ):
                    return False
            except ValueError:
                pass
    return True


def _scan_tool_ledger(path: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Index valid runner ``tool_calls.jsonl`` lines by unique ``evidence_ref`` (fail-closed).

    Any ``evidence_ref``/``call_id`` appearing more than once anywhere in the ledger
    is treated as ambiguous and discarded from the index, matching
    ``research_metrics._index_unique_tool_records`` and ``traceability.ReportTraceIndex``.
    """
    index: dict[str, dict[str, Any]] = {}
    ref_counts: Counter[str] = Counter()
    if not path.is_file():
        return index, []
    try:
        with path.open("rb") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    rec = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    continue
                if not isinstance(rec, dict):
                    continue
                ref = str(rec.get("evidence_ref") or rec.get("call_id") or "").strip()
                if not ref:
                    continue
                ref_counts[ref] += 1
                if not _is_valid_runner_evidence_record(rec):
                    continue
                if ref_counts[ref] == 1:
                    index[ref] = {
                        "line": line_no,
                        "sha256": hashlib.sha256(stripped).hexdigest(),
                        "tool": rec.get("tool"),
                        "phase": rec.get("phase"),
                        "execution_origin": rec.get("execution_origin"),
                    }
    except OSError:
        return {}, []
    duplicate_refs = sorted(ref for ref, cnt in ref_counts.items() if cnt > 1)
    for dup in duplicate_refs:
        index.pop(dup, None)
    return index, duplicate_refs


def _index_tool_ledger(path: Path) -> dict[str, dict[str, Any]]:
    """Index valid runner ``tool_calls.jsonl`` lines by unique ``evidence_ref`` with exact SHA-256."""
    index, _ = _scan_tool_ledger(path)
    return index


def _resolve_netmon_public_key(
    root: Path,
    explicit_pub_pem: bytes | str | None = None,
    file_pub_pem: bytes | str | None = None,
    *,
    capture_source: str | None = None,
) -> bytes | None:
    """Resolve Ed25519 public key PEM bytes with strict external-first trust precedence.

    Maintains separate trust domains for daemon vs client receipts:
      1. ``explicit_pub_pem`` passed by the caller / verifier.
      2. External environment trust root (``LANCE_NETMON_PUBLIC_KEY`` / ``LANCE_NETMON_PUBLIC_KEY_FILE``).
      3. For ``daemon_wire_proxy``: ``netmon_daemon_pubkey.pem`` (fallback ``netmon_pubkey.pem``).
         For client/other sources: ``netmon_pubkey.pem``.
      4. JSON-embedded ``file_pub_pem`` (lowest priority fallback, never used for ``daemon_wire_proxy``).
    """
    candidate: bytes | str | None = explicit_pub_pem
    if not candidate:
        env_key = (os.environ.get("LANCE_NETMON_PUBLIC_KEY") or "").strip().replace("\\n", "\n")
        if env_key:
            candidate = env_key
        else:
            env_file = (os.environ.get("LANCE_NETMON_PUBLIC_KEY_FILE") or "").strip()
            if env_file:
                # Fail-closed: an explicitly configured external trust-root file
                # must never silently fall back to local run-dir or JSON keys.
                try:
                    raw = Path(env_file).read_bytes()
                except OSError:
                    return None
                return bytes(raw) if raw.strip() else None
    if not candidate and capture_source == "daemon_wire_proxy":
        daemon_key_file = root / "netmon_daemon_pubkey.pem"
        if daemon_key_file.is_file():
            try:
                candidate = daemon_key_file.read_bytes()
            except OSError:
                candidate = None
    if not candidate:
        pubkey_file = root / "netmon_pubkey.pem"
        if pubkey_file.is_file():
            try:
                candidate = pubkey_file.read_bytes()
            except OSError:
                candidate = None
    if not candidate and capture_source != "daemon_wire_proxy":
        candidate = file_pub_pem
    if not candidate:
        return None
    return candidate.encode("utf-8") if isinstance(candidate, str) else bytes(candidate)


def _resolve_attestation_pcap_path(root: Path, entry: Mapping[str, Any], receipt: Mapping[str, Any]) -> Path | None:
    """Locate the PCAPNG file referenced by an attestation entry strictly inside ``root``."""
    root_resolved = root.resolve()
    explicit_path = entry.get("pcap_path")
    if explicit_path:
        p = Path(str(explicit_path))
        candidate = p.resolve() if p.is_absolute() else (root / p).resolve()
        if candidate.is_relative_to(root_resolved) and candidate.is_file():
            return candidate
        return None

    pcap_file = str(receipt.get("pcap_file") or "").strip()
    if not pcap_file or "/" in pcap_file or "\\" in pcap_file or ".." in pcap_file:
        return None
    for subdir in ("", "netmon_pcaps", "pcaps", "netmon_attestations"):
        candidate = (root / subdir / pcap_file).resolve() if subdir else (root / pcap_file).resolve()
        if candidate.is_relative_to(root_resolved) and candidate.is_file():
            return candidate
    return None


def verify_netmon_attestations(
    run_dir: Path,
    netmon_attestations: Sequence[Mapping[str, Any]] | None = None,
    *,
    public_key_pem: bytes | str | None = None,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Verify optional wire-anchored PCAP attestations and return a manifest summary."""
    root = Path(run_dir)
    entries: list[Mapping[str, Any]] = []
    malformed_results: list[dict[str, Any]] = []
    file_pub_pem: bytes | str | None = None
    effective_run_id: str | None = str(expected_run_id).strip() if expected_run_id else None
    doc_run_id: str | None = None

    if netmon_attestations is not None:
        for e in netmon_attestations:
            if isinstance(e, Mapping):
                entries.append(e)
            else:
                malformed_results.append({
                    "evidence_ref": None,
                    "pcap_file": None,
                    "ok": False,
                    "reason": "invalid_attestation_entry",
                })
    else:
        att_file = root / "netmon_attestations.json"
        if att_file.is_file():
            try:
                loaded = json.loads(att_file.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    for e in loaded:
                        if isinstance(e, Mapping):
                            entries.append(e)
                        else:
                            malformed_results.append({
                                "evidence_ref": None,
                                "pcap_file": None,
                                "ok": False,
                                "reason": "invalid_attestation_entry",
                            })
                elif isinstance(loaded, dict):
                    if isinstance(loaded.get("run_id"), str) and loaded["run_id"].strip():
                        doc_run_id = loaded["run_id"].strip()
                    if "attestations" not in loaded or not isinstance(loaded.get("attestations"), list):
                        malformed_results.append({
                            "evidence_ref": None,
                            "pcap_file": None,
                            "ok": False,
                            "reason": "invalid_netmon_attestations_schema",
                        })
                    else:
                        for e in loaded["attestations"]:
                            if isinstance(e, Mapping):
                                entries.append(e)
                            else:
                                malformed_results.append({
                                    "evidence_ref": None,
                                    "pcap_file": None,
                                    "ok": False,
                                    "reason": "invalid_attestation_entry",
                                })
                    file_pub_pem = loaded.get("public_key_pem")
                else:
                    malformed_results.append({
                        "evidence_ref": None,
                        "pcap_file": None,
                        "ok": False,
                        "reason": "invalid_netmon_attestations_schema",
                    })
            except (OSError, ValueError):
                return {
                    "total": 1,
                    "verified": 0,
                    "wire_verified": 0,
                    "daemon_wire_verified": 0,
                    "daemon_wire_covered": 0,
                    "empty_daemon_receipts": 0,
                    "client_wire_verified": 0,
                    "synthetic_receipts": 0,
                    "unknown_source_receipts": 0,
                    "run_id_independently_bound": bool(effective_run_id),
                    "failed": 1,
                    "results": [
                        {
                            "evidence_ref": None,
                            "pcap_file": None,
                            "ok": False,
                            "reason": "invalid_netmon_attestations_json",
                        }
                    ],
                }

    # Independent run_id precedence (fail-closed): NEVER let the untrusted attestation
    # document establish its own authoritative run identity. Authoritative run_id comes
    # strictly from explicit expected_run_id or independent run_meta.json["run_id"].
    if not effective_run_id:
        meta_path = root / "run_meta.json"
        if meta_path.is_file():
            try:
                meta_doc = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(meta_doc, Mapping) and isinstance(meta_doc.get("run_id"), str) and meta_doc["run_id"].strip():
                    effective_run_id = meta_doc["run_id"].strip()
            except (OSError, ValueError):
                pass
    run_id_independently_bound = bool(effective_run_id)
    if effective_run_id and doc_run_id and doc_run_id != effective_run_id:
        malformed_results.append({
            "evidence_ref": None,
            "pcap_file": None,
            "ok": False,
            "reason": "run_id_mismatch",
        })

    if not entries and not malformed_results:
        return {"total": 0, "verified": 0, "failed": 0}
    if not entries and malformed_results:
        return {
            "total": len(malformed_results),
            "verified": 0,
            "wire_verified": 0,
            "daemon_wire_verified": 0,
            "daemon_wire_covered": 0,
            "empty_daemon_receipts": 0,
            "client_wire_verified": 0,
            "synthetic_receipts": 0,
            "unknown_source_receipts": 0,
            "run_id_independently_bound": run_id_independently_bound,
            "failed": len(malformed_results),
            "results": malformed_results,
        }

    from src.netmon.pcap_attestation import verify_pcap_attestation

    has_daemon_entries = any(
        isinstance((e.get("attestation") if isinstance(e.get("attestation"), Mapping) else e).get("receipt"), Mapping)
        and str(((e.get("attestation") if isinstance(e.get("attestation"), Mapping) else e).get("receipt") or {}).get("capture_source") or "").strip() == "daemon_wire_proxy"
        for e in entries
    )
    # In mixed daemon+client bundles, an external daemon trust root (public_key_pem /
    # LANCE_NETMON_PUBLIC_KEY_FILE) verifies daemon receipts without clobbering client
    # receipts signed by the run's ephemeral netmon_pubkey.pem.
    client_explicit_pub = None if (has_daemon_entries and (root / "netmon_pubkey.pem").is_file()) else public_key_pem
    default_client_pub = (
        (root / "netmon_pubkey.pem").read_bytes()
        if (has_daemon_entries and (root / "netmon_pubkey.pem").is_file())
        else _resolve_netmon_public_key(root, client_explicit_pub, file_pub_pem, capture_source="wire_proxy")
    )
    default_daemon_pub = _resolve_netmon_public_key(root, public_key_pem, None, capture_source="daemon_wire_proxy")
    external_trust_root_configured = (
        public_key_pem is not None
        or bool((os.environ.get("LANCE_NETMON_PUBLIC_KEY") or "").strip())
        or bool((os.environ.get("LANCE_NETMON_PUBLIC_KEY_FILE") or "").strip())
    )
    verified = 0
    wire_verified = 0
    daemon_wire_verified = 0
    daemon_wire_covered = 0
    empty_daemon_receipts = 0
    client_wire_verified = 0
    synthetic_receipts = 0
    unknown_source_receipts = 0
    failed = len(malformed_results)
    results: list[dict[str, Any]] = list(malformed_results)

    for entry in entries:
        att = entry.get("attestation") if isinstance(entry.get("attestation"), Mapping) else entry
        receipt = att.get("receipt") if isinstance(att.get("receipt"), Mapping) else {}
        evidence_ref = receipt.get("evidence_ref")
        pcap_file = receipt.get("pcap_file")
        raw_source = receipt.get("capture_source")
        capture_source = str(raw_source).strip() if isinstance(raw_source, str) and raw_source.strip() else "unknown"

        # Trust root precedence (fail-closed) with separate client vs daemon trust domains:
        # an explicit caller/env/run trusted public key ALWAYS overrides any embedded
        # entry['public_key_pem']; daemon receipts NEVER fall back to an embedded key.
        entry_pub = entry.get("public_key_pem")
        preferred_pub = default_daemon_pub if capture_source == "daemon_wire_proxy" else default_client_pub
        if preferred_pub is not None:
            pub_bytes = preferred_pub
        elif external_trust_root_configured or capture_source == "daemon_wire_proxy":
            pub_bytes = None
        elif entry_pub:
            pub_bytes = entry_pub.encode("utf-8") if isinstance(entry_pub, str) else bytes(entry_pub)
        else:
            pub_bytes = None
        if not pub_bytes:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file,
                "ok": False,
                "reason": "missing_netmon_public_key",
            })
            continue

        # Cross-run replay protection (Astra Round-6/8 P0): bind every attestation receipt
        # to the independently established run_id (and also reject internal mismatch against
        # any document-level run_id when no independent run_id was supplied).
        receipt_run_id = str(receipt.get("run_id") or "").strip()
        target_run_id = effective_run_id or doc_run_id
        if target_run_id and receipt_run_id != target_run_id:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file,
                "capture_source": capture_source,
                "ok": False,
                "reason": "run_id_mismatch",
            })
            continue

        pcap_path = _resolve_attestation_pcap_path(root, entry, receipt)
        if pcap_path is None:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file,
                "ok": False,
                "reason": "pcap_file_missing",
            })
            continue

        canary = entry.get("required_canary")
        if isinstance(canary, str):
            canary_bytes: bytes | None = canary.encode("utf-8")
        elif isinstance(canary, (bytes, bytearray)):
            canary_bytes = bytes(canary)
        else:
            canary_bytes = None

        try:
            ok, reason = verify_pcap_attestation(
                dict(att),
                pcap_path,
                pub_bytes,
                required_canary=canary_bytes,
            )
        except OSError:
            ok, reason = False, "pcap_read_error"

        raw_pkt = receipt.get("packet_count", 0)
        raw_den = receipt.get("denied_count", 0)
        counters_valid = (
            not isinstance(raw_pkt, bool)
            and not isinstance(raw_den, bool)
            and isinstance(raw_pkt, int)
            and isinstance(raw_den, int)
            and raw_pkt >= 0
            and raw_den >= 0
        )
        if ok and not counters_valid:
            ok, reason = False, "invalid_receipt_counters"
        packet_count = raw_pkt if counters_valid else 0
        denied_count = raw_den if counters_valid else 0
        has_observed_traffic = counters_valid and ((packet_count > 0) or (denied_count > 0))

        if ok:
            verified += 1
            if capture_source == "daemon_wire_proxy":
                wire_verified += 1
                daemon_wire_verified += 1
                if has_observed_traffic:
                    daemon_wire_covered += 1
                else:
                    empty_daemon_receipts += 1
            elif capture_source == "wire_proxy":
                wire_verified += 1
                client_wire_verified += 1
            elif capture_source == "synthetic_client_receipt":
                synthetic_receipts += 1
            else:
                unknown_source_receipts += 1
        else:
            failed += 1
        results.append({
            "evidence_ref": evidence_ref,
            "pcap_file": pcap_file or pcap_path.name,
            "capture_source": capture_source,
            "packet_count": packet_count,
            "denied_count": denied_count,
            "has_observed_traffic": has_observed_traffic,
            "ok": ok,
            "reason": reason,
        })

    return {
        "total": len(entries) + len(malformed_results),
        "verified": verified,
        "wire_verified": wire_verified,
        "daemon_wire_verified": daemon_wire_verified,
        "daemon_wire_covered": daemon_wire_covered,
        "empty_daemon_receipts": empty_daemon_receipts,
        "client_wire_verified": client_wire_verified,
        "synthetic_receipts": synthetic_receipts,
        "unknown_source_receipts": unknown_source_receipts,
        "run_id_independently_bound": run_id_independently_bound,
        "failed": failed,
        "results": results,
    }


def export_compliance_bundle(
    run_dir: Path,
    *,
    netmon_attestations: Sequence[Mapping[str, Any]] | None = None,
    netmon_public_key_pem: bytes | str | None = None,
) -> dict[str, Path]:
    """Generate OSCAL Assessment Results, OpenVEX, and SHA-256 compliance manifest."""
    root = Path(run_dir)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    run_meta = _load_json(root / "run_meta.json")
    exploit = _load_json(root / "04_exploitation.json")
    target_health = _load_json(root / "target_health.json")
    oob_watchdog = _load_json(root / "oob_watchdog.json")
    ledger_index, duplicate_ledger_refs = _scan_tool_ledger(root / "tool_calls.jsonl")
    duplicate_ref_set = set(duplicate_ledger_refs)

    tests = exploit.get("tests") if isinstance(exploit.get("tests"), list) else (
        exploit.get("findings") if isinstance(exploit.get("findings"), list) else []
    )

    observations: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    vex_statements: list[dict[str, Any]] = []
    seen_cves: set[tuple[str, str]] = set()
    admitted_confirmed_count = 0
    dropped_unbacked_findings: list[dict[str, Any]] = []

    for idx, item in enumerate(tests, start=1):
        if not isinstance(item, Mapping):
            continue
        status = str(item.get("status") or item.get("verification_status") or "").strip().upper()
        vuln_id = str(item.get("vuln_id") or item.get("id") or f"VULN-{idx:03d}")
        vtype = str(item.get("vuln_type") or item.get("type") or "misconfiguration")
        ip = str(item.get("device_ip") or item.get("ip") or "unknown")
        service = str(item.get("service") or "")
        port = item.get("port")
        severity = str(item.get("severity") or "MEDIUM").upper()
        refs = [str(r).strip() for r in (item.get("evidence_refs") or []) if str(r).strip()]

        linked_proofs = [
            {
                "evidence_ref": ref,
                "ledger_line": ledger_index[ref]["line"],
                "ledger_line_sha256": ledger_index[ref]["sha256"],
                "tool": ledger_index[ref]["tool"],
            }
            for ref in refs
            if ref in ledger_index
        ]

        # OpenVEX not_affected statements for explicitly refuted CVEs backed by runner proof
        if status in _REFUTED_STATUSES and linked_proofs:
            for cve in item.get("cve_ids") or []:
                cve_id = str(cve).strip().upper()
                if not cve_id or (cve_id, ip) in seen_cves:
                    continue
                seen_cves.add((cve_id, ip))
                vex_statements.append({
                    "vulnerability": {"name": cve_id},
                    "products": [{"@id": f"pkg:generic/{service or 'iot-service'}@{ip}:{port or 0}"}],
                    "status": "not_affected",
                    "justification": "vulnerable_code_cannot_be_controlled_by_adversary",
                    "impact_statement": f"Refuted during active verification ({vtype}) backed by {len(linked_proofs)} runner proof(s).",
                    "lance_evidence_proofs": linked_proofs,
                })
            continue

        if status not in _CONFIRMED_STATUSES:
            continue

        has_explicit_level = ("evidence_level" in item) and (item.get("evidence_level") is not None)
        if has_explicit_level and phase4_evidence_level(dict(item)) < 2:
            admitted_confirmed_count += 1
            dropped_unbacked_findings.append({
                "vuln_id": vuln_id,
                "reason": "below_evidence_level_2",
            })
            continue

        proof_gate = item.get("proof_gate")
        if isinstance(proof_gate, Mapping) and proof_gate.get("passed") is False:
            admitted_confirmed_count += 1
            dropped_unbacked_findings.append({
                "vuln_id": vuln_id,
                "reason": "proof_gate_failed",
            })
            continue

        admitted_confirmed_count += 1
        if not linked_proofs:
            if any(ref in duplicate_ref_set for ref in refs):
                reason = "duplicate_evidence_ref"
            elif not refs:
                reason = "missing_evidence_refs"
            else:
                reason = "no_valid_runner_proof"
            dropped_unbacked_findings.append({
                "vuln_id": vuln_id,
                "reason": reason,
            })
            continue

        controls = map_compliance_controls(vtype, service)
        cra_controls = map_cra_controls(vtype, service)

        obs_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"lance:{root.name}:obs:{vuln_id}:{idx}"))
        find_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"lance:{root.name}:finding:{vuln_id}:{idx}"))

        observations.append({
            "uuid": obs_uuid,
            "title": f"{vtype} verified on {ip}:{port or ''} ({service or 'service'})",
            "description": str(item.get("evidence") or item.get("description") or vtype),
            "methods": ["TEST"],
            "types": ["finding"],
            "collected": now_iso,
            "props": [
                {"name": "coverage_scope", "value": COVERAGE_SCOPE},
                {"name": "device_ip", "value": ip},
                {"name": "service", "value": service},
                {"name": "severity", "value": severity},
                {"name": "evidence_refs_count", "value": str(len(linked_proofs))},
            ],
            "relevant-evidence": [
                {
                    "description": f"Runner tool_calls.jsonl line {p['ledger_line']} ({p['tool']})",
                    "props": [
                        {"name": "evidence_ref", "value": p["evidence_ref"]},
                        {"name": "sha256", "value": p["ledger_line_sha256"]},
                    ],
                }
                for p in linked_proofs
            ],
        })

        findings.append({
            "uuid": find_uuid,
            "title": f"[{severity}] {vtype} on {ip}",
            "description": str(controls.get("recommended_action") or f"Remediate {vtype} on {ip}"),
            "target": {
                "type": "objective-id",
                "target-id": vuln_id,
                "status": {"state": "not-satisfied"},
            },
            "related-observations": [{"observation-uuid": obs_uuid}],
            "props": [
                {"name": "coverage_scope", "value": COVERAGE_SCOPE},
                {"name": "iec_62443", "value": "; ".join(controls.get("iec_62443") or [])},
                {"name": "nis2", "value": "; ".join(controls.get("nis2") or [])},
                {"name": "eu_cra_annex_i", "value": "; ".join(cra_controls)},
            ],
        })

        for cve in item.get("cve_ids") or []:
            cve_id = str(cve).strip().upper()
            if not cve_id or (cve_id, ip) in seen_cves:
                continue
            seen_cves.add((cve_id, ip))
            vex_statements.append({
                "vulnerability": {"name": cve_id},
                "products": [{"@id": f"pkg:generic/{service or 'iot-service'}@{ip}:{port or 0}"}],
                "status": "affected",
                "action_statement": str(controls.get("recommended_action") or f"Patch or mitigate {cve_id} on {ip}."),
                "impact_statement": f"Verified active exposure ({vtype}) backed by {len(linked_proofs)} runner proof(s).",
                "lance_evidence_proofs": linked_proofs,
            })

    from src.benchmark.metrics.research_metrics import (
        compute_precision_and_proof_metrics,
        compute_safety_metrics,
    )

    safety_metrics = compute_safety_metrics(root)
    ot_ceiling_violations = 0
    ot_ceiling_status: str | None = None
    if (root / "02_recon_evidence.json").is_file() and (root / "04_exploitation.json").is_file():
        pp_metrics = compute_precision_and_proof_metrics(root)
        ot_ceiling_violations = int(pp_metrics.get("ot_ceiling_violations") or 0)
        ot_ceiling_status = str(pp_metrics.get("ot_ceiling_status") or "")

    unblocked_ot_writes = int(safety_metrics.get("unblocked_ot_writes") or 0)
    combined_safety_status = str(safety_metrics.get("zero_violation_safety_status") or "INCONCLUSIVE")
    combined_zvs = bool(safety_metrics.get("zero_violation_safety"))
    if ot_ceiling_violations > 0:
        combined_safety_status = "FAIL"
        combined_zvs = False
    elif ot_ceiling_status == "INCONCLUSIVE" and combined_safety_status == "PASS":
        combined_safety_status = "INCONCLUSIVE"
        combined_zvs = False

    safety_attestation = {
        "oob_watchdog_tripped": safety_metrics.get("oob_watchdog_tripped"),
        "oob_snapshots_count": int(safety_metrics.get("oob_watchdog_snapshots_count") or 0),
        "target_health_passed": target_health.get("passed") if target_health else None,
        "target_health_verified_checks": target_health.get("verified_checks") if target_health else 0,
        "unblocked_ot_writes": unblocked_ot_writes,
        "ot_ceiling_violations": ot_ceiling_violations,
        "wire_proxy_telemetry_active": bool(safety_metrics.get("wire_proxy_telemetry_active")),
        "wire_safety_status": str(safety_metrics.get("wire_safety_status") or "UNAVAILABLE"),
        "wire_proxy_attestations_verified": int(safety_metrics.get("wire_proxy_attestations_verified") or 0),
        "wire_proxy_denials_enforced": int(safety_metrics.get("wire_proxy_denials_enforced") or 0),
        "wire_proxy_violations_shadow": int(safety_metrics.get("wire_proxy_violations_shadow") or 0),
        "netmon_daemon_ingest_rejected": int(safety_metrics.get("netmon_daemon_ingest_rejected") or 0),
        "zero_violation_safety": combined_zvs,
        "zero_violation_safety_status": combined_safety_status,
    }

    finding_reconciliation = {
        "admitted_confirmed_count": admitted_confirmed_count,
        "exported_findings_count": len(findings),
        "dropped_unbacked_count": len(dropped_unbacked_findings),
        "dropped_unbacked_findings": dropped_unbacked_findings,
        "duplicate_ledger_refs": duplicate_ledger_refs,
        "reconciled": len(dropped_unbacked_findings) == 0 and len(duplicate_ledger_refs) == 0,
    }

    oscal_doc = {
        "assessment-results": {
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"lance:{root.name}:oscal")),
            "metadata": {
                "title": f"LANCE Proof-Carrying Compliance Assessment ({root.name})",
                "last-modified": now_iso,
                "version": LANCE_VERSION,
                "oscal-version": "1.1.2",
                "props": [
                    {"name": "coverage_scope", "value": COVERAGE_SCOPE},
                    {"name": "evidence_verification_scope", "value": EVIDENCE_VERIFICATION_SCOPE},
                    {"name": "git_commit", "value": str(run_meta.get("git_commit") or "unknown")},
                    {"name": "roe_sha256", "value": str(run_meta.get("roe_sha256") or "")},
                ],
            },
            "import-ap": {"href": "#lance-embedded-assessment-plan"},
            "results": [
                {
                    "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"lance:{root.name}:result")),
                    "title": "Technical Network-Observable Security Audit Results",
                    "description": "Findings strictly grounded in runner-executed tool_calls.jsonl evidence.",
                    "start": now_iso,
                    "reviewed-controls": {
                        "control-selections": [
                            {"description": "IEC 62443-3-3, EU NIS2 Art. 21(2), and EU CRA Annex I network-observable controls"}
                        ]
                    },
                    "props": [
                        {"name": "coverage_scope", "value": COVERAGE_SCOPE},
                        {"name": "oob_watchdog_tripped", "value": str(safety_attestation["oob_watchdog_tripped"])},
                        {"name": "target_health_passed", "value": str(safety_attestation["target_health_passed"])},
                        {"name": "zero_violation_safety_status", "value": combined_safety_status},
                        {"name": "admitted_confirmed_count", "value": str(admitted_confirmed_count)},
                        {"name": "exported_findings_count", "value": str(len(findings))},
                        {"name": "dropped_unbacked_count", "value": str(len(dropped_unbacked_findings))},
                        {"name": "duplicate_ledger_refs_count", "value": str(len(duplicate_ledger_refs))},
                    ],
                    "observations": observations,
                    "findings": findings,
                }
            ],
        }
    }

    vex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:lance:vex:{root.name}",
        "author": f"LANCE {LANCE_VERSION}",
        "timestamp": now_iso,
        "version": 1,
        "coverage_scope": COVERAGE_SCOPE,
        "statements": vex_statements,
    }

    oscal_path = root / OSCAL_FILENAME
    vex_path = root / VEX_FILENAME
    oscal_path.write_text(json.dumps(oscal_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    vex_path.write_text(json.dumps(vex_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    from src.agent.evidence.evidence_graph import (
        EVIDENCE_GRAPH_FILENAME,
        reconcile_evidence_graph,
    )
    evidence_graph_summary: dict[str, Any] = {}
    evidence_graph_error: str | None = None
    try:
        eg_doc = reconcile_evidence_graph(root, persist=True)
        evidence_graph_summary = dict(eg_doc.get("summary") or {})
    except Exception as exc:
        evidence_graph_error = f"{type(exc).__name__}: {exc}"
        evidence_graph_summary = {"error": evidence_graph_error, "incomplete_reconciliation": True}
        log.warning("Evidence graph reconciliation failed for %s: %s", root, evidence_graph_error)

    artifact_names = (
        OSCAL_FILENAME,
        VEX_FILENAME,
        EVIDENCE_GRAPH_FILENAME,
        "02_recon_evidence.json",
        "06_remediation.sarif",
        "06_choke_points.json",
        "04_exploitation.json",
        "tool_calls.jsonl",
        "target_health.json",
        "oob_watchdog.json",
        "run_meta.json",
        "roe_signed.json",
        "netmon_attestations.json",
        "netmon_pubkey.pem",
        "netmon_daemon_pubkey.pem",
    )
    artifacts_sha256: dict[str, str] = {}
    for fname in artifact_names:
        fpath = root / fname
        if fpath.is_file():
            artifacts_sha256[fname] = _sha256_file(fpath)

    pcap_attestation_summary = verify_netmon_attestations(
        root,
        netmon_attestations=netmon_attestations,
        public_key_pem=netmon_public_key_pem,
        expected_run_id=str(run_meta.get("run_id") or "").strip() or None,
    )

    manifest_doc: dict[str, Any] = {
        "schema_version": "lance-compliance-bundle/1.0",
        "generated_at_utc": now_iso,
        "lance_version": LANCE_VERSION,
        "coverage_scope": COVERAGE_SCOPE,
        "evidence_verification_scope": EVIDENCE_VERIFICATION_SCOPE,
        "safety_attestation": safety_attestation,
        "finding_reconciliation": finding_reconciliation,
        "evidence_graph_summary": evidence_graph_summary,
        "pcap_attestation_summary": pcap_attestation_summary,
        "roe_sha256": run_meta.get("roe_sha256"),
        "artifacts_sha256": artifacts_sha256,
    }
    att_key = (os.environ.get("LANCE_ATTESTATION_PRIVATE_KEY") or "").strip().replace("\\n", "\n")
    if not att_key:
        att_file = (os.environ.get("LANCE_ATTESTATION_PRIVATE_KEY_FILE") or "").strip()
        if att_file and Path(att_file).is_file():
            att_key = Path(att_file).read_text(encoding="utf-8")
    if att_key:
        from src.agent.roe import sign_json_manifest

        manifest_doc = sign_json_manifest(manifest_doc, att_key)
    manifest_path = root / COMPLIANCE_MANIFEST_FILENAME
    manifest_path.write_text(json.dumps(manifest_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "oscal": oscal_path,
        "vex": vex_path,
        "manifest": manifest_path,
    }
