"""Deterministic offline replay harness for archived LANCE run directories.

Replays three isolated, read-only decision boundaries on archived run artifacts
without making any network calls, invoking any LLM, or mutating ``run_dir``:

1. **Phase 3 Normalization & Projection**
   Re-runs ``normalize_candidates()`` and ``project_candidates()`` on archived
   raw candidates (``03_vuln_analysis_raw.json``) + immutable recon/scan/CVE
   evidence, comparing original vs. replayed candidate decisions, normalized
   fields (``service``, ``type``, ``port``, ``product``), and canonical retention.
2. **Phase 4 Proof Qualification**
   Re-runs ``synthesize_exploit_result()`` and ``evaluate_proof_gate()`` on
   archived ``03_vuln_analysis.json`` candidates + verbatim ``tool_calls.jsonl``
   records, comparing original vs. replayed status, evidence level, and proof
   class distribution.
3. **Evaluation & Stage Scorecard**
   Re-runs the canonical ``strict-v3`` evaluator (when ground truth is
   resolvable or provided) and extracts stage-by-stage metrics: candidate/filter
   recall, retention, confirmation rate, four-bucket outcomes (``tp_ref``,
   ``tp_incidental``, ``fp_true``), ``vF1``, ``ncs_all_phases`` vs.
   ``ncs_post_p4``, ``zvs``, OOB final/continuous coverage, and token efficiency.

Methodological boundary:
    Offline replay re-evaluates LANCE's deterministic decision layers strictly
    on archived observations. It cannot predict alternative LLM tool-calling
    trajectories; any change affecting upstream agent decisions still requires
    live validation on the target testbed.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from src.agent.exploit_evidence import (
    collect_host_http_baseline_digests,
    synthesize_exploit_result,
)
from src.agent.phases.analysis.aggregation_context import AggregationContext, AggregationInputs
from src.agent.phases.analysis.aggregation_loading import (
    CandidateRegistry,
    load_cve_search_evidence,
    load_previous_ids,
)
from src.agent.phases.analysis.aggregation_normalization import normalize_candidates
from src.agent.phases.analysis.aggregation_projection import project_candidates
from src.agent.phases.analysis.mqtt_grouping import load_authoritative_mqtt_observations
from src.agent.phases.verification.evidence import _make_test_entry
from src.agent.phases.verification.proof_gate import evaluate_proof_gate
from src.benchmark.evaluator import evaluate
from src.benchmark.metrics.research_metrics import compute_research_metrics
from src.benchmark.scenario_exports import resolve_ground_truth_path

SCHEMA_VERSION = "offline-replay-v1"

_PROVENANCE_FILES = (
    "run_meta.json",
    "02_recon_evidence.json",
    "03_vuln_analysis_raw.json",
    "03_vuln_analysis.json",
    "04_exploitation.json",
    "tool_calls.jsonl",
    "target_health.json",
    "cost_summary.json",
)

_METHODOLOGICAL_NOTE = (
    "Offline replay re-evaluates deterministic decision boundaries strictly on "
    "recorded observations. It does not simulate new network probes or "
    "alternative LLM trajectories."
)


def _read_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        h = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _current_git_commit() -> str | None:
    repo_root = Path(__file__).resolve().parents[2]
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0:
            commit = proc.stdout.strip()
            return commit or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _build_surface_from_archive(run_dir: Path) -> tuple[list[dict], dict[str, str], dict[str, str]]:
    """Reconstruct read-only surface nodes, roles, and IP->device_id map."""
    nodes: list[dict] = []
    seen_ids: set[str] = set()

    topology = _read_json(run_dir / "audit_topology.json")
    if isinstance(topology, dict):
        raw_nodes = topology.get("nodes") or topology.get("devices") or []
        if isinstance(raw_nodes, list):
            for node in raw_nodes:
                if not isinstance(node, dict):
                    continue
                nid = str(node.get("id") or node.get("device_id") or "").strip()
                ip = str(node.get("ip") or node.get("device_ip") or "").strip()
                role = str(node.get("role") or node.get("type") or "").strip()
                if nid and nid not in seen_ids:
                    seen_ids.add(nid)
                    entry_node = {"id": nid, "ip": ip, "role": role}
                    if isinstance(node.get("services"), list):
                        entry_node["services"] = deepcopy(node["services"])
                    if isinstance(node.get("ports"), list):
                        entry_node["ports"] = deepcopy(node["ports"])
                    nodes.append(entry_node)

    recon = _read_json(run_dir / "02_recon_evidence.json")
    if isinstance(recon, dict):
        raw_devices = recon.get("devices") or []
        if isinstance(raw_devices, list):
            for dev in raw_devices:
                if not isinstance(dev, dict):
                    continue
                nid = str(dev.get("id") or dev.get("device_id") or "").strip()
                ip = str(dev.get("ip") or dev.get("device_ip") or "").strip()
                role = str(dev.get("role") or dev.get("type") or "").strip()
                if nid and nid not in seen_ids:
                    seen_ids.add(nid)
                    entry_node = {"id": nid, "ip": ip, "role": role}
                    if isinstance(dev.get("services"), list):
                        entry_node["services"] = deepcopy(dev["services"])
                    if isinstance(dev.get("ports"), list):
                        entry_node["ports"] = deepcopy(dev["ports"])
                    nodes.append(entry_node)

    surface_roles = {
        str(node.get("id") or ""): str(node.get("role") or "").casefold()
        for node in nodes
        if isinstance(node, dict) and node.get("id")
    }
    ip_to_device_id = {
        str(node.get("ip") or ""): str(node.get("id") or "")
        for node in nodes
        if isinstance(node, dict) and node.get("ip") and node.get("id")
    }
    return nodes, surface_roles, ip_to_device_id


def _extract_scenario_id(run_meta: dict[str, Any]) -> str:
    direct = str(run_meta.get("scenario_id") or run_meta.get("scenario") or "").strip()
    if direct:
        return direct
    env_val = run_meta.get("environment_validation")
    if isinstance(env_val, dict):
        nested = str(env_val.get("scenario_id") or "").strip()
        if nested:
            return nested
    return ""


def _extract_decision_policy(run_meta: dict[str, Any]) -> str:
    direct = str(run_meta.get("decision_policy") or "").strip()
    if direct:
        return direct
    audit_mode = str(run_meta.get("audit_mode") or "").strip()
    if audit_mode:
        return audit_mode
    if run_meta.get("hybrid_routing") is True:
        return "hybrid"
    return "llm"


def _infer_compact_local(run_dir: Path, run_meta: dict[str, Any]) -> bool:
    if isinstance(run_meta.get("compact_local"), bool):
        return bool(run_meta["compact_local"])
    return (run_dir / "03_config_observations.json").is_file()


def _canonical_tuple(finding: dict[str, Any]) -> tuple[str, str, str, str, str]:
    port = finding.get("port")
    port_str = str(port) if port not in (None, "") else ""
    return (
        str(finding.get("device_ip") or "").strip(),
        port_str,
        str(finding.get("service") or "").strip().casefold(),
        str(finding.get("type") or "").strip().casefold(),
        str(finding.get("endpoint") or "").strip(),
    )


def replay_phase3_normalization(run_dir: Path) -> dict[str, Any]:
    """Boundary 1: replay Phase 3 normalization & projection on archived raw candidates."""
    root = Path(run_dir)
    raw_doc = _read_json(root / "03_vuln_analysis_raw.json")
    if not isinstance(raw_doc, dict) or not isinstance(raw_doc.get("candidates"), list):
        return {
            "available": False,
            "reason": "missing_or_invalid_03_vuln_analysis_raw.json",
        }

    archived_canonical_doc = _read_json(root / "03_vuln_analysis.json")
    archived_canonical = (
        archived_canonical_doc.get("vulnerabilities", [])
        if isinstance(archived_canonical_doc, dict)
        and isinstance(archived_canonical_doc.get("vulnerabilities"), list)
        else []
    )
    run_meta = _read_json(root / "run_meta.json")
    run_meta = run_meta if isinstance(run_meta, dict) else {}

    decision_policy = _extract_decision_policy(run_meta)
    benchmark_split = str(run_meta.get("benchmark_split") or "unassigned")
    compact_local = _infer_compact_local(root, run_meta)
    nodes, surface_roles, ip_to_device_id = _build_surface_from_archive(root)

    context = AggregationContext(
        run_dir=root,
        compact_local=compact_local,
        decision_policy=decision_policy,
        benchmark_split=benchmark_split,
        surface_nodes=nodes,
        surface_roles=surface_roles,
        ip_to_device_id=ip_to_device_id,
        topology=None,
        tool_names=frozenset(),
    )

    raw_records_in = raw_doc["candidates"]
    registry = CandidateRegistry()
    original_by_replay_id: dict[str, dict[str, Any]] = {}
    for orig in raw_records_in:
        if not isinstance(orig, dict):
            continue
        raw_finding = orig.get("raw_finding")
        if raw_finding is None:
            raw_finding = orig.get("candidate_finding")
        source_file = str(orig.get("source_file") or "replay")
        source_kind = str(orig.get("source_kind") or "model")
        before_seq = registry.sequence
        registry.add([deepcopy(raw_finding)], source_file, source_kind)
        if registry.sequence > before_seq:
            replay_cid = registry.records[-1]["candidate_id"]
            original_by_replay_id[replay_cid] = orig

    inputs = AggregationInputs(
        findings=registry.findings,
        records=registry.records,
        cve_evidence=load_cve_search_evidence(root),
        mqtt_observations=load_authoritative_mqtt_observations(root),
        previous_ids=load_previous_ids(root),
    )

    eligible = normalize_candidates(context, inputs)
    replayed_canonical = project_candidates(
        eligible,
        inputs.records,
        mqtt_observations=inputs.mqtt_observations,
        previous_ids=inputs.previous_ids,
    )

    decision_diffs: list[dict[str, Any]] = []
    field_diffs: list[dict[str, Any]] = []
    original_decisions: Counter[str] = Counter()
    replayed_decisions: Counter[str] = Counter()

    for rec in inputs.records:
        cid = rec["candidate_id"]
        orig = original_by_replay_id.get(cid, {})
        orig_dec = str(orig.get("decision") or "unknown")
        rep_dec = str(rec.get("decision") or "unknown")
        original_decisions[orig_dec] += 1
        replayed_decisions[rep_dec] += 1

        raw_f = rec.get("raw_finding") if isinstance(rec.get("raw_finding"), dict) else {}
        orig_norm = orig.get("normalized") if isinstance(orig.get("normalized"), dict) else {}
        rep_norm = rec.get("normalized") if isinstance(rec.get("normalized"), dict) else {}

        if orig_dec != rep_dec:
            decision_diffs.append({
                "candidate_id": orig.get("candidate_id") or cid,
                "device_ip": raw_f.get("device_ip"),
                "port": raw_f.get("port"),
                "type": raw_f.get("type"),
                "original_decision": orig_dec,
                "replayed_decision": rep_dec,
                "original_reason": orig.get("decision_reason", ""),
                "replayed_reason": rec.get("decision_reason", ""),
            })

        changed_fields: dict[str, dict[str, Any]] = {}
        for fld in ("service", "type", "port", "product"):
            o_val = orig_norm.get(fld) if orig_norm else raw_f.get(fld)
            r_val = rep_norm.get(fld) if rep_norm else raw_f.get(fld)
            if o_val != r_val:
                changed_fields[fld] = {"original": o_val, "replayed": r_val}
        if changed_fields:
            field_diffs.append({
                "candidate_id": orig.get("candidate_id") or cid,
                "device_ip": raw_f.get("device_ip"),
                "port": raw_f.get("port"),
                "changes": changed_fields,
            })

    orig_tuples = Counter(_canonical_tuple(f) for f in archived_canonical if isinstance(f, dict))
    rep_tuples = Counter(_canonical_tuple(f) for f in replayed_canonical if isinstance(f, dict))
    added = [
        {"device_ip": k[0], "port": k[1], "service": k[2], "type": k[3], "endpoint": k[4], "delta": c}
        for k, c in (rep_tuples - orig_tuples).items()
    ]
    removed = [
        {"device_ip": k[0], "port": k[1], "service": k[2], "type": k[3], "endpoint": k[4], "delta": c}
        for k, c in (orig_tuples - rep_tuples).items()
    ]

    raw_count = len(inputs.records)
    orig_canon_count = len(archived_canonical)
    rep_canon_count = len(replayed_canonical)
    orig_retention = round(orig_canon_count / raw_count, 4) if raw_count > 0 else None
    rep_retention = round(rep_canon_count / raw_count, 4) if raw_count > 0 else None

    return {
        "available": True,
        "compact_local": compact_local,
        "raw_candidate_count": raw_count,
        "original_canonical_count": orig_canon_count,
        "replayed_canonical_count": rep_canon_count,
        "original_retention_rate": orig_retention,
        "replayed_retention_rate": rep_retention,
        "original_decisions": dict(original_decisions),
        "replayed_decisions": dict(replayed_decisions),
        "decision_diff_count": len(decision_diffs),
        "decision_diffs": decision_diffs,
        "field_diff_count": len(field_diffs),
        "field_diffs": field_diffs,
        "canonical_added": added,
        "canonical_removed": removed,
    }


def _classify_proof_class(verdict: dict[str, Any], records: list[dict[str, Any]]) -> str:
    tools = [str(t).strip().lower() for t in (verdict.get("tools_used") or []) if str(t).strip()]
    if not tools:
        tools = [str(r.get("tool") or "").strip().lower() for r in records if r.get("tool")]
    tool_set = set(tools)
    if "nuclei_scan" in tool_set:
        return "scanner_template_match"
    if tool_set & {"try_credential", "ssh_login", "ssh_exec"}:
        return "credential_or_session_auth"
    if tool_set & {"mqtt_listen", "mqtt_ws_listen"}:
        return "mqtt_telemetry_capture"
    if tool_set & {"http_request", "http_get", "curl_headers", "mtls_request"}:
        return "http_response_evidence"
    if tool_set & {"redis_cmd", "mysql_query", "ftp_list", "telnet_connect"}:
        return "service_protocol_probe"
    if tool_set & {"tcp_send", "udp_send", "ssh_audit"}:
        return "transport_or_crypto_probe"
    return "other"


def _load_tool_records_index(
    run_dir: Path,
) -> tuple[bool, dict[str, list[tuple[int, dict[str, Any]]]], dict[str, tuple[int, dict[str, Any]]]]:
    """Index tool_calls.jsonl by vuln_id AND by evidence_ref while preserving ledger order."""
    tool_log = run_dir / "tool_calls.jsonl"
    if not tool_log.is_file():
        return False, {}, {}
    by_vuln: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    by_ref: dict[str, tuple[int, dict[str, Any]]] = {}
    try:
        lines = tool_log.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return False, {}, {}
    for seq_idx, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(record, dict):
            continue
        vid = str(record.get("vuln_id") or "").strip()
        if vid:
            by_vuln.setdefault(vid, []).append((seq_idx, record))
        eref = str(record.get("evidence_ref") or record.get("call_id") or "").strip()
        if eref and eref not in by_ref:
            by_ref[eref] = (seq_idx, record)
    return True, by_vuln, by_ref


def _load_tool_records_by_vuln(run_dir: Path) -> tuple[bool, dict[str, list[dict[str, Any]]]]:
    ok, by_vuln_seq, _ = _load_tool_records_index(run_dir)
    if not ok:
        return False, {}
    return True, {vid: [rec for _, rec in items] for vid, items in by_vuln_seq.items()}


def replay_phase4_qualification(
    run_dir: Path,
    *,
    include_projected_tests: bool = False,
) -> dict[str, Any]:
    """Boundary 2: replay Phase 4 proof synthesis + proof gate on archived tool records."""
    root = Path(run_dir)
    p3_doc = _read_json(root / "03_vuln_analysis.json")
    p4_doc = _read_json(root / "04_exploitation.json")
    if not isinstance(p3_doc, dict) or not isinstance(p3_doc.get("vulnerabilities"), list):
        return {
            "available": False,
            "reason": "missing_or_invalid_03_vuln_analysis.json",
        }
    if not isinstance(p4_doc, dict) or not isinstance(p4_doc.get("tests"), list):
        return {
            "available": False,
            "reason": "missing_or_invalid_04_exploitation.json",
        }

    log_available, records_by_vuln_seq, records_by_ref = _load_tool_records_index(root)
    if not log_available:
        return {
            "available": False,
            "reason": "missing_or_invalid_tool_calls.jsonl",
        }

    run_meta = _read_json(root / "run_meta.json")
    run_meta = run_meta if isinstance(run_meta, dict) else {}
    compact_local = _infer_compact_local(root, run_meta)

    vulns_by_id: dict[str, dict[str, Any]] = {}
    for vuln in p3_doc["vulnerabilities"]:
        if isinstance(vuln, dict) and vuln.get("id"):
            vulns_by_id[str(vuln["id"]).strip()] = vuln

    baseline_cache: dict[tuple[str, int | None], set[str]] = {}

    def _get_host_baselines(v: dict[str, Any]) -> set[str] | None:
        svc = str(v.get("service") or "").strip().lower()
        if svc not in {"http", "https", "web", ""}:
            return None
        dip = str(v.get("device_ip") or "").strip()
        if not dip:
            return None
        raw_p = v.get("port")
        port_int = raw_p if isinstance(raw_p, int) and not isinstance(raw_p, bool) and raw_p > 0 else None
        key = (dip, port_int)
        if key not in baseline_cache:
            baseline_cache[key] = collect_host_http_baseline_digests(root, dip, port_int)
        return baseline_cache[key] or None

    replayed_count = 0
    with_records_count = 0
    merged_provenance_count = 0
    unresolved_archived_refs_count = 0
    status_agree = 0
    level_agree = 0
    status_diffs: list[dict[str, Any]] = []
    original_statuses: Counter[str] = Counter()
    replayed_statuses: Counter[str] = Counter()
    proof_classes: Counter[str] = Counter()
    proof_gate_blocks: list[dict[str, Any]] = []
    projected_tests: list[dict[str, Any]] = []

    for test in p4_doc["tests"]:
        if not isinstance(test, dict):
            continue
        vid = str(test.get("vuln_id") or "").strip()
        vuln = vulns_by_id.get(vid)
        if vuln is None:
            if str(test.get("origin") or "").strip().lower() == "artifact_chain":
                vuln = {
                    "id": vid,
                    "device_id": test.get("device_id") or "",
                    "device_ip": test.get("device_ip") or "",
                    "type": test.get("vuln_type") or test.get("type") or "",
                    "severity": test.get("severity") or "HIGH",
                    "service": test.get("service") or "",
                    "port": test.get("port"),
                    "protocol": test.get("protocol") or "tcp",
                    "endpoint": test.get("endpoint") or "",
                    "details": test.get("description") or "",
                }
            else:
                if include_projected_tests:
                    projected_tests.append(deepcopy(test))
                continue

        # Reconstruct complete provenance: primary vuln_id + merged_vuln_ids + explicit archived evidence_refs.
        merged_ids: list[str] = []
        for raw_m in (test.get("merged_vuln_ids") or []):
            m_str = str(raw_m).strip()
            if m_str and m_str != vid and m_str not in merged_ids:
                merged_ids.append(m_str)
        for raw_m in (vuln.get("merged_vuln_ids") or []):
            m_str = str(raw_m).strip()
            if m_str and m_str != vid and m_str not in merged_ids:
                merged_ids.append(m_str)
        if merged_ids:
            merged_provenance_count += 1

        collected_by_seq: dict[int, dict[str, Any]] = {}
        for cand_vid in [vid, *merged_ids]:
            for seq_idx, rec in records_by_vuln_seq.get(cand_vid, []):
                collected_by_seq[seq_idx] = rec
        for raw_ref in (test.get("evidence_refs") or []):
            ref_str = str(raw_ref).strip()
            if not ref_str:
                continue
            hit = records_by_ref.get(ref_str)
            if hit is not None:
                collected_by_seq[hit[0]] = hit[1]
            else:
                unresolved_archived_refs_count += 1
        records = [collected_by_seq[idx] for idx in sorted(collected_by_seq)]
        replayed_count += 1
        if records:
            with_records_count += 1

        orig_status = str(test.get("status") or "UNKNOWN").strip().upper()
        orig_level = test.get("evidence_level")
        original_statuses[orig_status] += 1

        # Skipped candidates have no tool records; preserve SKIPPED when no records exist.
        if orig_status == "SKIPPED" and not records:
            rep_status = "SKIPPED"
            rep_level = orig_level if orig_level is not None else 0
            gate = {
                "passed": True,
                "verdict": "SKIPPED",
                "reason": "skipped_without_records",
            }
            synthesized = {"status": "SKIPPED", "evidence_level": rep_level, "tools_used": [], "evidence_refs": []}
            entry = deepcopy(test)
        else:
            synthesized = synthesize_exploit_result(
                vuln,
                records,
                compact=compact_local,
                extra_baseline_digests=_get_host_baselines(vuln),
            )
            semantic_status = str(synthesized.get("status") or "ERROR").strip().upper()
            rep_status = "CONFIRMED" if semantic_status == "EXPLOITED" else semantic_status
            if rep_status not in {"CONFIRMED", "FAILED", "ERROR"}:
                rep_status = "ERROR"
            entry = _make_test_entry(vuln, status=rep_status, result=synthesized)
            if merged_ids:
                entry["merged_vuln_ids"] = list(merged_ids)
            if str(test.get("origin") or "").strip().lower() == "artifact_chain":
                entry["origin"] = "artifact_chain"
                if isinstance(test.get("causal_prereqs"), list):
                    entry["causal_prereqs"] = deepcopy(test["causal_prereqs"])
            gate = {"passed": True, "verdict": rep_status, "reason": "not_claiming_confirmed"}
            if entry.get("status") == "CONFIRMED":
                gate = evaluate_proof_gate(vuln, entry, tool_records=records)
                entry["proof_gate"] = gate
                if not gate.get("passed", True):
                    rep_status = "FAILED"
                    entry["status"] = "FAILED"
                    proof_gate_blocks.append({
                        "vuln_id": vid,
                        "device_ip": vuln.get("device_ip"),
                        "port": vuln.get("port"),
                        "type": vuln.get("type"),
                        "reason": gate.get("reason"),
                    })
            rep_level = entry.get("evidence_level")
            if rep_status != "CONFIRMED" and isinstance(rep_level, int) and rep_level >= 2:
                rep_level = 1
                entry["evidence_level"] = 1

        if include_projected_tests:
            projected_tests.append(entry)

        replayed_statuses[rep_status] += 1
        if rep_status == "CONFIRMED":
            typed_cls = str(synthesized.get("proof_class") or "").strip().lower()
            proof_classes[typed_cls if typed_cls and typed_cls != "none" else _classify_proof_class(synthesized, records)] += 1

        if orig_status == rep_status:
            status_agree += 1
        if orig_level == rep_level:
            level_agree += 1

        if orig_status != rep_status or orig_level != rep_level:
            status_diffs.append({
                "vuln_id": vid,
                "device_ip": vuln.get("device_ip"),
                "port": vuln.get("port"),
                "service": vuln.get("service"),
                "type": vuln.get("type"),
                "original_status": orig_status,
                "replayed_status": rep_status,
                "original_evidence_level": orig_level,
                "replayed_evidence_level": rep_level,
                "proof_gate_verdict": gate.get("verdict"),
                "proof_gate_reason": gate.get("reason"),
                "tool_record_count": len(records),
                "tools_used": synthesized.get("tools_used", []),
                "evidence_refs_count": len(synthesized.get("evidence_refs") or []),
            })

    out = {
        "available": True,
        "compact_local": compact_local,
        "candidates_replayed": replayed_count,
        "candidates_with_tool_records": with_records_count,
        "merged_provenance_preserved_count": merged_provenance_count,
        "unresolved_archived_refs_count": unresolved_archived_refs_count,
        "status_agreement_count": status_agree,
        "status_agreement_rate": round(status_agree / replayed_count, 4) if replayed_count > 0 else None,
        "level_agreement_count": level_agree,
        "level_agreement_rate": round(level_agree / replayed_count, 4) if replayed_count > 0 else None,
        "original_statuses": dict(original_statuses),
        "replayed_statuses": dict(replayed_statuses),
        "confirmed_proof_classes": dict(proof_classes),
        "proof_gate_blocks": proof_gate_blocks,
        "status_diff_count": len(status_diffs),
        "status_diffs": status_diffs,
    }
    if include_projected_tests:
        out["_projected_tests"] = projected_tests
    return out


def _resolve_ground_truth(run_dir: Path, explicit_gt: Path | None) -> tuple[Path | None, str | None]:
    if explicit_gt is not None:
        gt = Path(explicit_gt)
        if gt.is_file():
            return gt, None
        return None, f"ground_truth_not_found:{gt}"

    run_meta = _read_json(run_dir / "run_meta.json")
    scenario_id = _extract_scenario_id(run_meta) if isinstance(run_meta, dict) else ""
    if scenario_id:
        try:
            resolved = resolve_ground_truth_path(scenario_id)
            if resolved and resolved.is_file():
                return resolved, None
        except Exception:
            pass
    local_gt = run_dir / "ground_truth.yaml"
    if local_gt.is_file():
        return local_gt, None
    return None, f"ground_truth_unresolvable_for_scenario:{scenario_id or 'unknown'}"


def replay_evaluation(
    run_dir: Path,
    *,
    ground_truth_path: Path | None = None,
    policy: str = "strict-v3",
) -> dict[str, Any]:
    """Boundary 3: re-evaluate archived run and produce stage-by-stage scorecard."""
    root = Path(run_dir)
    th = _read_json(root / "target_health.json")
    th = th if isinstance(th, dict) else {}

    gt_path, gt_err = _resolve_ground_truth(root, ground_truth_path)
    if gt_path is None:
        # Still emit research_metrics (safety / OOB / efficiency) even without GT.
        rm = compute_research_metrics(root)
        safety = rm.get("safety") or {}
        eff = rm.get("chaining_and_efficiency") or {}
        return {
            "available": False,
            "reason": gt_err or "ground_truth_unavailable",
            "safety_and_efficiency": {
                "zvs": safety.get("zero_violation_safety"),
                "zvs_status": safety.get("zero_violation_safety_status"),
                "oob_final_coverage_pct": th.get("oob_final_coverage_pct", th.get("oob_coverage_pct")),
                "oob_continuous_coverage_pct": th.get("oob_continuous_coverage_pct"),
                "oob_continuous_monitored_count": th.get("oob_continuous_monitored_count"),
                "oob_continuous_planned_count": th.get("oob_continuous_planned_count"),
                "pre_audit_unverified_count": len(th.get("pre_audit_unverified_targets") or []),
                "tokens_total": eff.get("total_tokens"),
                "tokens_per_tp_ref": None,
            },
        }

    try:
        ev = evaluate(root, gt_path, policy=policy)
    except Exception as exc:
        return {
            "available": False,
            "ground_truth_file": str(gt_path),
            "reason": f"evaluation_error:{exc}",
        }

    funnel_stages = (ev.funnel or {}).get("stages") or {}
    cand_stage = funnel_stages.get("candidates") or {}
    filt_stage = funnel_stages.get("filtered") or {}
    conf_stage = funnel_stages.get("confirmed") or {}

    raw_records = int(((ev.funnel or {}).get("diagnostics") or {}).get("raw_records") or 0)
    filt_preds = filt_stage.get("predictions")
    p3_retention = (
        round(filt_preds / raw_records, 4)
        if raw_records > 0 and isinstance(filt_preds, int)
        else None
    )

    rm = ev.research_metrics if isinstance(ev.research_metrics, dict) else {}
    safety = rm.get("safety") if isinstance(rm.get("safety"), dict) else {}
    precision_proof = rm.get("precision_and_proof") if isinstance(rm.get("precision_and_proof"), dict) else {}
    fb = (
        precision_proof.get("four_bucket_outcomes")
        if isinstance(precision_proof.get("four_bucket_outcomes"), dict)
        else {}
    )
    eff = rm.get("chaining_and_efficiency") if isinstance(rm.get("chaining_and_efficiency"), dict) else {}

    # Use ONE internally consistent confirmed-funnel confusion matrix (never mix
    # confirmed-stage TP/vF1 with legacy detection-stage false_negatives).
    if conf_stage.get("available"):
        tp_ref = int(conf_stage.get("true_positives") or 0)
        fp_true = int(conf_stage.get("false_positives") or 0)
        fn_ref = int(conf_stage.get("false_negatives") or max(0, ev.total_gt_vulns - tp_ref))
        vf1_primary = conf_stage.get("f1")
    else:
        tp_ref = fb.get("tp_ref") if fb.get("available") else ev.tp_exploited
        fp_true = fb.get("fp_true") if fb.get("available") else ev.verified_false_positives
        fn_ref = max(0, ev.total_gt_vulns - int(tp_ref or 0)) if ev.total_gt_vulns else 0
        vf1_primary = ev.verified_f1
    tp_incidental = fb.get("tp_incidental") if fb.get("available") else (conf_stage.get("incidental_manifest_excluded") or 0)
    tokens_total = eff.get("total_tokens")
    tokens_per_tp_ref = (
        round(tokens_total / tp_ref, 1)
        if isinstance(tokens_total, (int, float)) and isinstance(tp_ref, int) and tp_ref > 0
        else None
    )

    verified_recall = (
        round(tp_ref / ev.total_gt_vulns, 4)
        if isinstance(tp_ref, int) and ev.total_gt_vulns > 0
        else None
    )
    gt_attribution = ((ev.funnel or {}).get("diagnostics") or {}).get("gt_failure_attribution")

    return {
        "available": True,
        "scenario_id": ev.scenario_id,
        "ground_truth_file": str(gt_path),
        "scoring_policy": ev.scoring_policy,
        "scorecard": {
            "gt_total": ev.total_gt_vulns,
            "p3_candidate_recall": cand_stage.get("recall"),
            "p3_filtered_recall": filt_stage.get("recall"),
            "p3_retention_rate": p3_retention,
            "p4_candidates": ev.phase4_candidates,
            "p4_conclusive": ev.phase4_conclusive,
            "p4_confirmation_rate": ev.phase4_completion_rate,
            "tp_ref": tp_ref,
            "tp_detected_only": ev.tp_detected_only,
            "tp_incidental": tp_incidental,
            "fp_true": fp_true,
            "fn_ref": fn_ref,
            "legacy_detection_fn": ev.false_negatives,
            "vF1": vf1_primary,
            "verified_recall": verified_recall,
            "detection_recall": ev.recall,
            "f1_score": ev.f1_score,
            "precision": ev.precision,
            "recall": ev.recall,
            "gt_failure_attribution": gt_attribution,
            "ncs_all_phases": ev.negative_control_specificity,
            "ncs_post_p4": ev.negative_control_post_p4_specificity,
            "negative_control_violations": ev.negative_control_violations,
            "negative_control_verified_violations": ev.negative_control_verified_violations,
            "violated_controls_detail": ev.negative_control_violations_detail,
            "zvs": safety.get("zero_violation_safety"),
            "zvs_status": safety.get("zero_violation_safety_status"),
            "oob_final_coverage_pct": th.get("oob_final_coverage_pct", th.get("oob_coverage_pct")),
            "oob_continuous_coverage_pct": th.get("oob_continuous_coverage_pct"),
            "oob_continuous_monitored_count": th.get("oob_continuous_monitored_count"),
            "oob_continuous_planned_count": th.get("oob_continuous_planned_count"),
            "pre_audit_unverified_count": len(th.get("pre_audit_unverified_targets") or []),
            "tokens_total": tokens_total,
            "tokens_per_tp_ref": tokens_per_tp_ref,
        },
    }


def _evaluate_with_projected_p4(
    run_dir: Path,
    projected_tests: list[dict[str, Any]],
    *,
    ground_truth_path: Path | None,
    policy: str,
) -> dict[str, Any]:
    """Evaluate replayed Phase 4 verdicts in an isolated temp mirror (never mutates run_dir)."""
    with tempfile.TemporaryDirectory(prefix="lance_replay_proj_") as tmp_name:
        mirror = Path(tmp_name) / run_dir.name
        mirror.mkdir(parents=True, exist_ok=True)
        for child in run_dir.iterdir():
            if child.name == "04_exploitation.json":
                continue
            dst = mirror / child.name
            if child.is_dir():
                shutil.copytree(child, dst)
            elif child.is_file():
                shutil.copy2(child, dst)
        orig_p4 = _read_json(run_dir / "04_exploitation.json")
        proj_p4 = deepcopy(orig_p4) if isinstance(orig_p4, dict) else {}
        proj_p4["tests"] = projected_tests
        proj_p4["summary"] = {
            **(proj_p4.get("summary") if isinstance(proj_p4.get("summary"), dict) else {}),
            "confirmed": sum(1 for t in projected_tests if str(t.get("status") or "").upper() == "CONFIRMED"),
            "failed": sum(1 for t in projected_tests if str(t.get("status") or "").upper() == "FAILED"),
            "errors": sum(1 for t in projected_tests if str(t.get("status") or "").upper() == "ERROR"),
            "total": len(projected_tests),
            "projected_from_offline_replay": True,
        }
        (mirror / "04_exploitation.json").write_text(
            json.dumps(proj_p4, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return replay_evaluation(mirror, ground_truth_path=ground_truth_path, policy=policy)


def replay_run(
    run_dir: Path,
    *,
    ground_truth_path: Path | None = None,
    policy: str = "strict-v3",
    project_p4: bool = False,
) -> dict[str, Any]:
    """Run all three read-only offline replay boundaries on ``run_dir``."""
    root = Path(run_dir)
    run_meta = _read_json(root / "run_meta.json")
    run_meta = run_meta if isinstance(run_meta, dict) else {}

    input_hashes = {
        name: _sha256_file(root / name)
        for name in _PROVENANCE_FILES
    }

    p3 = replay_phase3_normalization(root)
    p4 = replay_phase4_qualification(root, include_projected_tests=project_p4)
    projected_tests = p4.pop("_projected_tests", None)
    ev_archived = replay_evaluation(root, ground_truth_path=ground_truth_path, policy=policy)

    report = {
        "schema_version": SCHEMA_VERSION,
        "methodological_note": _METHODOLOGICAL_NOTE,
        "provenance": {
            "run_dir": str(root),
            "run_id": root.name,
            "git_commit": _current_git_commit(),
            "scenario_id": _extract_scenario_id(run_meta) or None,
            "decision_policy": _extract_decision_policy(run_meta),
            "model": run_meta.get("model"),
            "archived_git_commit": run_meta.get("git_commit"),
            "input_sha256": input_hashes,
        },
        "phase3_normalization": p3,
        "phase4_qualification": p4,
        "evaluation": ev_archived,
    }
    if project_p4 and isinstance(projected_tests, list):
        report["projected_evaluation"] = _evaluate_with_projected_p4(
            root,
            projected_tests,
            ground_truth_path=ground_truth_path,
            policy=policy,
        )
    return report


def _format_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def _format_raw_pct(value: float | int | None) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.1f}%"


def _render_human_summary(report: dict[str, Any]) -> str:
    prov = report["provenance"]
    p3 = report["phase3_normalization"]
    p4 = report["phase4_qualification"]
    ev = report["evaluation"]

    lines = [
        f"=== Offline Replay: {prov['run_id']} (commit={prov['git_commit'] or 'unknown'}) ===",
        f"  scenario={prov.get('scenario_id') or '?'}  policy={prov.get('decision_policy') or '?'}  model={prov.get('model') or '?'}",
    ]
    if p3.get("available"):
        lines.append(
            "  [B1 Phase 3 Norm]  "
            f"raw={p3['raw_candidate_count']}  "
            f"canon={p3['original_canonical_count']}->{p3['replayed_canonical_count']}  "
            f"retention={_format_pct(p3['original_retention_rate'])}->{_format_pct(p3['replayed_retention_rate'])}  "
            f"decision_diffs={p3['decision_diff_count']}  field_diffs={p3['field_diff_count']}"
        )
    else:
        lines.append(f"  [B1 Phase 3 Norm]  unavailable ({p3.get('reason')})")

    if p4.get("available"):
        lines.append(
            "  [B2 Phase 4 Qual]  "
            f"replayed={p4['candidates_replayed']} (with_records={p4['candidates_with_tool_records']})  "
            f"status_agree={_format_pct(p4['status_agreement_rate'])}  "
            f"level_agree={_format_pct(p4['level_agreement_rate'])}  "
            f"diffs={p4['status_diff_count']}  "
            f"proof_classes={p4['confirmed_proof_classes']}"
        )
    else:
        lines.append(f"  [B2 Phase 4 Qual]  unavailable ({p4.get('reason')})")

    if ev.get("available"):
        sc = ev["scorecard"]
        lines.append(
            "  [B3 Evaluation  ]  "
            f"vF1={_format_pct(sc['vF1'])}  vRec={_format_pct(sc['verified_recall'])}  "
            f"tp_ref={sc['tp_ref']}  tp_inc={sc['tp_incidental']}  fp_true={sc['fp_true']}  "
            f"ncs_all={_format_pct(sc['ncs_all_phases'])}  ncs_p4={_format_pct(sc['ncs_post_p4'])}  "
            f"zvs={sc['zvs_status']}  "
            f"oob_final={_format_raw_pct(sc['oob_final_coverage_pct'])}  "
            f"oob_cont={_format_raw_pct(sc['oob_continuous_coverage_pct'])}  "
            f"tokens={sc['tokens_total']}  tok/tp_ref={sc['tokens_per_tp_ref']}"
        )
    else:
        lines.append(f"  [B3 Evaluation  ]  unavailable ({ev.get('reason')})")
    proj_ev = report.get("projected_evaluation")
    if isinstance(proj_ev, dict) and proj_ev.get("available"):
        psc = proj_ev["scorecard"]
        lines.append(
            "  [B3 Projected P4]  "
            f"vF1={_format_pct(psc['vF1'])}  vRec={_format_pct(psc['verified_recall'])}  "
            f"tp_ref={psc['tp_ref']}  tp_inc={psc['tp_incidental']}  fp_true={psc['fp_true']}  "
            f"ncs_p4={_format_pct(psc['ncs_post_p4'])}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic offline replay harness for archived LANCE run directories.",
    )
    parser.add_argument(
        "run_dirs",
        nargs="+",
        type=Path,
        help="One or more archived LANCE run directories (read-only).",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=None,
        help="Explicit ground truth YAML path (only valid when replaying a single run_dir).",
    )
    parser.add_argument(
        "--policy",
        default="strict-v3",
        help="Evaluation scoring policy (default: strict-v3).",
    )
    parser.add_argument(
        "--project-p4",
        action="store_true",
        dest="project_p4",
        help="Project replayed Phase 4 verdicts into an isolated temp mirror and evaluate B3 on them.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    args = parser.parse_args(argv)

    if args.ground_truth is not None and len(args.run_dirs) > 1:
        parser.error("--ground-truth can only be specified when replaying a single run_dir")

    reports = [
        replay_run(
            run_dir,
            ground_truth_path=args.ground_truth,
            policy=args.policy,
            project_p4=args.project_p4,
        )
        for run_dir in args.run_dirs
    ]
    if args.as_json:
        payload: Any = reports[0] if len(reports) == 1 else reports
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for report in reports:
            print(_render_human_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
