"""Stage-local accounting: candidates, filtered predictions, final reports.

Ground-truth matching and proof validation are supplied by the evaluator, never
by the agent. A failed attempt is not negative evidence about a vulnerability.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Callable

from src.agent.vuln_taxonomy import NOISE_TYPES, canonicalize
from src.agent.finding_identity import group_equivalent_findings
from src.agent.report_evidence import verification_state
from src.benchmark.claim_diagnostics import build_claim_diagnostics


STAGES = ("candidates", "filtered", "confirmed")


def _refs(finding: dict) -> list[str]:
    values = finding.get("evidence_refs") or []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        values = []
    return list(dict.fromkeys(ref for ref in [finding.get("evidence_ref"), *values]
                             if isinstance(ref, str) and ref.strip()))


def _read(path: Path, key: str) -> list | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        value = payload.get(key)
        return value if isinstance(value, list) else None
    except (OSError, ValueError, AttributeError):
        return None


def unique_predictions(findings: list[dict]) -> list[dict]:
    """Collapse exact structural duplicates, not different targets/endpoints.

    Model-authored IDs are not identities. Missing structure is not a wildcard:
    a vague claim cannot silently absorb a distinct, precise prediction.
    """
    eligible = []
    for finding in findings:
        item = dict(finding)
        item["type"] = canonicalize(str(item.get("type") or ""))
        if item["type"] in NOISE_TYPES:
            continue
        eligible.append(item)
    result = []
    for members in group_equivalent_findings(eligible):
        # Validation happened on original claims before grouping. Never borrow
        # another member's refs to turn an unsupported claim into a proof.
        selected = max(members, key=lambda f: (
            bool(f.get("_evidence_supported")),
            bool(f.get("product")) + bool(f.get("version")),
        ))
        result.append({**selected, "_dedup_members": members})
    return result


def stage_metrics(
    findings: list[dict], gt_count: int, matched: dict[int, int],
    *, supported: set[int] | None = None, excluded_manifest_incidental: int = 0,
) -> dict:
    """Count predictions once; proof-invalid confirmations are not valid TPs."""
    valid = {index: gt for index, gt in matched.items() if supported is None or index in supported}
    pred, tp = len(findings), len(valid)
    excl = max(0, min(int(excluded_manifest_incidental), pred - tp))
    effective_pred = pred - excl
    fp, fn = effective_pred - tp, gt_count - tp
    precision = tp / effective_pred if effective_pred else None
    recall = tp / gt_count if gt_count else None
    f1 = 2 * tp / (effective_pred + gt_count) if gt_count else None
    return {
        "available": True, "predictions": pred,
        "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": round(precision, 3) if precision is not None else None,
        "recall": round(recall, 3) if recall is not None else None,
        "f1": round(f1, 3) if f1 is not None else None,
        "ground_truth_matches": len(matched),
        "invalid_evidence": pred - len(supported) if supported is not None else 0,
        "incidental_manifest_excluded": excl,
        "matched_gt_indices": sorted(valid.values()),
    }


def unavailable_stage(reason: str) -> dict:
    return {"available": False, "reason": reason, **{key: None for key in (
        "predictions", "true_positives", "false_positives", "false_negatives",
        "precision", "recall", "f1", "ground_truth_matches", "invalid_evidence",
        "incidental_manifest_excluded",
    )}}


def evaluate_funnel(
    run_dir: Path, *, gt_count: int, filtered: list[dict], confirmations: list[dict],
    match: Callable[[list[dict]], dict[int, int]],
    validate: Callable[[list[dict]], set[int]],
    compatible: bool, provenance_available: bool,
    compatibility_reason: str | None = None, total_cost: float | None = None,
    total_turns: int | None = None,
    match_confirmed: Callable[[list[dict]], dict[int, int]] | None = None,
    is_manifest_incidental: Callable[[dict], str | None] | None = None,
) -> dict:
    """Evaluate independent snapshots. Never reconstruct candidates from survivors."""
    raw = _read(run_dir / "03_vuln_analysis_raw.json", "candidates")
    p3 = _read(run_dir / "03_vuln_analysis.json", "vulnerabilities")
    tests = _read(run_dir / "04_exploitation.json", "tests")
    result = {"schema_version": "funnel-v1", "stages": {}, "diagnostics": {}}
    stages, diagnostics = result["stages"], result["diagnostics"]
    # Validate before deduplication so a proof belonging to the second copy of
    # the same finding is not lost (and vague copies cannot steal tool refs).
    supported_confirmations = validate(confirmations) if compatible and provenance_available else set()
    confirmations = [{**f, "_evidence_supported": i in supported_confirmations} for i, f in enumerate(confirmations)]
    snapshots = {"filtered": unique_predictions(filtered), "confirmed": unique_predictions(confirmations)}
    if raw is not None:
        candidates = []
        decisions = Counter()
        malformed = 0
        for record in raw:
            if not isinstance(record, dict):
                malformed += 1
                continue
            decisions[str(record.get("decision") or "unknown")] += 1
            candidate = record.get("candidate_finding", record.get("raw_finding"))
            if not isinstance(candidate, dict):
                malformed += 1
                continue
            candidates.append(candidate)
        snapshots["candidates"] = unique_predictions(candidates)
        observations = sum(canonicalize(str(f.get("type") or "")) in NOISE_TYPES for f in candidates)
        diagnostics.update(
            raw_records=len(raw), malformed_candidates=malformed,
            non_vulnerability_observations=observations,
            duplicate_candidates=len(candidates) - observations - len(snapshots["candidates"]),
            filter_decisions=dict(decisions),
        )
    diagnostics["deduplication"] = {
        name: {
            "removed": sum(len(f["_dedup_members"]) - 1 for f in findings),
            "groups": [{
                "source_ids": [m.get("id", m.get("_candidate_id", "")) for m in f["_dedup_members"]],
                "evidence_refs": list(dict.fromkeys(ref for m in f["_dedup_members"]
                    for ref in _refs(m))),
            } for f in findings if len(f["_dedup_members"]) > 1],
        } for name, findings in snapshots.items()
    } if compatible else {"available": False}

    for name in STAGES:
        reason = None
        if not compatible:
            reason = compatibility_reason or "Incompatible metric contract"
        elif name == "candidates" and raw is None:
            reason = "Missing or invalid candidate registry; cannot reconstruct pre-filter predictions"
        elif p3 is None:
            reason = "Missing or invalid Phase 3 artifact"
        elif name == "confirmed" and tests is None:
            reason = "Missing or invalid Phase 4 artifact"
        elif name == "confirmed" and not provenance_available:
            reason = "Missing or invalid tool provenance log"
        if reason:
            stages[name] = unavailable_stage(reason)
            if name == "confirmed":
                diagnostics["claims"] = {"available": False, "reason": reason}
            continue
        findings = snapshots[name]
        supported = {i for i, f in enumerate(findings) if f.get("_evidence_supported")} if name == "confirmed" else None
        # Match supported claims first: an unsupported duplicate/alternative
        # cannot steal a GT entry from a genuinely proven confirmation.
        matching_input = findings if supported is None else [
            f for i, f in enumerate(findings) if i in supported
        ]
        if supported is None:
            matches = match(matching_input)
        else:
            indices = sorted(supported)
            proof_match = match_confirmed or match
            matches = {indices[i]: gt for i, gt in proof_match(matching_input).items()}
        excluded_manifest = 0
        manifest_excluded_ids: list[str] = []
        claims_diag = None
        if supported is not None:
            claims_diag = build_claim_diagnostics(findings, matches, match_confirmed or match)
            if is_manifest_incidental is not None:
                for item in claims_diag.get("claims") or []:
                    if isinstance(item, dict) and item.get("category") == "supported_outside_reference":
                        inc_id = is_manifest_incidental(item)
                        if inc_id:
                            excluded_manifest += 1
                            manifest_excluded_ids.append(str(inc_id))
                            item["incidental_manifest_id"] = str(inc_id)
                claims_diag["incidental_manifest_excluded"] = excluded_manifest
                claims_diag["incidental_manifest_excluded_ids"] = manifest_excluded_ids
        stages[name] = stage_metrics(
            findings, gt_count, matches,
            supported=supported,
            excluded_manifest_incidental=excluded_manifest,
        )
        if supported is not None:
            stages[name]["ground_truth_matches"] = len(match(findings))
            diagnostics["claims"] = claims_diag

    # One verification state per canonical candidate. Duplicate or orphan test
    # IDs cannot inflate coverage, and conflicting results remain indeterminate.
    if compatible and p3 is not None and tests is not None:
        by_id: dict[str, list[dict]] = {}
        for test in tests:
            if isinstance(test, dict):
                by_id.setdefault(str(test.get("vuln_id") or test.get("id") or ""), []).append(test)
        counts = Counter({"confirmed": 0, "refuted": 0, "inconclusive": 0, "error": 0, "not_tested": 0})
        # Verification coverage is about the actual Phase 3 queue and its
        # canonical IDs, not the separate statistical projection. Keep
        # duplicate source IDs visible here so a test linked to either real
        # queue entry is not turned into an orphan by deduplication.
        verification_findings = [f for f in (p3 or []) if isinstance(f, dict)]
        ids = Counter(str(f.get("id") or "") for f in verification_findings)
        for finding in verification_findings:
            identifier = str(finding.get("id") or "")
            entries = by_id.get(identifier, [])
            if not entries:
                state = "not_tested"
            elif not identifier or ids[identifier] != 1 or len(entries) != 1:
                state = "inconclusive"
            else:
                state = verification_state(entries[0])
            counts[state] += 1
        n = len(verification_findings)
        diagnostics["verification_population"] = n
        diagnostics["verification"] = dict(counts)
        diagnostics["verification_execution_errors"] = sum(
            (t["execution_error_count"] > 0 if type(t.get("execution_error_count")) is int
             else bool(t.get("execution_errors")) or str(t.get("status", "")).upper() in {"ERROR", "TIMEOUT"})
            for t in tests if isinstance(t, dict)
        )
        diagnostics["verification_attempt_rate"] = round((n - counts["not_tested"]) / n, 3) if n else None
        diagnostics["orphan_tests"] = sum(len(v) for k, v in by_id.items() if k not in ids)
        diagnostics["unsupported_declarations"] = sum(
            str(t.get("status") or "").upper() == "CONFIRMED" and verification_state(t) != "confirmed"
            for t in tests if isinstance(t, dict)
        )

    candidate, retained, final = (stages[name] for name in STAGES)
    diagnostics["proofs"] = {"available": final["available"], **{
        state: sum(f.get("_proof_status") == state for f in snapshots["confirmed"])
        if final["available"] else None
        for state in ("accepted", "rejected", "missing")
    }}
    if candidate["available"] and retained["available"]:
        initial = set(candidate["matched_gt_indices"])
        after = set(retained["matched_gt_indices"])
        diagnostics["true_candidates_lost_in_filter"] = len(initial - after)
        diagnostics["new_gt_matches_after_normalization"] = len(after - initial)
        diagnostics["false_predictions_removed_by_filter"] = candidate["false_positives"] - retained["false_positives"]
    if retained["available"] and final["available"]:
        before = set(retained["matched_gt_indices"])
        after = set(final["matched_gt_indices"])
        diagnostics["true_candidates_not_confirmed"] = len(before - after)
        diagnostics["true_candidate_confirmation_rate"] = round(len(before & after) / len(before), 3) if before else None
        diagnostics["cost_per_valid_confirmation"] = (
            round(total_cost / final["true_positives"], 6)
            if total_cost is not None and final["true_positives"] else None
        )
        diagnostics["turns_per_valid_confirmation"] = (
            round(total_turns / final["true_positives"], 3)
            if total_turns is not None and final["true_positives"] else None
        )
    return result
