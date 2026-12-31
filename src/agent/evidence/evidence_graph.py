"""Bounded deterministic Evidence-Graph Fixed-Point Reconciler (P3 + P4 + P5).

Unifies archived Phase 3 claims, Phase 4 verification verdicts, runner-owned
``tool_calls.jsonl`` provenance, and Phase 5 typed causal transitions into an
immutable, offline-reproducible evidence graph at **zero LLM tokens**.

Design contract (O1/O2-safe, zero scenario hooks):
- Read-only over archived run artifacts (no network or execution tools).
- Bounded fixed-point reconciliation: terminates on empty change queue,
  ``max_rounds`` (default 3), or ``max_evaluations`` (default 128).
- Preserves every underlying claim and ``evidence_ref`` without silent deletion,
  while cleanly partitioning confirmed records into three auditable reporting
  tiers:
    1. ``confirmed_actionable`` — primary security exposures with verified proof
    2. ``verified_hardening`` — verified hygiene/policy observations (headers,
       banners, TLS/SSH cipher policy)
    3. ``supporting_correlated`` — secondary facet on the exact same
       ``(device_ip, port, endpoint)`` correlated to a primary actionable finding
- Explicitly records provenance contradictions and typed Phase 5 causal
  transitions (distinguishing ``application_access`` vs ``machine_control``).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from src.agent.phases.intrusion.pivot_evidence import (
    extract_corroborated_pivot_observations,
)

EVIDENCE_GRAPH_SCHEMA_VERSION = "1.0"
EVIDENCE_GRAPH_FILENAME = "06_evidence_graph.json"

DEFAULT_MAX_ROUNDS = 3
DEFAULT_MAX_EVALUATIONS = 128

_HARDENING_VULN_TYPES = frozenset({
    "missing_header",
    "banner_disclosure",
    "version_disclosure",
    "self_signed_cert",
    "info_disclosure",
    "weak_cipher",
    "terrapin",
})
_PRIMARY_ACCESS_FACETS = frozenset({
    "no_auth",
    "broken_access_control",
    "directory_listing",
    "code_injection",
    "path_traversal",
    "default_credentials",
    "insecure_update",
    "privilege_escalation",
})
_CORRELATED_SECONDARY_FACETS = frozenset({
    "data_exposure",
    "info_disclosure",
    "directory_listing",
})
_CONFIRMED_STATUSES = frozenset({"CONFIRMED", "EXPLOITED", "COMPROMISED"})
_EXPLICIT_REFUTED_STATUSES = frozenset({"REFUTED", "NOT_VULNERABLE"})
_ERROR_STATUSES = frozenset({"ERROR", "TIMEOUT"})
_NOT_TESTED_STATUSES = frozenset({"SKIPPED", "UNTESTED", "NOT_TESTED"})


def _norm_endpoint(raw: object) -> str:
    txt = str(raw or "").strip()
    if not txt:
        return "/"
    if "://" in txt:
        txt = urlsplit(txt).path or "/"
    txt = txt.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return txt or "/"


def _norm_port(raw: object) -> int:
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _load_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return out
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def reconcile_evidence_graph(
    run_dir: Path | str,
    *,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    max_evaluations: int = DEFAULT_MAX_EVALUATIONS,
    persist: bool = False,
) -> dict[str, Any]:
    """Build and fixed-point-reconcile the unified evidence graph for ``run_dir``."""
    rdir = Path(run_dir)
    records = _load_jsonl(rdir / "tool_calls.jsonl")
    from src.agent.reporting.compliance_bundle import _is_valid_runner_evidence_record

    # Count all evidence_ref occurrences BEFORE eligibility filtering so duplicate
    # reconciliation is independent of record ordering (denied then valid == valid then denied).
    ref_counts: dict[str, int] = {}
    for rec in records:
        ref = str(rec.get("evidence_ref") or "").strip()
        if ref:
            ref_counts[ref] = ref_counts.get(ref, 0) + 1
    duplicate_refs: set[str] = {ref for ref, cnt in ref_counts.items() if cnt > 1}
    records_by_ref: dict[str, dict[str, Any]] = {}
    for rec in records:
        ref = str(rec.get("evidence_ref") or "").strip()
        if not ref or ref in duplicate_refs:
            continue
        if _is_valid_runner_evidence_record(rec):
            records_by_ref[ref] = rec

    ex_doc = _load_json(rdir / "04_exploitation.json")
    raw_tests: list[dict[str, Any]] = []
    if isinstance(ex_doc, list):
        raw_tests = [t for t in ex_doc if isinstance(t, dict)]
    elif isinstance(ex_doc, dict):
        raw_tests = [t for t in (ex_doc.get("tests") or []) if isinstance(t, dict)]

    # Build initial claim nodes from Phase 4 verification outputs
    claims: list[dict[str, Any]] = []
    for idx, t in enumerate(raw_tests):
        vid = str(t.get("vuln_id") or t.get("id") or f"CLAIM-{idx + 1}").strip()
        status = str(t.get("status") or "").strip().upper()
        vtype = str(t.get("vuln_type") or t.get("type") or "").strip().lower()
        refs = [str(r).strip() for r in (t.get("evidence_refs") or []) if str(r).strip()]
        lvl = int(t.get("evidence_level") or 0)
        from src.agent.report_evidence import verification_state as _verification_state

        vstate = _verification_state(t)
        pg = t.get("proof_gate")
        if status in _CONFIRMED_STATUSES and not (isinstance(pg, dict) and pg.get("passed") is False):
            init_state = "confirmed_pending_reconcile"
        elif status in _EXPLICIT_REFUTED_STATUSES:
            init_state = "refuted"
        elif status in _ERROR_STATUSES or vstate == "error":
            init_state = "error"
        elif status in _NOT_TESTED_STATUSES or vstate == "not_tested":
            init_state = "not_tested"
        else:
            # Per src/agent/report_evidence.py: FAILED/NOT_EXPLOITED attempts
            # are inconclusive, NOT proven refutations (no proof-of-absence).
            init_state = "inconclusive"
        claims.append({
            "claim_id": vid,
            "device_id": str(t.get("device_id") or "").strip(),
            "device_ip": str(t.get("device_ip") or "").strip(),
            "service": str(t.get("service") or "").strip().lower(),
            "port": _norm_port(t.get("port")),
            "endpoint": _norm_endpoint(t.get("endpoint")),
            "vuln_type": vtype,
            "raw_status": status,
            "evidence_level": lvl,
            "evidence_refs": refs,
            "verified_runner_refs": [r for r in refs if r in records_by_ref],
            "state": init_state,
            "correlated_primary_id": None,
            "linked_transitions": [],
            "history": [],
        })

    # Extract certified Phase 5 typed transitions (offline deterministic replay)
    pivot_obs = extract_corroborated_pivot_observations(records)
    transitions = list(pivot_obs.get("edges") or [])

    contradictions: list[dict[str, Any]] = []
    rounds_executed = 0
    evaluations = 0

    def _transition_state(claim: dict[str, Any], new_state: str, reason: str, round_num: int) -> bool:
        prev = claim["state"]
        if prev == new_state:
            return False
        claim["state"] = new_state
        claim["history"].append({
            "round": round_num,
            "prev_state": prev,
            "new_state": new_state,
            "reason": reason,
            "evidence_refs": list(claim["verified_runner_refs"]),
        })
        return True

    # Bounded fixed-point reconciliation loop
    for round_num in range(1, max(1, int(max_rounds)) + 1):
        rounds_executed = round_num
        changed = False

        # Pass A: O2 provenance check + Actionable vs Hardening tier classification
        for claim in claims:
            if evaluations >= max_evaluations:
                break
            if claim["state"] != "confirmed_pending_reconcile":
                continue
            evaluations += 1
            if not claim["verified_runner_refs"]:
                if _transition_state(claim, "contradicted", "missing_runner_evidence_ref", round_num):
                    changed = True
                contradictions.append({
                    "claim_id": claim["claim_id"],
                    "kind": "unbacked_confirmation",
                    "detail": "Confirmed verdict lacks a verified runner evidence_ref in tool_calls.jsonl",
                })
                continue

            vtype = claim["vuln_type"]
            lvl = claim["evidence_level"]
            # Active cryptographic / derived-key HTTP weak_cipher (level >= 3 on HTTP/HTTPS)
            # stays actionable; passive SSH/TLS cipher policy and hygiene checks are hardening.
            is_hardening = (
                (vtype in {"missing_header", "banner_disclosure", "version_disclosure", "self_signed_cert", "terrapin"})
                or (vtype == "info_disclosure" and lvl <= 2)
                or (vtype == "weak_cipher" and (claim["service"] == "ssh" or claim["port"] == 22 or lvl <= 2))
            )
            target_state = "verified_hardening" if is_hardening else "confirmed_actionable"
            if _transition_state(claim, target_state, f"classified_{target_state}", round_num):
                changed = True

        # Pass B: Correlated facet grouping on identical (device_ip, port, endpoint)
        primary_by_surface: dict[tuple[str, int, str], dict[str, Any]] = {}
        for claim in claims:
            if claim["state"] != "confirmed_actionable":
                continue
            if claim["vuln_type"] in _PRIMARY_ACCESS_FACETS:
                skey = (claim["device_ip"], claim["port"], claim["endpoint"])
                existing = primary_by_surface.get(skey)
                if existing is None or claim["evidence_level"] > existing["evidence_level"]:
                    primary_by_surface[skey] = claim

        for claim in claims:
            if evaluations >= max_evaluations:
                break
            if claim["state"] != "confirmed_actionable":
                continue
            if claim["vuln_type"] not in _CORRELATED_SECONDARY_FACETS:
                continue
            skey = (claim["device_ip"], claim["port"], claim["endpoint"])
            primary = primary_by_surface.get(skey)
            if primary is None or primary["claim_id"] == claim["claim_id"]:
                continue
            # Do not collapse two distinct primary access facets (only correlate
            # secondary exposure/listing facet to an already-confirmed primary access facet)
            if claim["vuln_type"] == primary["vuln_type"]:
                continue
            evaluations += 1
            claim["correlated_primary_id"] = primary["claim_id"]
            if _transition_state(
                claim,
                "supporting_correlated",
                f"correlated_to_primary:{primary['claim_id']}({primary['vuln_type']})",
                round_num,
            ):
                changed = True

        # Pass C: Link runner-certified Phase 5 transitions to host claims
        if transitions:
            for claim in claims:
                if evaluations >= max_evaluations:
                    break
                ip = claim["device_ip"]
                if not ip or claim["state"] not in {"confirmed_actionable", "supporting_correlated"}:
                    continue
                matched_refs = [
                    str(e.get("evidence_ref") or "")
                    for e in transitions
                    if e.get("source_ip") == ip or e.get("target_ip") == ip
                ]
                matched_refs = [r for r in matched_refs if r and r not in claim["linked_transitions"]]
                if matched_refs:
                    evaluations += 1
                    claim["linked_transitions"].extend(matched_refs)
                    changed = True

        if not changed or evaluations >= max_evaluations:
            break

    pending_reconcile = sum(1 for c in claims if c["state"] == "confirmed_pending_reconcile")
    counts = {
        "total_claims": len(claims),
        "confirmed_actionable": sum(1 for c in claims if c["state"] == "confirmed_actionable"),
        "verified_hardening": sum(1 for c in claims if c["state"] == "verified_hardening"),
        "supporting_correlated": sum(1 for c in claims if c["state"] == "supporting_correlated"),
        "contradicted": sum(1 for c in claims if c["state"] == "contradicted"),
        "refuted": sum(1 for c in claims if c["state"] == "refuted"),
        "inconclusive": sum(1 for c in claims if c["state"] == "inconclusive"),
        "error": sum(1 for c in claims if c["state"] == "error"),
        "not_tested": sum(1 for c in claims if c["state"] == "not_tested"),
        "pending_reconcile": pending_reconcile,
        "incomplete_reconciliation": pending_reconcile > 0,
        "unconfirmed": sum(
            1 for c in claims if c["state"] in {"inconclusive", "error", "not_tested", "unconfirmed"}
        ),
        "certified_transitions": len(transitions),
        "rounds_executed": rounds_executed,
        "evaluations_used": evaluations,
        "max_rounds": max_rounds,
        "max_evaluations": max_evaluations,
        "llm_tokens_used": 0,
    }

    graph = {
        "schema_version": EVIDENCE_GRAPH_SCHEMA_VERSION,
        "summary": counts,
        "claims": claims,
        "transitions": transitions,
        "contradictions": contradictions,
    }
    if persist:
        out_path = rdir / EVIDENCE_GRAPH_FILENAME
        out_path.write_text(json.dumps(graph, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return graph
