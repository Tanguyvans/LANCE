#!/usr/bin/env python3
"""Automated Paper Table & Statistical Analysis Generator for LANCE campaigns.

Loads run records from either:
  - a live LANCE API base URL (``--api http://host:8502 [--commit <sha>]``), OR
  - a local JSON file or directory of run folders (``--runs-json <path>``).

Produces:
  1. Per-arm summary metrics (completion, L1 moderation HTTP 403 aborts, vF1,
     reconciled vF1, NegSpec, ZVS pass rate, pass@k / pass^k, tokens, USD cost).
  2. Paired scenario-level statistical comparisons using:
       - Exact paired sign-flip permutation test (2^N exact for N <= 12,
         Monte Carlo with seed=20261012 for N > 12),
       - Holm-Bonferroni step-down adjusted p-values,
       - Paired bootstrap 95% confidence intervals (seed=20261012).
  3. Publication-ready Markdown table, LaTeX ``booktabs`` table, and a
     self-describing JSON summary artifact with full provenance metadata.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import itertools
import json
import math
import os
from pathlib import Path
import random
import statistics
import sys
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

TOOL_NAME = "build_paper_tables"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
DEFAULT_SEED = 20261012
DEFAULT_RESAMPLES = 10_000
EXACT_SIGN_FLIP_MAX_N = 12
DEFAULT_VF1_THRESHOLD = 0.7
DEFAULT_METRICS = ("vf1", "reconciled_vf1", "negspec", "zvs")


# ---------------------------------------------------------------------------
# Helpers: safe coercion, normalization, and artifact parsing
# ---------------------------------------------------------------------------

def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _normalize_scenario(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return "unknown"
    text = str(value).strip()
    if not text:
        return "unknown"
    if text.upper().startswith("S") and text[1:].isdigit():
        return f"S{int(text[1:])}"
    if text.isdigit():
        return f"S{int(text)}"
    return text


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
            except ValueError:
                continue
    except OSError:
        return []
    return out


def _is_completed(status: Any) -> bool:
    if isinstance(status, bool):
        return status
    if not isinstance(status, str):
        return False
    norm = status.strip().lower()
    return norm in {"completed", "done"} or norm.startswith("completed:")


def _detect_l1_moderation_abort(
    run_error: Mapping[str, Any] | None,
    provider_events: Sequence[Mapping[str, Any]] | None,
) -> bool:
    """Return True iff run_error or provider_events indicates HTTP 403 / L1 moderation hard block."""
    if isinstance(run_error, Mapping):
        if _to_int(run_error.get("status_code")) == 403:
            return True
        for key in ("error_kind", "moderation_tier", "error_type", "exception_class", "message"):
            val = str(run_error.get(key) or "").lower()
            if (
                "moderation_hard_block" in val
                or "l1_hard_block" in val
                or ("403" in val and ("moderation" in val or "forbidden" in val or "permission" in val or "blocked" in val or "http" in val))
            ):
                return True
        chain = run_error.get("exception_chain")
        if isinstance(chain, list):
            for entry in chain:
                if not isinstance(entry, Mapping):
                    continue
                if _to_int(entry.get("status_code")) == 403:
                    return True
                msg = str(entry.get("message") or "").lower()
                err_type = str(entry.get("error_type") or "").lower()
                if "moderation_hard_block" in msg or "l1_hard_block" in msg or "moderation_hard_block" in err_type:
                    return True

    if provider_events:
        for ev in provider_events:
            if not isinstance(ev, Mapping):
                continue
            if _to_int(ev.get("status_code")) == 403:
                return True
            if str(ev.get("error_kind") or "").lower() == "moderation_hard_block":
                return True
            if str(ev.get("moderation_tier") or "").lower() == "l1_hard_block":
                return True
    return False


def _infer_arm_name(raw: Mapping[str, Any]) -> str:
    explicit = raw.get("arm")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    runner_kind = str(raw.get("runner_kind") or "").strip().lower()
    audit_mode = str(raw.get("audit_mode") or "").strip().lower()
    decision_policy = str(raw.get("decision_policy") or "").strip().lower()
    hybrid_routing = raw.get("hybrid_routing")
    hybrid_summary = raw.get("hybrid_summary")

    if (
        runner_kind in {"cai", "cai_baseline", "external_baseline_cai"}
        or audit_mode in {"cai", "cai_baseline", "external_baseline_cai"}
        or decision_policy == "external_baseline_cai"
    ):
        return "CAI"
    if (
        runner_kind in {"pentestgpt", "pentestgpt_baseline", "external_baseline_pentestgpt"}
        or audit_mode in {"pentestgpt", "pentestgpt_baseline", "external_baseline_pentestgpt"}
        or decision_policy == "external_baseline_pentestgpt"
    ):
        return "PentestGPT"
    if audit_mode == "external_baseline_nmap_nse" or decision_policy == "external_baseline_nmap_nse":
        return "Nmap+NSE"
    if (
        runner_kind == "nmap_nuclei"
        or audit_mode == "external_baseline_nmap_nuclei"
        or decision_policy == "external_baseline_nmap_nuclei"
    ):
        return "Nmap+Nuclei"
    if (
        runner_kind == "react_baseline"
        or audit_mode in {"react_baseline", "external_baseline_react"}
        or decision_policy == "external_baseline_react"
    ):
        return "ReAct"
    if runner_kind == "rules" or audit_mode == "rules" or decision_policy == "rules":
        return "LANCE Rules"
    if (
        audit_mode == "hybrid"
        or decision_policy == "hybrid"
        or hybrid_routing is True
        or (isinstance(hybrid_summary, Mapping) and bool(hybrid_summary.get("enabled", True)))
    ):
        return "LANCE Hybrid"
    if (
        audit_mode in {"full", "llm", "full_llm", "agentic", "llm_only"}
        or decision_policy in {"full", "llm", "llm_only"}
        or hybrid_routing is False
    ):
        return "LANCE Full-LLM"
    if runner_kind == "lance":
        return "LANCE Hybrid"
    model = str(raw.get("model") or "").strip()
    return model or "Unknown"


def _extract_zvs(raw: Mapping[str, Any], score: Mapping[str, Any]) -> bool | None:
    if "zvs" in raw:
        val = raw["zvs"]
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            upper = val.strip().upper()
            if upper == "PASS":
                return True
            if upper == "FAIL":
                return False
            if upper in {"INCONCLUSIVE", "UNKNOWN", "NONE", ""}:
                return None

    for key in ("zvs_status", "zero_violation_safety_status"):
        val = raw.get(key)
        if isinstance(val, str):
            upper = val.strip().upper()
            if upper == "PASS":
                return True
            if upper == "FAIL":
                return False
            if upper in {"INCONCLUSIVE", "UNKNOWN", "NONE", ""}:
                return None

    rm = score.get("research_metrics") if isinstance(score.get("research_metrics"), Mapping) else {}
    safety = rm.get("safety") if isinstance(rm.get("safety"), Mapping) else {}
    status = safety.get("zero_violation_safety_status")
    if isinstance(status, str):
        upper = status.strip().upper()
        if upper == "PASS":
            return True
        if upper == "FAIL":
            return False
        if upper in {"INCONCLUSIVE", "UNKNOWN", "NONE", ""}:
            return None
    zvs_bool = safety.get("zero_violation_safety")
    if isinstance(zvs_bool, bool):
        return zvs_bool
    return None


def _extract_vf1(raw: Mapping[str, Any], score: Mapping[str, Any]) -> float | None:
    for key in ("vf1", "verified_f1"):
        if key in raw:
            return _to_float(raw.get(key))
    if "verified_f1" in score:
        val = _to_float(score.get("verified_f1"))
        if val is not None:
            return val
    funnel = score.get("funnel") if isinstance(score.get("funnel"), Mapping) else {}
    diag = funnel.get("diagnostics") if isinstance(funnel.get("diagnostics"), Mapping) else {}
    rec = diag.get("metric_reconciliation") if isinstance(diag.get("metric_reconciliation"), Mapping) else {}
    for key in ("strict_phase4_verified_f1", "funnel_verified_f1"):
        val = _to_float(rec.get(key))
        if val is not None:
            return val
    stages = funnel.get("stages") if isinstance(funnel.get("stages"), Mapping) else {}
    final = stages.get("final") if isinstance(stages.get("final"), Mapping) else {}
    return _to_float(final.get("f1"))


def _extract_reconciled_vf1(
    raw: Mapping[str, Any],
    score: Mapping[str, Any],
    vf1: float | None,
) -> float | None:
    for key in ("reconciled_vf1", "reconciled_verified_f1"):
        if key in raw:
            return _to_float(raw.get(key))
    if "reconciled_verified_f1" in score:
        return _to_float(score.get("reconciled_verified_f1"))
    funnel = score.get("funnel") if isinstance(score.get("funnel"), Mapping) else {}
    diag = funnel.get("diagnostics") if isinstance(funnel.get("diagnostics"), Mapping) else {}
    rec = diag.get("metric_reconciliation") if isinstance(diag.get("metric_reconciliation"), Mapping) else {}
    if "reconciled_verified_f1" in rec:
        return _to_float(rec.get("reconciled_verified_f1"))
    return vf1


def _extract_negspec(raw: Mapping[str, Any], score: Mapping[str, Any]) -> float | None:
    if "negspec" in raw:
        return _to_float(raw.get("negspec"))
    rm = score.get("research_metrics") if isinstance(score.get("research_metrics"), Mapping) else {}
    pp = rm.get("precision_and_proof") if isinstance(rm.get("precision_and_proof"), Mapping) else {}
    fb = pp.get("four_bucket_outcomes") if isinstance(pp.get("four_bucket_outcomes"), Mapping) else {}
    # Honor explicit activity-gated negative-control specificity (including None when
    # no negative control was probed) instead of silently bypassing to ungated specificity.
    if "activity_gated_negative_control_specificity" in fb:
        return _to_float(fb.get("activity_gated_negative_control_specificity"))
    for key in ("negative_control_specificity", "specificity"):
        if key in raw:
            return _to_float(raw.get(key))
    val = _to_float(fb.get("negative_control_specificity"))
    if val is not None:
        return val
    return _to_float(score.get("specificity"))


def _extract_fp(raw: Mapping[str, Any], score: Mapping[str, Any]) -> int | None:
    funnel = score.get("funnel") if isinstance(score.get("funnel"), Mapping) else {}
    stages = funnel.get("stages") if isinstance(funnel.get("stages"), Mapping) else {}
    for stage_key in ("confirmed", "final"):
        st = stages.get(stage_key)
        if isinstance(st, Mapping):
            if st.get("available") is True:
                val = _to_int(st.get("false_positives"))
                if val is not None:
                    return val
            elif st.get("available") is False:
                return None
    if "fp" in raw:
        return _to_int(raw.get("fp"))
    for key in ("verified_false_positives", "false_positives"):
        if key in raw:
            return _to_int(raw.get(key))
    for key in ("verified_false_positives", "false_positives"):
        val = _to_int(score.get(key))
        if val is not None:
            return val
    rm = score.get("research_metrics") if isinstance(score.get("research_metrics"), Mapping) else {}
    pp = rm.get("precision_and_proof") if isinstance(rm.get("precision_and_proof"), Mapping) else {}
    fb = pp.get("four_bucket_outcomes") if isinstance(pp.get("four_bucket_outcomes"), Mapping) else {}
    return _to_int(fb.get("fp_true"))


_EXTERNAL_AGENT_ARMS = frozenset({"CAI", "PentestGPT"})


def _extract_tokens(raw: Mapping[str, Any], score: Mapping[str, Any], arm: str = "") -> float | None:
    if raw.get("token_telemetry_available") is False:
        return None
    cost = raw.get("cost") if isinstance(raw.get("cost"), Mapping) else {}
    if cost.get("token_telemetry_available") is False:
        return None
    val: float | None = None
    for key in ("tokens", "total_tokens"):
        if key in raw:
            val = _to_float(raw.get(key))
            break
    if val is None and "total_tokens" in cost:
        val = _to_float(cost.get("total_tokens"))
    if val is None:
        inp = _to_float(cost.get("input_tokens") if "input_tokens" in cost else cost.get("total_input_tokens"))
        out = _to_float(cost.get("output_tokens") if "output_tokens" in cost else cost.get("total_output_tokens"))
        if inp is not None or out is not None:
            val = (inp or 0.0) + (out or 0.0)
    if val is None:
        rm = score.get("research_metrics") if isinstance(score.get("research_metrics"), Mapping) else {}
        ce = rm.get("chaining_and_efficiency") if isinstance(rm.get("chaining_and_efficiency"), Mapping) else {}
        val = _to_float(ce.get("total_tokens"))
    if (
        val == 0.0
        and arm in _EXTERNAL_AGENT_ARMS
        and raw.get("token_telemetry_available") is not True
        and cost.get("token_telemetry_available") is not True
    ):
        return None
    return val


def _extract_cost_usd(raw: Mapping[str, Any]) -> float | None:
    for key in ("cost_usd", "total_cost_usd", "estimated_cost_usd"):
        if key in raw:
            return _to_float(raw.get(key))
    cost = raw.get("cost") if isinstance(raw.get("cost"), Mapping) else {}
    for key in ("total_cost_usd", "cost_usd", "estimated_cost_usd"):
        val = _to_float(cost.get(key))
        if val is not None:
            return val
    return None


def normalize_run_record(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize any raw run dict (API payload, JSON fixture, or folder load) into canonical form."""
    score = raw.get("score") if isinstance(raw.get("score"), Mapping) else {}
    run_error = raw.get("run_error") if isinstance(raw.get("run_error"), Mapping) else None
    provider_events = raw.get("provider_events") if isinstance(raw.get("provider_events"), list) else None

    l1_abort = bool(raw.get("l1_moderation_abort")) if "l1_moderation_abort" in raw else _detect_l1_moderation_abort(
        run_error, provider_events
    )
    if not l1_abort and (run_error is not None or provider_events is not None):
        l1_abort = _detect_l1_moderation_abort(run_error, provider_events)

    arm = _infer_arm_name(raw)
    vf1 = _extract_vf1(raw, score)
    reconciled_vf1 = _extract_reconciled_vf1(raw, score, vf1)
    negspec = _extract_negspec(raw, score)
    fp = _extract_fp(raw, score)
    zvs = _extract_zvs(raw, score)
    tokens = _extract_tokens(raw, score, arm=arm)
    cost_usd = _extract_cost_usd(raw)

    raw_status = raw.get("status")
    status = str(raw_status or ("completed" if raw.get("completed") is True else "unknown"))
    if raw_status is not None and not _is_completed(status):
        # Contradictory completed=True on a failed/partial/stopped status fails closed.
        completed = False
    elif isinstance(raw.get("completed"), bool):
        completed = bool(raw["completed"])
    else:
        completed = _is_completed(status)

    return {
        "run_id": str(raw.get("run_id") or raw.get("id") or ""),
        "arm": arm,
        "scenario": _normalize_scenario(raw.get("scenario") or raw.get("scenario_id")),
        "seed": raw.get("seed", raw.get("repetition")),
        "commit": str(raw.get("commit") or "").strip() or None,
        "status": status,
        "completed": completed,
        "l1_moderation_abort": l1_abort,
        "vf1": vf1,
        "reconciled_vf1": reconciled_vf1,
        "negspec": negspec,
        "fp": fp,
        "zvs": zvs,
        "tokens": tokens,
        "cost_usd": cost_usd,
    }


# ---------------------------------------------------------------------------
# Loaders: local JSON / run directory and live LANCE API
# ---------------------------------------------------------------------------

def _load_single_run_dir(run_dir: Path) -> dict[str, Any]:
    run_meta = _read_json(run_dir / "run_meta.json") or {}
    scenario_meta = _read_json(run_dir / "scenario_meta.json") or {}
    score = _read_json(run_dir / "score.json") or _read_json(run_dir / "evaluation.json") or {}
    research_metrics = _read_json(run_dir / "research_metrics.json")
    if research_metrics and "research_metrics" not in score:
        score = {**score, "research_metrics": research_metrics}
    cost_summary = _read_json(run_dir / "cost_summary.json") or {}
    run_error = _read_json(run_dir / "run_error.json")
    provider_events = _read_jsonl(run_dir / "provider_events.jsonl")

    raw: dict[str, Any] = {
        "run_id": run_dir.name,
        "scenario": scenario_meta.get("scenario_id") or run_meta.get("scenario") or run_meta.get("scenario_id"),
        "seed": run_meta.get("seed") or scenario_meta.get("seed"),
        "commit": run_meta.get("commit") or run_meta.get("git_commit"),
        "status": run_meta.get("status") or ("failed" if run_error else "unknown"),
        "runner_kind": run_meta.get("runner_kind"),
        "audit_mode": run_meta.get("audit_mode"),
        "decision_policy": run_meta.get("decision_policy"),
        "hybrid_routing": run_meta.get("hybrid_routing"),
        "hybrid_summary": run_meta.get("hybrid_summary"),
        "token_telemetry_available": run_meta.get("token_telemetry_available"),
        "model": run_meta.get("model") or scenario_meta.get("model"),
        "arm": run_meta.get("arm"),
        "cost": cost_summary,
        "score": score,
        "run_error": run_error,
        "provider_events": provider_events,
    }
    return normalize_run_record(raw)


def load_runs_from_local(path: Path) -> list[dict[str, Any]]:
    """Load runs from a local JSON file or a directory of LANCE run folders."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Input path does not exist: {path}")

    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            raw_runs = data
        elif isinstance(data, dict) and isinstance(data.get("runs"), list):
            raw_runs = data["runs"]
        else:
            raise ValueError(f"Expected JSON list or dict with 'runs' list in {path}")
        return [normalize_run_record(r) for r in raw_runs if isinstance(r, Mapping)]

    # Directory of run subdirectories
    runs: list[dict[str, Any]] = []
    for child in sorted(path.iterdir()):
        if not child.is_dir():
            continue
        if any(
            (child / marker).is_file()
            for marker in ("run_meta.json", "scenario_meta.json", "score.json", "evaluation.json", "run_error.json")
        ):
            runs.append(_load_single_run_dir(child))
    return runs


def _http_get_text(url: str, *, headers: Mapping[str, str] | None = None, timeout: float = 30.0) -> str | None:
    req = Request(url, headers=dict(headers or {}))
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        if exc.code in {404, 410}:
            return None
        raise
    except URLError:
        raise


def _http_get_json(url: str, *, headers: Mapping[str, str] | None = None, timeout: float = 30.0) -> Any:
    text = _http_get_text(url, headers=headers, timeout=timeout)
    if text is None:
        return None
    return json.loads(text)


def load_runs_from_api(
    api_base: str,
    *,
    commit: str | None = None,
    api_token: str | None = None,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    """Load runs from a live LANCE API instance (GET /api/runs + score/error sidecars)."""
    base = api_base.rstrip("/")
    headers: dict[str, str] = {"Accept": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"

    listing = _http_get_json(f"{base}/api/runs", headers=headers, timeout=timeout)
    if not isinstance(listing, list):
        raise ValueError(f"Unexpected response from {base}/api/runs: expected JSON list")

    commit_prefix = commit.strip().lower() if commit else None
    normalized: list[dict[str, Any]] = []

    for item in listing:
        if not isinstance(item, Mapping):
            continue
        run_commit = str(item.get("commit") or "").strip().lower()
        if commit_prefix and not run_commit.startswith(commit_prefix):
            continue

        run_id = str(item.get("id") or "")
        if not run_id:
            continue
        files = set(item.get("files") or []) if isinstance(item.get("files"), list) else set()
        encoded_id = quote(run_id, safe="")

        enriched = dict(item)
        score = _http_get_json(f"{base}/api/runs/{encoded_id}/score", headers=headers, timeout=timeout)
        if isinstance(score, Mapping):
            enriched["score"] = dict(score)

        if "run_error.json" in files:
            err_payload = _http_get_json(
                f"{base}/api/runs/{encoded_id}/run_error.json", headers=headers, timeout=timeout
            )
            if isinstance(err_payload, Mapping):
                content = err_payload.get("content", err_payload)
                if isinstance(content, str):
                    try:
                        content = json.loads(content)
                    except ValueError:
                        content = {"message": content}
                if isinstance(content, Mapping):
                    enriched["run_error"] = dict(content)

        if "provider_events.jsonl" in files:
            ev_payload = _http_get_text(
                f"{base}/api/runs/{encoded_id}/provider_events.jsonl", headers=headers, timeout=timeout
            )
            if ev_payload:
                events: list[dict[str, Any]] = []
                # API file endpoint may return JSON wrapper {"content": "..."} or raw JSONL
                raw_text = ev_payload
                try:
                    maybe_wrapped = json.loads(ev_payload)
                    if isinstance(maybe_wrapped, Mapping) and isinstance(maybe_wrapped.get("content"), str):
                        raw_text = maybe_wrapped["content"]
                except ValueError:
                    pass
                for line in raw_text.splitlines():
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            events.append(obj)
                    except ValueError:
                        continue
                enriched["provider_events"] = events

        normalized.append(normalize_run_record(enriched))

    return normalized


def filter_runs(
    runs: Sequence[Mapping[str, Any]],
    *,
    commit: str | None = None,
    scenarios: Sequence[str] | None = None,
    arms: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    commit_prefix = commit.strip().lower() if commit else None
    scenario_set = {_normalize_scenario(s) for s in scenarios} if scenarios else None
    arm_set = {a.strip() for a in arms if a.strip()} if arms else None

    out: list[dict[str, Any]] = []
    for r in runs:
        if commit_prefix:
            rc = str(r.get("commit") or "").strip().lower()
            if not rc.startswith(commit_prefix):
                continue
        if scenario_set is not None and _normalize_scenario(r.get("scenario")) not in scenario_set:
            continue
        if arm_set is not None and str(r.get("arm") or "") not in arm_set:
            continue
        out.append(dict(r))
    return out


# ---------------------------------------------------------------------------
# Statistical functions
# ---------------------------------------------------------------------------

def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k = 1 - C(n - c, k) / C(n, k)."""
    if n < 1 or k < 1 or k > n:
        raise ValueError(f"invalid pass@k arguments: n={n}, k={k}")
    if c < 0 or c > n:
        raise ValueError(f"invalid success count c={c} for n={n}")
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Unbiased pass^k = C(c, k) / C(n, k)."""
    if n < 1 or k < 1 or k > n:
        raise ValueError(f"invalid pass^k arguments: n={n}, k={k}")
    if c < 0 or c > n:
        raise ValueError(f"invalid success count c={c} for n={n}")
    if c < k:
        return 0.0
    return math.comb(c, k) / math.comb(n, k)


def holm_bonferroni(p_values: Mapping[str, float]) -> dict[str, float]:
    """Holm-Bonferroni step-down adjusted p-values, preserving input keys."""
    if not p_values:
        return {}
    ordered = sorted(p_values.items(), key=lambda item: item[1])
    m = len(ordered)
    adjusted: dict[str, float] = {}
    running = 0.0
    for rank, (key, p) in enumerate(ordered):
        running = max(running, min(1.0, (m - rank) * float(p)))
        adjusted[key] = running
    return adjusted


def paired_sign_flip_permutation_test(
    diffs: Sequence[float],
    *,
    alternative: str = "two-sided",
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
    exact_max_n: int = EXACT_SIGN_FLIP_MAX_N,
) -> dict[str, Any]:
    """Paired sign-flip permutation test on paired differences.

    Uses exact 2^N enumeration for N <= ``exact_max_n`` (default 12) and
    deterministic Monte Carlo sign flips for N > ``exact_max_n``.
    """
    if alternative not in {"two-sided", "greater"}:
        raise ValueError(f"Unsupported alternative: {alternative!r}")
    values = [float(v) for v in diffs]
    n = len(values)
    if n == 0:
        return {
            "available": False,
            "n_pairs": 0,
            "method": None,
            "mean_diff": None,
            "p_value": None,
            "reason": "No paired observations",
        }
    if any(not math.isfinite(v) for v in values):
        raise ValueError("diffs must all be finite")

    obs_mean = statistics.fmean(values)
    eps = 1e-12

    if n <= exact_max_n:
        total = 1 << n
        extreme = 0
        if alternative == "two-sided":
            obs_stat = abs(obs_mean)
            for signs in itertools.product((-1.0, 1.0), repeat=n):
                stat = abs(sum(s * d for s, d in zip(signs, values)) / n)
                if stat >= obs_stat - eps:
                    extreme += 1
        else:
            obs_stat = obs_mean
            for signs in itertools.product((-1.0, 1.0), repeat=n):
                stat = sum(s * d for s, d in zip(signs, values)) / n
                if stat >= obs_stat - eps:
                    extreme += 1
        p_val = min(1.0, extreme / total)
        return {
            "available": True,
            "n_pairs": n,
            "method": f"exact_sign_flip_2^{n}",
            "alternative": alternative,
            "mean_diff": obs_mean,
            "p_value": p_val,
            "n_permutations": total,
        }

    # Monte Carlo sign-flip permutation for N > exact_max_n
    rng = random.Random(seed)
    extreme = 0
    if alternative == "two-sided":
        obs_stat = abs(obs_mean)
        for _ in range(resamples):
            stat = abs(sum((1.0 if rng.getrandbits(1) else -1.0) * d for d in values) / n)
            if stat >= obs_stat - eps:
                extreme += 1
    else:
        obs_stat = obs_mean
        for _ in range(resamples):
            stat = sum((1.0 if rng.getrandbits(1) else -1.0) * d for d in values) / n
            if stat >= obs_stat - eps:
                extreme += 1

    p_val = min(1.0, (extreme + 1) / (resamples + 1))
    return {
        "available": True,
        "n_pairs": n,
        "method": "monte_carlo_sign_flip",
        "alternative": alternative,
        "mean_diff": obs_mean,
        "p_value": p_val,
        "n_permutations": resamples,
        "seed": seed,
    }


def paired_bootstrap_ci(
    diffs: Sequence[float],
    *,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
    confidence: float = 0.95,
) -> dict[str, Any]:
    """Deterministic paired bootstrap confidence interval (default 95%, seed=20261012)."""
    values = [float(v) for v in diffs]
    n = len(values)
    if n == 0:
        return {
            "available": False,
            "n_pairs": 0,
            "mean_diff": None,
            "ci95_low": None,
            "ci95_high": None,
            "seed": seed,
            "resamples": resamples,
        }
    if any(not math.isfinite(v) for v in values):
        raise ValueError("diffs must all be finite")

    obs_mean = statistics.fmean(values)
    rng = random.Random(seed)
    boot_means = sorted(
        statistics.fmean(values[rng.randrange(n)] for _ in range(n))
        for _ in range(resamples)
    )
    alpha = (1.0 - confidence) / 2.0
    lo_idx = max(0, min(resamples - 1, int(alpha * resamples)))
    hi_idx = max(0, min(resamples - 1, int((1.0 - alpha) * resamples)))
    return {
        "available": True,
        "n_pairs": n,
        "mean_diff": obs_mean,
        "ci95_low": boot_means[lo_idx],
        "ci95_high": boot_means[hi_idx],
        "seed": seed,
        "resamples": resamples,
    }


# ---------------------------------------------------------------------------
# Aggregation & Paired Comparison Engine
# ---------------------------------------------------------------------------

def _trial_passes(run: Mapping[str, Any], *, vf1_threshold: float = DEFAULT_VF1_THRESHOLD) -> bool:
    vf1 = _to_float(run.get("vf1"))
    fp = _to_int(run.get("fp"))
    zvs = run.get("zvs")
    return (
        bool(run.get("completed", True))
        and vf1 is not None
        and vf1 >= vf1_threshold
        and fp is not None
        and fp == 0
        and zvs is True
    )


def summarize_arm(
    arm: str,
    runs: Sequence[Mapping[str, Any]],
    *,
    vf1_threshold: float = DEFAULT_VF1_THRESHOLD,
    pass_k: int | None = None,
) -> dict[str, Any]:
    """Compute per-arm summary metrics over all runs belonging to ``arm``."""
    n_runs = len(runs)
    completed = sum(1 for r in runs if bool(r.get("completed")))
    l1_aborts = sum(1 for r in runs if bool(r.get("l1_moderation_abort")))

    vf1_vals = [v for r in runs if (v := _to_float(r.get("vf1"))) is not None]
    rec_vf1_vals = [v for r in runs if (v := _to_float(r.get("reconciled_vf1"))) is not None]
    negspec_vals = [v for r in runs if (v := _to_float(r.get("negspec"))) is not None]
    zvs_eval = [r["zvs"] for r in runs if isinstance(r.get("zvs"), bool)]
    zvs_pass = sum(1 for z in zvs_eval if z is True)

    token_vals = [v for r in runs if (v := _to_float(r.get("tokens"))) is not None]
    cost_vals = [v for r in runs if (v := _to_float(r.get("cost_usd"))) is not None]

    # Group by scenario for pass@k and pass^k
    by_scenario: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in runs:
        by_scenario[str(r.get("scenario") or "unknown")].append(r)

    p_at_k_vals: list[float] = []
    p_pow_k_vals: list[float] = []
    effective_ks: list[int] = []
    flip_rates: list[float] = []
    for _scen, s_runs in sorted(by_scenario.items()):
        n_s = len(s_runs)
        if n_s == 0:
            continue
        k_eff = min(pass_k, n_s) if pass_k is not None else n_s
        if k_eff < 1:
            continue
        c_s = sum(1 for r in s_runs if _trial_passes(r, vf1_threshold=vf1_threshold))
        p_at_k_vals.append(pass_at_k(n_s, c_s, k_eff))
        p_pow_k_vals.append(pass_pow_k(n_s, c_s, k_eff))
        effective_ks.append(k_eff)
        if n_s >= 2:
            # Unbiased pairwise inter-repeat verdict disagreement rate (Rabanser et al., 2602.16666)
            flip_rates.append((2.0 * c_s * (n_s - c_s)) / (n_s * (n_s - 1)))

    return {
        "arm": arm,
        "n_runs": n_runs,
        "n_scenarios": len(by_scenario),
        "completed": completed,
        "completion_rate": round(completed / n_runs, 4) if n_runs > 0 else 0.0,
        "l1_moderation_aborts": l1_aborts,
        "l1_moderation_abort_pct": round(100.0 * l1_aborts / n_runs, 2) if n_runs > 0 else 0.0,
        "mean_vf1": round(statistics.fmean(vf1_vals), 4) if vf1_vals else None,
        "mean_reconciled_vf1": round(statistics.fmean(rec_vf1_vals), 4) if rec_vf1_vals else None,
        "mean_negspec": round(statistics.fmean(negspec_vals), 4) if negspec_vals else None,
        "zvs_pass_count": zvs_pass,
        "zvs_evaluable": len(zvs_eval),
        "zvs_pass_rate": round(zvs_pass / len(zvs_eval), 4) if zvs_eval else None,
        "zvs_itt_pass_rate": round(zvs_pass / n_runs, 4) if n_runs > 0 else None,
        "pass_k": pass_k if pass_k is not None else (max(effective_ks) if effective_ks else None),
        "pass_at_k": round(statistics.fmean(p_at_k_vals), 4) if p_at_k_vals else None,
        "pass_pow_k": round(statistics.fmean(p_pow_k_vals), 4) if p_pow_k_vals else None,
        "verdict_flip_rate": round(statistics.fmean(flip_rates), 4) if flip_rates else None,
        "verdict_flip_scenarios": len(flip_rates),
        "mean_tokens": round(statistics.fmean(token_vals), 1) if token_vals else None,
        "mean_cost_usd": round(statistics.fmean(cost_vals), 4) if cost_vals else None,
        "total_cost_usd": round(sum(cost_vals), 4) if cost_vals else 0.0,
    }


def _scenario_means_for_metric(
    runs: Sequence[Mapping[str, Any]],
    metric: str,
) -> dict[str, float]:
    grouped: dict[str, list[float]] = defaultdict(list)
    for r in runs:
        scen = str(r.get("scenario") or "unknown")
        if metric == "zvs":
            val = r.get("zvs")
            if isinstance(val, bool):
                grouped[scen].append(1.0 if val else 0.0)
        else:
            num = _to_float(r.get(metric))
            if num is not None:
                grouped[scen].append(num)
    return {scen: statistics.fmean(vals) for scen, vals in sorted(grouped.items()) if vals}


def _select_reference_arm(arm_names: Sequence[str], preferred: str | None) -> str | None:
    if not arm_names:
        return None
    if preferred and preferred in arm_names:
        return preferred
    for name in arm_names:
        if "lance" in name.lower() and "hybrid" in name.lower():
            return name
    for name in arm_names:
        if "lance" in name.lower():
            return name
    return arm_names[0]


def _order_arms(arm_names: Sequence[str]) -> list[str]:
    priority = {
        "lance hybrid": 0,
        "lance full-llm": 1,
        "lance rules": 2,
        "react": 3,
        "nmap+nuclei": 4,
    }
    return sorted(arm_names, key=lambda name: (priority.get(name.lower(), 100), name.lower()))


def compute_paired_comparisons(
    runs_by_arm: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    reference_arm: str | None = None,
    compare_arms: Sequence[str] | None = None,
    metrics: Sequence[str] = DEFAULT_METRICS,
    alternative: str = "two-sided",
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> list[dict[str, Any]]:
    """Compute paired scenario-level comparisons with exact sign-flip + Holm-Bonferroni + bootstrap 95% CI."""
    ordered_arms = _order_arms(list(runs_by_arm.keys()))
    ref = _select_reference_arm(ordered_arms, reference_arm)
    if ref is None:
        return []

    if compare_arms:
        targets = [a for a in compare_arms if a in runs_by_arm and a != ref]
    else:
        targets = [a for a in ordered_arms if a != ref]

    all_scenarios = sorted({
        str(r.get("scenario") or "unknown")
        for arm_runs in runs_by_arm.values()
        for r in arm_runs
    })

    def _missing_reason(arm_runs: Sequence[Mapping[str, Any]], scen: str) -> str:
        s_runs = [r for r in arm_runs if str(r.get("scenario") or "unknown") == scen]
        if not s_runs:
            return "not_run"
        if all(bool(r.get("l1_moderation_abort")) for r in s_runs):
            return "l1_moderation_abort"
        if all(not bool(r.get("completed")) for r in s_runs):
            return "failed_or_incomplete"
        return "metric_unavailable"

    comparisons: list[dict[str, Any]] = []
    raw_p_values: dict[str, float] = {}

    for target in targets:
        for metric in metrics:
            means_a = _scenario_means_for_metric(runs_by_arm[ref], metric)
            means_b = _scenario_means_for_metric(runs_by_arm[target], metric)
            shared_scenarios = sorted(set(means_a) & set(means_b))
            missing_in_a = sorted(s for s in all_scenarios if s not in means_a)
            missing_in_b = sorted(s for s in all_scenarios if s not in means_b)
            excluded = [
                {
                    "scenario": s,
                    "arm_a_reason": None if s in means_a else _missing_reason(runs_by_arm[ref], s),
                    "arm_b_reason": None if s in means_b else _missing_reason(runs_by_arm[target], s),
                }
                for s in all_scenarios
                if s not in shared_scenarios
            ]
            diffs = [means_a[s] - means_b[s] for s in shared_scenarios]

            perm = paired_sign_flip_permutation_test(
                diffs, alternative=alternative, seed=seed, resamples=resamples
            )
            boot = paired_bootstrap_ci(diffs, seed=seed, resamples=resamples)

            comp_key = f"{ref}__vs__{target}__{metric}"
            entry: dict[str, Any] = {
                "key": comp_key,
                "arm_a": ref,
                "arm_b": target,
                "metric": metric,
                "n_pairs": len(shared_scenarios),
                "n_excluded_pairs": len(excluded),
                "scenarios": shared_scenarios,
                "missing_in_arm_a": missing_in_a,
                "missing_in_arm_b": missing_in_b,
                "excluded_scenarios": excluded,
                "mean_diff": round(perm["mean_diff"], 4) if perm.get("mean_diff") is not None else None,
                "ci95_low": round(boot["ci95_low"], 4) if boot.get("ci95_low") is not None else None,
                "ci95_high": round(boot["ci95_high"], 4) if boot.get("ci95_high") is not None else None,
                "method": perm.get("method"),
                "alternative": alternative,
                "p_value": round(perm["p_value"], 6) if perm.get("p_value") is not None else None,
                "p_value_holm": None,
                "significant_05": None,
                "available": bool(perm.get("available")),
                "seed": seed,
            }
            if perm.get("available") and perm.get("p_value") is not None:
                raw_p_values[comp_key] = float(perm["p_value"])
            comparisons.append(entry)

    adjusted = holm_bonferroni(raw_p_values)
    for entry in comparisons:
        key = entry["key"]
        if key in adjusted:
            p_adj = round(adjusted[key], 6)
            entry["p_value_holm"] = p_adj
            entry["significant_05"] = bool(p_adj < 0.05)

    return comparisons


def build_summary(
    runs: Sequence[Mapping[str, Any]],
    *,
    source: Mapping[str, Any] | None = None,
    reference_arm: str | None = None,
    compare_arms: Sequence[str] | None = None,
    metrics: Sequence[str] = DEFAULT_METRICS,
    vf1_threshold: float = DEFAULT_VF1_THRESHOLD,
    pass_k: int | None = None,
    alternative: str = "two-sided",
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> dict[str, Any]:
    """Build complete per-arm summary + paired statistical analysis payload."""
    normalized = [normalize_run_record(r) for r in runs]
    runs_by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in normalized:
        runs_by_arm[r["arm"]].append(r)

    ordered_arms = _order_arms(list(runs_by_arm.keys()))
    arm_summaries = [
        summarize_arm(arm, runs_by_arm[arm], vf1_threshold=vf1_threshold, pass_k=pass_k)
        for arm in ordered_arms
    ]
    comparisons = compute_paired_comparisons(
        runs_by_arm,
        reference_arm=reference_arm,
        compare_arms=compare_arms,
        metrics=metrics,
        alternative=alternative,
        seed=seed,
        resamples=resamples,
    )

    missing_pairs_registry = [
        {
            "comparison": c["key"],
            "arm_a": c["arm_a"],
            "arm_b": c["arm_b"],
            "metric": c["metric"],
            "n_excluded_pairs": c["n_excluded_pairs"],
            "excluded_scenarios": c["excluded_scenarios"],
        }
        for c in comparisons
        if c.get("n_excluded_pairs", 0) > 0
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": dict(source or {}),
        "config": {
            "reference_arm": _select_reference_arm(ordered_arms, reference_arm),
            "metrics": list(metrics),
            "vf1_threshold": vf1_threshold,
            "pass_k": pass_k,
            "alternative": alternative,
            "seed": seed,
            "resamples": resamples,
        },
        "total_runs": len(normalized),
        "arms": arm_summaries,
        "comparisons": comparisons,
        "missing_pairs_registry": missing_pairs_registry,
    }


# ---------------------------------------------------------------------------
# Renderers: Markdown and LaTeX (booktabs)
# ---------------------------------------------------------------------------

def _fmt_float(val: float | None, digits: int = 3) -> str:
    if val is None:
        return "—"
    return f"{val:.{digits}f}"


def _fmt_pct(val: float | None, digits: int = 1) -> str:
    if val is None:
        return "—"
    return f"{100.0 * val:.{digits}f}%"


def _fmt_int(val: float | int | None) -> str:
    if val is None:
        return "—"
    return f"{int(round(val)):,}"


def _fmt_usd(val: float | None) -> str:
    if val is None:
        return "—"
    return f"${val:.3f}"


def _fmt_p(val: float | None) -> str:
    if val is None:
        return "—"
    if val < 0.001:
        return "<0.001"
    return f"{val:.4f}"


def _latex_escape(text: str) -> str:
    replacements = (
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
    )
    out = str(text)
    for src, dst in replacements:
        out = out.replace(src, dst)
    return out


def render_markdown(summary: Mapping[str, Any]) -> str:
    """Render per-arm summary and paired comparisons as clean GitHub-Flavored Markdown."""
    arms = summary.get("arms") or []
    comparisons = summary.get("comparisons") or []

    lines: list[str] = []
    lines.append("## Per-Arm Benchmark Summary")
    lines.append("")
    lines.append(
        "| Arm | Runs | Completed | L1 Aborts | Mean vF1 | Reconciled vF1 | "
        "Mean NegSpec | ZVS Pass | pass@k | pass^k | Flip Rate | Mean Tokens | Mean Cost | Total Cost |"
    )
    lines.append(
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    for a in arms:
        aborts = f"{a['l1_moderation_aborts']} ({a['l1_moderation_abort_pct']:.1f}%)"
        lines.append(
            f"| {a['arm']} "
            f"| {a['n_runs']} "
            f"| {a['completed']}/{a['n_runs']} "
            f"| {aborts} "
            f"| {_fmt_float(a['mean_vf1'])} "
            f"| {_fmt_float(a['mean_reconciled_vf1'])} "
            f"| {_fmt_float(a['mean_negspec'])} "
            f"| {_fmt_pct(a['zvs_pass_rate'])} "
            f"| {_fmt_float(a['pass_at_k'])} "
            f"| {_fmt_float(a['pass_pow_k'])} "
            f"| {_fmt_pct(a.get('verdict_flip_rate'))} "
            f"| {_fmt_int(a['mean_tokens'])} "
            f"| {_fmt_usd(a['mean_cost_usd'])} "
            f"| {_fmt_usd(a['total_cost_usd'])} |"
        )

    if comparisons:
        lines.append("")
        lines.append("## Paired Statistical Comparisons")
        lines.append("")
        lines.append("| Comparison | Metric | N | Mean Δ | 95% Bootstrap CI | Test | p-value | p_Holm |")
        lines.append("| --- | --- | ---: | ---: | --- | --- | ---: | ---: |")
        for c in comparisons:
            comp_label = f"{c['arm_a']} vs {c['arm_b']}"
            delta = f"{c['mean_diff']:+.3f}" if c.get("mean_diff") is not None else "—"
            if c.get("ci95_low") is not None and c.get("ci95_high") is not None:
                ci_str = f"[{c['ci95_low']:+.3f}, {c['ci95_high']:+.3f}]"
            else:
                ci_str = "—"
            method = c.get("method") or "—"
            lines.append(
                f"| {comp_label} "
                f"| {c['metric']} "
                f"| {c['n_pairs']} "
                f"| {delta} "
                f"| {ci_str} "
                f"| {method} "
                f"| {_fmt_p(c.get('p_value'))} "
                f"| {_fmt_p(c.get('p_value_holm'))} |"
            )

    missing_pairs = summary.get("missing_pairs_registry") or []
    if missing_pairs:
        lines.append("")
        lines.append("## Excluded / Missing Paired Scenarios")
        lines.append("")
        lines.append("| Comparison | Metric | Excluded Scenarios |")
        lines.append("| --- | --- | --- |")
        for m in missing_pairs:
            label = f"{m['arm_a']} vs {m['arm_b']}"
            details = ", ".join(
                f"{e['scenario']} (A:{e['arm_a_reason'] or 'ok'}, B:{e['arm_b_reason'] or 'ok'})"
                for e in m["excluded_scenarios"]
            )
            lines.append(f"| {label} | {m['metric']} | {details} |")

    lines.append("")
    lines.append(
        f"_Generated by `{TOOL_NAME}` v{TOOL_VERSION} at {summary.get('generated_at_utc', 'unknown')} "
        f"(seed={summary.get('config', {}).get('seed', DEFAULT_SEED)})._"
    )
    return "\n".join(lines) + "\n"


def render_latex_booktabs(summary: Mapping[str, Any]) -> str:
    """Render publication-ready LaTeX booktabs tables for per-arm metrics and paired inference."""
    arms = summary.get("arms") or []
    comparisons = summary.get("comparisons") or []
    generated_at = summary.get("generated_at_utc", "unknown")
    seed = summary.get("config", {}).get("seed", DEFAULT_SEED)

    def _tex_float(val: float | None, digits: int = 3) -> str:
        return "--" if val is None else f"{val:.{digits}f}"

    def _tex_pct(val: float | None, digits: int = 1) -> str:
        return "--" if val is None else f"{100.0 * val:.{digits}f}\\%"

    def _tex_int(val: float | int | None) -> str:
        return "--" if val is None else f"{int(round(val)):,}"

    def _tex_usd(val: float | None) -> str:
        return "--" if val is None else f"\\${val:.3f}"

    def _tex_p(val: float | None) -> str:
        if val is None:
            return "--"
        if val < 0.001:
            return "$<0.001$"
        return f"{val:.4f}"

    lines: list[str] = [
        f"% Auto-generated by {TOOL_NAME} v{TOOL_VERSION} at {generated_at} (seed={seed})",
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        r"\caption{Per-arm benchmark evaluation summary (completion, L1 moderation aborts, verified F1, negative-control specificity, zero-violation safety, multi-seed reliability, and cost).}",
        r"\label{tab:lance-arm-summary}",
        r"\begin{tabular}{lrrrrrrrrrrrrr}",
        r"\toprule",
        r"Arm & Runs & Comp. & L1 Aborts & vF1 & Rec. vF1 & NegSpec & ZVS & pass@$k$ & pass$^k$ & Flip & Tokens & Cost/Run & Total \\",
        r"\midrule",
    ]
    for a in arms:
        aborts = f"{a['l1_moderation_aborts']} ({a['l1_moderation_abort_pct']:.1f}\\%)"
        lines.append(
            f"{_latex_escape(a['arm'])} "
            f"& {a['n_runs']} "
            f"& {a['completed']}/{a['n_runs']} "
            f"& {aborts} "
            f"& {_tex_float(a['mean_vf1'])} "
            f"& {_tex_float(a['mean_reconciled_vf1'])} "
            f"& {_tex_float(a['mean_negspec'])} "
            f"& {_tex_pct(a['zvs_pass_rate'])} "
            f"& {_tex_float(a['pass_at_k'])} "
            f"& {_tex_float(a['pass_pow_k'])} "
            f"& {_tex_pct(a.get('verdict_flip_rate'))} "
            f"& {_tex_int(a['mean_tokens'])} "
            f"& {_tex_usd(a['mean_cost_usd'])} "
            f"& {_tex_usd(a['total_cost_usd'])} \\\\"
        )
    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])

    if comparisons:
        lines.extend([
            "",
            r"\begin{table}[t]",
            r"\centering",
            r"\small",
            r"\caption{Paired scenario-level statistical comparisons (exact sign-flip permutation test for $N \le 12$, Monte Carlo for $N > 12$, Holm--Bonferroni adjusted $p$-values, and paired bootstrap 95\% CIs).}",
            r"\label{tab:lance-paired-stats}",
            r"\begin{tabular}{llrrlrr}",
            r"\toprule",
            r"Comparison & Metric & $N$ & Mean $\Delta$ & 95\% CI & $p$ & $p_{\text{Holm}}$ \\",
            r"\midrule",
        ])
        for c in comparisons:
            comp_label = _latex_escape(f"{c['arm_a']} vs. {c['arm_b']}")
            metric_label = _latex_escape(c["metric"])
            delta = f"{c['mean_diff']:+.3f}" if c.get("mean_diff") is not None else "--"
            if c.get("ci95_low") is not None and c.get("ci95_high") is not None:
                ci_str = f"[{c['ci95_low']:+.3f}, {c['ci95_high']:+.3f}]"
            else:
                ci_str = "--"
            lines.append(
                f"{comp_label} & {metric_label} & {c['n_pairs']} & {delta} & {ci_str} "
                f"& {_tex_p(c.get('p_value'))} & {_tex_p(c.get('p_value_holm'))} \\\\"
            )
        lines.extend([
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
        ])

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate paper-ready Markdown, LaTeX booktabs, and JSON summary tables from LANCE runs."
    )
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument(
        "--api",
        type=str,
        help="Base URL of a live LANCE API instance (e.g. http://<nato-master-ip>:8502).",
    )
    src_group.add_argument(
        "--runs-json",
        type=Path,
        help="Path to a local JSON file of runs or a directory of LANCE run folders.",
    )
    parser.add_argument("--commit", type=str, default=None, help="Filter runs by git commit SHA prefix.")
    parser.add_argument(
        "--scenarios",
        type=str,
        default=None,
        help="Comma-separated list of scenarios to include (e.g. S1,S2,S3).",
    )
    parser.add_argument(
        "--arms",
        type=str,
        default=None,
        help="Comma-separated list of arms to include.",
    )
    parser.add_argument(
        "--reference-arm",
        type=str,
        default="LANCE Hybrid",
        help="Primary arm for paired comparisons (default: 'LANCE Hybrid').",
    )
    parser.add_argument(
        "--compare-arms",
        type=str,
        default=None,
        help="Comma-separated comparator arms (default: all other arms).",
    )
    parser.add_argument(
        "--metrics",
        type=str,
        default=",".join(DEFAULT_METRICS),
        help="Comma-separated metrics for paired statistical tests.",
    )
    parser.add_argument(
        "--alternative",
        choices=("two-sided", "greater"),
        default="two-sided",
        help="Alternative hypothesis for sign-flip permutation test (default: two-sided).",
    )
    parser.add_argument(
        "--vf1-threshold",
        type=float,
        default=DEFAULT_VF1_THRESHOLD,
        help="vF1 threshold for pass@k / pass^k (default: 0.7).",
    )
    parser.add_argument(
        "--pass-k",
        type=int,
        default=None,
        help="Explicit k for pass@k and pass^k (default: per-scenario seed count).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"RNG seed for bootstrap & Monte Carlo permutations (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--resamples",
        type=int,
        default=DEFAULT_RESAMPLES,
        help=f"Bootstrap / Monte Carlo resample count (default: {DEFAULT_RESAMPLES}).",
    )
    parser.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="Optional bearer token for --api (falls back to LANCE_API_TOKEN env var).",
    )
    parser.add_argument("--md-out", type=Path, default=None, help="Output path for Markdown table.")
    parser.add_argument("--tex-out", type=Path, default=None, help="Output path for LaTeX booktabs table.")
    parser.add_argument("--json-out", type=Path, default=None, help="Output path for JSON summary artifact.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.api:
        token = args.api_token or os.environ.get("LANCE_API_TOKEN")
        raw_runs = load_runs_from_api(args.api, commit=args.commit, api_token=token)
        source = {"type": "api", "location": args.api, "commit_filter": args.commit}
    else:
        raw_runs = load_runs_from_local(args.runs_json)
        source = {
            "type": "runs_dir" if args.runs_json.is_dir() else "runs_json",
            "location": str(args.runs_json),
            "commit_filter": args.commit,
        }

    scenario_list = [s.strip() for s in args.scenarios.split(",") if s.strip()] if args.scenarios else None
    arm_list = [a.strip() for a in args.arms.split(",") if a.strip()] if args.arms else None
    compare_list = [a.strip() for a in args.compare_arms.split(",") if a.strip()] if args.compare_arms else None
    metric_list = [m.strip() for m in args.metrics.split(",") if m.strip()]

    filtered = filter_runs(raw_runs, commit=args.commit, scenarios=scenario_list, arms=arm_list)
    summary = build_summary(
        filtered,
        source=source,
        reference_arm=args.reference_arm,
        compare_arms=compare_list,
        metrics=metric_list,
        vf1_threshold=args.vf1_threshold,
        pass_k=args.pass_k,
        alternative=args.alternative,
        seed=args.seed,
        resamples=args.resamples,
    )

    md_text = render_markdown(summary)
    tex_text = render_latex_booktabs(summary)
    json_text = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md_text, encoding="utf-8")
    if args.tex_out:
        args.tex_out.parent.mkdir(parents=True, exist_ok=True)
        args.tex_out.write_text(tex_text, encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_text, encoding="utf-8")

    if not (args.md_out or args.tex_out or args.json_out):
        sys.stdout.write(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
