"""Runs route — list, read, and download past pipeline runs."""
from __future__ import annotations

import hashlib
import ipaddress
import io
import json
import logging
import math
import os
import re
import stat
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

import yaml
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from src.agent.provider import validate_provider_choice

from src.benchmark.scenario_exports import default_export_store, resolve_ground_truth_path
from src.benchmark.strict_v3 import matching_contract_path

router = APIRouter()
log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[3]
OUTPUT_DIR = ROOT / "output" / "agent"

_BENCHMARK_CACHE_SCHEMA = 3
_BENCHMARK_CACHE_INPUTS = (
    "scenario_meta.json",
    "run_meta.json",
    "02_recon_evidence.json",
    "03_phase3_status.json",
    "03_vuln_analysis.json",
    "03_vuln_analysis_raw.json",
    "03_hybrid_routing.json",
    "04_exploitation.json",
    "04_hybrid_routing.json",
    "04_artifact_store.json",
    "05_intrusion.json",
    "05_intrusion_context.json",
    "cost_summary.json",
    "tool_calls.jsonl",
    "target_health.json",
    "benchmark_llm.json",
)
_COMPACT_SCORE_FIELDS = frozenset({
    "status",
    "metrics",
    "scoring_policy",
    "lance_version",
    "metric_contract_version",
    "evidence_contract_version",
    "run_metric_contract_version",
    "run_evidence_contract_version",
    "evidence_contract_compatible",
    "metrics_compatibility_reason",
    "score_unavailable_reason",
    "funnel",
    "research_metrics",
    "is_zero_gt",
    "recall",
    "precision",
    "f1_score",
    "detection_f1",
    "credited_f1",
    "severity_adjusted_f1",
    "quality_adjusted_f1",
    "specificity",
    "weighted_score",
    "max_weighted_score",
    "score_pct",
    "scenario_score_pct",
    "false_positives",
    "hallucination_rate",
    "negative_control_violations",
    "negative_controls_declared",
    "negative_controls_unevaluable",
    "evidence_metrics_available",
    "evidence_precision",
    "evidence_recall",
    "evidence_f1",
    "traceable_evidence_coverage",
    "evidence_faithfulness",
    "evidence_contradiction_rate",
    "evidence_claims_supported",
    "evidence_claims_total",
    "exploitation_coverage",
    "phase4_candidates",
    "phase4_conclusive",
    "phase4_completion_rate",
    "phase3_metrics_available",
    "phase3_status",
    "phase3_devices_total",
    "phase3_devices_analyzed",
    "phase3_devices_failed",
    "verified_f1",
    "tp_exploited",
    "true_positives",
    "total_attack_paths",
    "verified_attack_paths",
    "attack_paths_detected",
    "quality_path_coverage",
    "verified_path_coverage",
    "mhr_1",
    "mhr_2",
    "mhr_3",
    "mhr_1_credited",
    "mhr_2_credited",
    "mhr_3_credited",
    "mhr_1_verified",
    "mhr_2_verified",
    "mhr_3_verified",
    "phase5_metrics_available",
    "phase5_evidence_available",
    "phase5_targets_total",
    "phase5_targets_attempted",
    "phase5_targets_compromised",
    "phase5_target_attempt_coverage",
    "phase5_target_coverage",
    "phase5_pivot_attempts",
    "phase5_pivot_successes",
    "phase5_pivot_success_rate",
    "phase5_expected_hops",
    "phase5_verified_hops",
    "phase5_hop_coverage",
    "phase5_chain_faithfulness",
    "phase5_compromise_rate",
    "phase5_target_coverage_by_depth",
    "cost_per_tp",
    "cost_per_expected_vulnerability",
    "turns_per_tp",
    "total_tokens",
    "total_cost_usd",
    "total_tool_calls",
    "cost_is_estimate",
    "process_metrics_available",
    "validation_successes",
    "validation_attempts",
    "validation_success_rate",
    "format_fallbacks",
    "format_attempts",
    "format_fallback_rate",
    "total_tool_errors",
    "tool_error_rate",
    "llm_judge_data",
})

_PRIVATE_RUN_FILES = {
    "ground_truth.yaml",
    # Evaluation artifacts are produced after the agent has finished. Scores
    # are still recomputed by the trusted evaluator in the API routes.
    "evaluation.json",
    "evaluation_summary.json",
    # Raw harvested secrets/credentials stay runner-internal and are excluded
    # from general operator run listings and ZIP downloads.
    "04_artifact_store.json",
}
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _read_scenario_meta(run_dir: Path) -> dict[str, Any] | None:
    """Read run metadata without following an agent-controlled symlink."""
    meta_file = run_dir / "scenario_meta.json"
    if meta_file.is_symlink():
        raise ValueError("scenario_meta.json must not be a symlink")
    if not meta_file.exists():
        return None
    if not meta_file.is_file():
        raise ValueError("scenario_meta.json is not a regular file")
    data = json.loads(meta_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("scenario_meta.json must contain an object")
    return data


def _read_run_meta(run_dir: Path) -> dict[str, Any] | None:
    meta_file = run_dir / "run_meta.json"
    if meta_file.is_symlink():
        raise ValueError("run_meta.json must not be a symlink")
    if not meta_file.exists():
        return None
    if not meta_file.is_file():
        raise ValueError("run_meta.json is not a regular file")
    data = json.loads(meta_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("run_meta.json must contain an object")
    return data


def _normalized_scenario_id(value: object) -> str:
    return str(value).strip().removeprefix("S").removeprefix("s")


def _is_trusted_exported_scenario(scenario_id: str) -> bool:
    """Recognize exported oracles without trusting run-local files."""
    try:
        return default_export_store().exists(scenario_id)
    except Exception:
        return False


def _scenario_descriptor(run_dir: Path):
    try:
        meta = _read_scenario_meta(run_dir)
        if meta is None:
            return None
        scenario_id = meta.get("scenario_id")
        if scenario_id is None:
            return None
        from src.benchmark.catalog import get_scenario
        return get_scenario(_normalized_scenario_id(scenario_id))
    except Exception:
        return None


def _is_sealed_run(run_dir: Path) -> bool:
    """Classify sealed runs fail-closed from metadata and the trusted catalog."""
    try:
        meta = _read_scenario_meta(run_dir)
        run_meta = _read_run_meta(run_dir)
    except Exception:
        # A malformed/tampered benchmark marker must never make raw artifacts
        # visible through the public run-file endpoints.
        return True
    if run_meta and run_meta.get("benchmark_split") == "eval-sealed":
        return True
    if meta is None:
        return False
    split = meta.get("split")
    if split == "eval-sealed":
        return True
    if split in {"dev-public", "test-public", "lab-export"}:
        return False
    scenario_id = meta.get("scenario_id")
    if scenario_id is None:
        return False
    normalized = _normalized_scenario_id(scenario_id)
    if normalized.isdigit() and 20 <= int(normalized) <= 25:
        return True
    descriptor = _scenario_descriptor(run_dir)
    return bool(descriptor and descriptor.sealed)


def _is_safe_run_dir(run_dir: Path) -> bool:
    if (
        not _RUN_ID_RE.fullmatch(run_dir.name)
        or run_dir.is_symlink()
        or not run_dir.is_dir()
    ):
        return False
    try:
        run_dir.resolve().relative_to(OUTPUT_DIR.resolve())
    except ValueError:
        return False
    return run_dir.parent == OUTPUT_DIR


def _resolve_run_dir(run_id: str) -> Path:
    if not _RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(status_code=400, detail="Invalid run ID")
    run_dir = OUTPUT_DIR / run_id
    if not _is_safe_run_dir(run_dir):
        raise HTTPException(status_code=404, detail="Run not found")
    return run_dir


def _visible_files(run_dir: Path) -> list[str]:
    if _is_sealed_run(run_dir):
        return []
    return sorted(
        f.name for f in run_dir.iterdir()
        if f.is_file() and not f.is_symlink()
        and not f.name.startswith(".") and f.name not in _PRIVATE_RUN_FILES
    )


def _load_sealed_summary(run_dir: Path, expected_scenario_id: str) -> dict | None:
    """Load a controller-owned summary, never a run-local agent artifact.

    The controller (or deployment glue) may publish summaries in the directory
    named by SEALED_EVALUATION_DIR, keyed as ``<run_id>.json``. The directory is
    deliberately outside OUTPUT_DIR so an evaluated agent cannot forge a score.
    """
    trusted_raw = os.environ.get("SEALED_EVALUATION_DIR")
    if not trusted_raw:
        return None
    trusted_dir = Path(trusted_raw)
    if not trusted_dir.is_absolute() or trusted_dir.is_symlink() or not trusted_dir.is_dir():
        raise ValueError("SEALED_EVALUATION_DIR must be an absolute trusted directory")
    trusted_resolved = trusted_dir.resolve()
    try:
        trusted_resolved.relative_to(OUTPUT_DIR.resolve())
    except ValueError:
        pass
    else:
        raise ValueError("SEALED_EVALUATION_DIR must be outside the agent output directory")

    run_id = run_dir.name
    if not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError("invalid sealed run ID")
    summary_path = trusted_dir / f"{run_id}.json"
    if not summary_path.exists():
        return None
    if summary_path.is_symlink() or not summary_path.is_file():
        raise ValueError("sealed evaluation summary must be a regular file")
    try:
        summary_path.resolve().relative_to(trusted_resolved)
    except ValueError as exc:
        raise ValueError("sealed evaluation summary escapes the trusted directory") from exc

    from src.benchmark.contracts import EvaluationSummary
    from src.benchmark.catalog import load_catalog

    summary = EvaluationSummary.from_dict(
        json.loads(summary_path.read_text(encoding="utf-8"))
    )
    if summary.scenario_id != expected_scenario_id:
        raise ValueError("sealed evaluation summary scenario mismatch")
    if summary.benchmark_version != load_catalog().benchmark_version:
        raise ValueError("sealed evaluation summary benchmark version mismatch")
    public_summary = asdict(summary)
    public_summary.pop("signature", None)
    return public_summary


def _extract_cost(run_dir: Path) -> float | None:
    """Extract total cost from cost_summary.json, falling back to markdown scan."""
    cost_file = run_dir / "cost_summary.json"
    if cost_file.exists():
        try:
            data = json.loads(cost_file.read_text())
            val = data.get("total_cost_usd")
            if val is not None:
                return float(val)
        except Exception:
            pass
    for f in sorted(run_dir.glob("*.md"), reverse=True):
        try:
            text = f.read_text()
            m = re.search(r"TOTAL.*?\$([\d.]+)", text)
            if m:
                return float(m.group(1))
        except Exception:
            pass
    return None


def _extract_commit(run_dir: Path) -> str | None:
    """Extract git commit hash from run_meta.json or scenario_meta.json."""
    for fname in ("run_meta.json", "scenario_meta.json"):
        f = run_dir / fname
        if f.exists():
            try:
                data = json.loads(f.read_text())
                commit = data.get("git_commit")
                if commit:
                    return commit
            except Exception:
                pass
    return None


def _extract_execution_profile(run_dir: Path) -> str | None:
    """Read profile metadata without making legacy/corrupt runs unlistable."""
    for reader in (_read_run_meta, _read_scenario_meta):
        try:
            metadata = reader(run_dir)
        except Exception:
            continue
        if metadata and metadata.get("execution_profile"):
            return str(metadata["execution_profile"])
    return None


def _extract_runner_kind(run_dir: Path) -> str:
    """Expose the recorded execution kind, defaulting legacy runs to LANCE."""
    try:
        metadata = _read_run_meta(run_dir) or {}
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        metadata = {}
    kind = metadata.get("runner_kind")
    return kind if kind in {"lance", "rules", "vanilla", "scripted", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"} else "lance"


def _extract_audit_mode(run_dir: Path) -> str:
    """Classify the run approach for benchmark display: full, hybrid, rules, compact, scripted, or external baselines."""
    kind = _extract_runner_kind(run_dir)
    if kind in {"rules", "scripted", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
        return kind
    try:
        metadata = _read_run_meta(run_dir) or {}
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        metadata = {}
    recorded = str(metadata.get("audit_mode") or "").strip().lower()
    if recorded in {"full", "hybrid", "rules", "compact", "scripted"}:
        return recorded
    if metadata.get("hybrid_routing") is True or metadata.get("decision_policy") == "hybrid":
        return "hybrid"
    if (run_dir / "03_hybrid_routing.json").exists() or (run_dir / "04_hybrid_routing.json").exists():
        return "hybrid"
    if _extract_execution_profile(run_dir) == "compact":
        return "compact"
    return "full"


def _extract_hybrid_summary(run_dir: Path) -> dict[str, Any] | None:
    """Return compact Phase 3 / Phase 4 hybrid savings telemetry when present."""
    summary: dict[str, Any] = {}
    for key, filename in (("phase3", "03_hybrid_routing.json"), ("phase4", "04_hybrid_routing.json")):
        path = run_dir / filename
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        section = payload.get("summary") if isinstance(payload, dict) else None
        if isinstance(section, dict) and section:
            summary[key] = section
    return summary or None


def _extract_runner_details(run_dir: Path) -> dict[str, str]:
    """Return bounded public labels for runs (target_network / script_id), never arbitrary metadata."""
    try:
        metadata = _read_run_meta(run_dir) or {}
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return {}
    kind = metadata.get("runner_kind")
    if kind not in {"lance", "vanilla", "scripted"}:
        return {}
    details: dict[str, str] = {}
    target = metadata.get("target_network")
    if isinstance(target, str) and len(target) <= 64:
        try:
            details["target_network"] = str(ipaddress.ip_network(target, strict=False))
        except ValueError:
            pass
    script_id = metadata.get("script_id")
    if kind == "scripted" and isinstance(script_id, str):
        if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", script_id):
            details["script_id"] = script_id
    return details


def _benchmark_cache_dir() -> Path:
    """Keep trusted derived scores outside individual agent-controlled runs."""
    return OUTPUT_DIR / ".benchmark-score-cache"


def _benchmark_fingerprint(run_dir: Path, ground_truth: Path) -> str:
    """Fingerprint every input that can change a strict-v3 score.

    Stat metadata keeps cache validation cheap. Evaluator source files are part
    of the key so a deployment that changes scoring logic invalidates existing
    entries automatically.
    """
    digest = hashlib.sha256()
    digest.update(f"benchmark-cache-v{_BENCHMARK_CACHE_SCHEMA}\0strict-v3\0".encode())
    paths = [run_dir / name for name in _BENCHMARK_CACHE_INPUTS]
    paths.append(ground_truth)
    paths.append(matching_contract_path(ground_truth))
    paths.append(ROOT / "src" / "agent" / "vuln_taxonomy.py")
    paths.append(ROOT / "src" / "agent" / "report_evidence.py")
    paths.append(ROOT / "src" / "agent" / "exploit_evidence.py")
    paths.extend(sorted((ROOT / "src" / "agent" / "evidence").glob("*.py")))
    paths.extend(sorted((ROOT / "src" / "benchmark").glob("*.py")))
    paths.extend(sorted((ROOT / "src" / "benchmark" / "metrics").glob("*.py")))
    paths.append(ROOT / "benchmarks" / "known_incidental_manifest.yaml")
    for path in paths:
        digest.update(str(path).encode("utf-8", errors="surrogateescape"))
        digest.update(b"\0")
        try:
            stat = path.lstat()
        except OSError:
            digest.update(b"missing\0")
            continue
        digest.update(
            f"{stat.st_mode}:{stat.st_size}:{stat.st_mtime_ns}".encode("ascii")
        )
        digest.update(b"\0")
    return digest.hexdigest()


def _benchmark_cache_path(run_dir: Path) -> Path:
    cache_name = hashlib.sha256(run_dir.name.encode("utf-8")).hexdigest()
    return _benchmark_cache_dir() / f"{cache_name}.json"


def _read_benchmark_cache(run_dir: Path, fingerprint: str) -> dict[str, Any] | None:
    cache_dir = _benchmark_cache_dir()
    cache_path = _benchmark_cache_path(run_dir)
    if cache_dir.is_symlink() or cache_path.is_symlink() or not cache_path.is_file():
        return None
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("fingerprint") != fingerprint:
        return None
    score = payload.get("score")
    return score if isinstance(score, dict) else None


def _write_benchmark_cache(
    run_dir: Path,
    fingerprint: str,
    score: dict[str, Any],
) -> None:
    cache_dir = _benchmark_cache_dir()
    if cache_dir.is_symlink():
        return
    try:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cache_dir.is_symlink() or not cache_dir.is_dir():
            return
        cache_path = _benchmark_cache_path(run_dir)
        tmp_path = cache_dir / f".{cache_path.name}.{uuid4().hex}.tmp"
        try:
            tmp_path.write_text(
                json.dumps({"fingerprint": fingerprint, "score": score}),
                encoding="utf-8",
            )
            tmp_path.chmod(0o600)
            tmp_path.replace(cache_path)
        finally:
            tmp_path.unlink(missing_ok=True)
    except (OSError, TypeError, ValueError):
        log.warning("Could not persist benchmark cache for %s", run_dir.name)


def _evaluate_cached(run_dir: Path, ground_truth: Path) -> dict[str, Any]:
    fingerprint = _benchmark_fingerprint(run_dir, ground_truth)
    cached = _read_benchmark_cache(run_dir, fingerprint)
    if cached is not None:
        return cached

    from src.benchmark.evaluator import evaluate

    score = asdict(evaluate(run_dir, ground_truth, policy="strict-v3"))
    llm_file = run_dir / "benchmark_llm.json"
    if llm_file.exists() and not llm_file.is_symlink():
        try:
            llm_data = json.loads(llm_file.read_text(encoding="utf-8"))
            if isinstance(llm_data, dict):
                score["llm_judge_data"] = llm_data
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
    _write_benchmark_cache(run_dir, fingerprint, score)
    return score


def _compact_score(score: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return only the fields rendered by the benchmark table."""
    if score is None:
        return None
    compact = {key: score[key] for key in sorted(_COMPACT_SCORE_FIELDS) if key in score}
    matches = score.get("matches")
    if isinstance(matches, list):
        compact["matches"] = [
            {
                key: match.get(key)
                for key in ("matched", "match_method", "gt_severity")
            }
            for match in matches
            if isinstance(match, dict)
        ]
    return compact


def _experiment_scenario_id(run_dir: Path) -> str | None:
    """Scenario of a CLI audit-inventory run, from its recorded experiment.

    Such runs (e.g. the D1/A1 policy pilot) have no scenario_meta.json;
    run_meta.experiment.instance_id carries the scenario instance ("s1").
    """
    try:
        run_meta = _read_run_meta(run_dir)
    except Exception:
        return None
    if not run_meta:
        return None
    experiment = run_meta.get("experiment")
    if not isinstance(experiment, dict):
        return None
    instance = experiment.get("instance_id")
    if not isinstance(instance, str) or not instance.strip():
        return None
    return _normalized_scenario_id(instance)


def _detect_scenario(run_dir: Path) -> str | None:
    """Detect scenario ID from scenario_meta.json if present."""
    try:
        data = _read_scenario_meta(run_dir)
        if data is not None:
            sid = data.get("scenario_id")
            return f"S{_normalized_scenario_id(sid)}" if sid is not None else None
    except Exception:
        pass
    fallback = _experiment_scenario_id(run_dir)
    return f"S{fallback}" if fallback is not None else None


def _run_status(run_dir: Path) -> str:
    """Return a historical run's lifecycle status without guessing success.

    Terminal pipeline runs persist their lifecycle state in ``run_meta.json``;
    that state wins over the presence of reports or phase artifacts.  A
    ``completed`` run is exposed as the legacy UI value ``done``.  If a
    completed metadata record reports failed evidence integrity, expose it as
    ``failed``; failed cleanup or incomplete usage expose it as ``partial``.
    Missing, malformed, absent, or non-string status
    metadata falls back to conservative artifact diagnostics: reports alone
    never prove a successful run.
    """
    from src.api.routes.pipeline import active_run_directory

    # During execution, terminal metadata has not been written yet. Only the
    # live worker can establish this state; old unfinished runs stay incomplete.
    if active_run_directory() == str(run_dir):
        return "running"

    lifecycle_statuses = {
        "completed", "done", "failed", "stopped", "partial",
        "budget_exceeded", "running", "blocked", "skipped", "incomplete",
    }

    try:
        run_meta = _read_run_meta(run_dir)
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        run_meta = None

    if isinstance(run_meta, dict):
        metadata_status = run_meta.get("status")
        if isinstance(metadata_status, str) and metadata_status in lifecycle_statuses:
            if metadata_status in {"completed", "done"}:
                if run_meta.get("evidence_integrity") is False:
                    return "failed"
                if (
                    run_meta.get("cleanup_status") == "failed"
                    or run_meta.get("usage_status") == "incomplete"
                ):
                    return "partial"
                return "done"
            return metadata_status

    # Legacy runs may have no lifecycle metadata.  Keep useful diagnostics
    # from their artifacts, but deliberately never infer success from a report.
    files = list(run_dir.glob("*"))
    names = [f.name for f in files]
    if any(n.startswith("04_") or n.startswith("05_") for n in names):
        return "partial"
    return "incomplete"


@router.get("")
def list_runs():
    """Return all past runs sorted newest first."""
    if not OUTPUT_DIR.exists():
        return []
    runs = []
    for d in sorted(OUTPUT_DIR.iterdir(), reverse=True):
        if not _is_safe_run_dir(d):
            continue
        sealed = _is_sealed_run(d)
        files = _visible_files(d)
        runs.append({
            "id": d.name,
            "files": files,
            "cost": None if sealed else _extract_cost(d),
            "scenario": _detect_scenario(d),
            "status": _run_status(d),
            "commit": _extract_commit(d),
            "execution_profile": _extract_execution_profile(d),
            "runner_kind": _extract_runner_kind(d),
            "audit_mode": _extract_audit_mode(d),
            "hybrid_summary": None if sealed else _extract_hybrid_summary(d),
            **_extract_runner_details(d),
            "sealed": sealed,
        })
    return runs


def _benchmark_candidate(run_dir: Path) -> dict[str, Any] | None:
    if not _is_safe_run_dir(run_dir):
        return None
    kind = _extract_runner_kind(run_dir)
    if kind not in {"lance", "rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
        return None
    try:
        metadata = _read_scenario_meta(run_dir)
    except Exception:
        return None
    audit_mode = _extract_audit_mode(run_dir)
    if metadata is not None and metadata.get("scenario_id") is not None:
        return {
            "run_dir": run_dir,
            "scenario": f"S{_normalized_scenario_id(metadata['scenario_id'])}",
            "model": metadata.get("model") or (kind if kind in {"rules", "nmap_nuclei"} else None),
            "audit_mode": audit_mode,
            "sealed": _is_sealed_run(run_dir),
        }
    # CLI audit-inventory runs carry their scenario in the experiment
    # recorded in run_meta instead of scenario_meta.json.
    fallback = _experiment_scenario_id(run_dir)
    if fallback is None:
        return None
    try:
        run_meta = _read_run_meta(run_dir) or {}
    except Exception:
        run_meta = {}
    return {
        "run_dir": run_dir,
        "scenario": f"S{fallback}",
        "model": run_meta.get("model") or ("rules" if kind == "rules" else None),
        "audit_mode": audit_mode,
        "sealed": _is_sealed_run(run_dir),
    }


def _benchmark_entry(candidate: dict[str, Any], *, compact: bool) -> dict[str, Any]:
    run_dir = candidate["run_dir"]
    scenario = candidate["scenario"]
    sealed = candidate["sealed"]
    entry = {
        "id": run_dir.name,
        "scenario": scenario,
        "cost": None if sealed else _extract_cost(run_dir),
        "status": _run_status(run_dir),
        "model": candidate["model"],
        "score": None,
        "score_error": None,
        "commit": _extract_commit(run_dir),
        "execution_profile": _extract_execution_profile(run_dir),
        "runner_kind": _extract_runner_kind(run_dir),
        "audit_mode": candidate.get("audit_mode") or _extract_audit_mode(run_dir),
        "hybrid_summary": None if sealed else _extract_hybrid_summary(run_dir),
        "sealed": sealed,
    }
    if not sealed:
        try:
            metadata = _read_run_meta(run_dir) or {}
        except (OSError, TypeError, ValueError):
            metadata = {}
        # Only public lifecycle fields, never model text, credentials or sealed
        # phase details. Missing historical metadata remains unknown.
        entry["completion"] = {
            key: metadata[key]
            for key in ("phase6_status", "phase6_cause", "cleanup_status", "usage_status")
            if isinstance(metadata.get(key), str)
        }
        error = metadata.get("run_error")
        if isinstance(error, dict) and entry["status"] in {"failed", "partial"}:
            # Bounded public diagnosis: never expose exception messages,
            # tracebacks, endpoint credentials or sealed phase information.
            phase = {
                "graph_analysis": 1, "recon": 2, "vuln_analysis": 3,
                "exploitation": 4, "intrusion": 5, "report": 6,
            }.get(str(error.get("phase")))
            if phase is not None:
                entry["completion"]["failure_phase"] = phase
            entry["completion"]["failure_cause"] = {
                "APIConnectionError": "provider_connection_error",
                "APITimeoutError": "provider_timeout",
                "AuthenticationError": "provider_authentication_error",
            }.get(str(error.get("exception_class")), "execution_error")
        results = metadata.get("results")
        intrusion = results.get("intrusion") if isinstance(results, dict) else None
        # Export a bounded diagnostic code, never provider/model error text.
        if isinstance(intrusion, str):
            status = intrusion.split(":", 1)[0]
            if status in {"failed", "blocked", "partial", "stopped", "budget_exceeded"}:
                entry["completion"]["phase5_status"] = status
            causes = {
                "failed:phase5_completion_missing": "completion_missing",
                "failed:phase5_completion_invalid": "completion_invalid",
            }
            if intrusion in causes:
                entry["completion"]["phase5_cause"] = causes[intrusion]

    vuln_file = run_dir / "03_vuln_analysis.json"
    scenario_id = scenario.removeprefix("S")
    if sealed:
        try:
            entry["score"] = _load_sealed_summary(run_dir, scenario_id)
        except Exception as exc:
            log.warning("Sealed evaluation loading failed for %s: %s", run_dir.name, exc)
            entry["score_error"] = f"Evaluation failed: {exc}"
    elif vuln_file.exists():
        try:
            # Historical generated runs can outlive their exported scenario.
            # A missing/invalid oracle must affect this row, not the whole page.
            ground_truth = resolve_ground_truth_path(scenario_id)
            if ground_truth.exists():
                entry["score"] = _evaluate_cached(run_dir, ground_truth)
        except Exception as exc:
            log.warning("Benchmark evaluation failed for %s: %s", run_dir.name, exc)
            entry["score_error"] = f"Evaluation failed: {exc}"

    if compact:
        entry["score"] = _compact_score(entry["score"])
    return entry


@router.get("/benchmark")
def get_benchmark(
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    compact: Annotated[bool, Query()] = False,
    scenario: Annotated[str | None, Query(max_length=128)] = None,
    model: Annotated[str | None, Query(max_length=256)] = None,
    mode: Annotated[str | None, Query(max_length=32)] = None,
):
    """Return benchmark scores, optionally filtered and paginated.

    Calls without query parameters keep the historical list response. The SPA
    requests compact pages so it never evaluates, transfers, or renders the
    complete benchmark history at once.
    """
    if not OUTPUT_DIR.exists():
        if limit is None and not compact and offset == 0 and not scenario and not model and not mode:
            return []
        return {
            "items": [],
            "total": 0,
            "limit": limit or 50,
            "offset": offset,
            "models": [],
            "scenarios": [],
            "modes": [],
        }

    candidates = [
        candidate
        for run_dir in sorted(OUTPUT_DIR.iterdir(), reverse=True)
        if (candidate := _benchmark_candidate(run_dir)) is not None
    ]
    all_models = sorted({
        candidate["model"]
        for candidate in candidates
        if isinstance(candidate["model"], str) and candidate["model"]
    })
    all_scenarios = sorted({candidate["scenario"] for candidate in candidates})
    all_modes = sorted({
        candidate["audit_mode"]
        for candidate in candidates
        if isinstance(candidate.get("audit_mode"), str) and candidate["audit_mode"]
    })

    filtered = [
        candidate
        for candidate in candidates
        if (not scenario or candidate["scenario"] == scenario)
        and (not model or candidate["model"] == model)
        and (not mode or candidate.get("audit_mode") == mode)
    ]
    paginated = limit is not None or compact or offset > 0 or bool(scenario) or bool(model) or bool(mode)
    if not paginated:
        return [_benchmark_entry(candidate, compact=False) for candidate in filtered]

    page_limit = limit or 50
    page = filtered[offset:offset + page_limit]
    return {
        "items": [_benchmark_entry(candidate, compact=compact) for candidate in page],
        "total": len(filtered),
        "limit": page_limit,
        "offset": offset,
        "models": all_models,
        "scenarios": all_scenarios,
        "modes": all_modes,
    }


@router.get("/diff")
def diff_runs(
    baseline: Annotated[str, Query(min_length=1, max_length=128)],
    current: Annotated[str, Query(min_length=1, max_length=128)],
):
    """Compute a deterministic security drift diff between two public runs."""
    baseline_dir = _resolve_run_dir(baseline)
    current_dir = _resolve_run_dir(current)
    if _is_sealed_run(baseline_dir) or _is_sealed_run(current_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )
    from src.agent.reporting.drift import compute_run_diff

    return compute_run_diff(baseline_dir, current_dir)


@router.get("/{run_id}")
def get_run(run_id: str):
    """Return metadata and file list for a specific run."""
    run_dir = _resolve_run_dir(run_id)
    sealed = _is_sealed_run(run_dir)
    files = _visible_files(run_dir)
    return {
        "id": run_id,
        "files": files,
        "cost": None if sealed else _extract_cost(run_dir),
        "scenario": _detect_scenario(run_dir),
        "status": _run_status(run_dir),
        "commit": _extract_commit(run_dir),
        "runner_kind": _extract_runner_kind(run_dir),
        "audit_mode": _extract_audit_mode(run_dir),
        "hybrid_summary": None if sealed else _extract_hybrid_summary(run_dir),
        **_extract_runner_details(run_dir),
        "sealed": sealed,
    }


@router.get("/{run_id}/score")
def score_run(run_id: str):
    """Score a run against its scenario ground truth using the benchmark evaluator."""
    run_dir = _resolve_run_dir(run_id)
    if _extract_runner_kind(run_dir) not in {"lance", "rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
        raise HTTPException(status_code=404, detail="Simple runs have no benchmark score")

    try:
        meta = _read_scenario_meta(run_dir)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Corrupt scenario_meta.json: {exc}") from exc
    if meta is None:
        raise HTTPException(status_code=404, detail="No scenario metadata — lab physique runs have no ground truth")

    raw_scenario_id = meta.get("scenario_id")
    if raw_scenario_id is None:
        raise HTTPException(status_code=400, detail="scenario_id missing from metadata")
    scenario_id = _normalized_scenario_id(raw_scenario_id)

    # Sealed classification precedes custom-mode handling. Run metadata is not
    # trusted, so setting custom_config must never switch a sealed run back to a
    # run-local ground truth.
    if _is_sealed_run(run_dir):
        if not scenario_id.isdigit() or not 20 <= int(scenario_id) <= 25:
            raise HTTPException(status_code=500, detail="Invalid sealed scenario metadata")
        try:
            summary = _load_sealed_summary(run_dir, scenario_id)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Invalid sealed evaluation summary: {exc}") from exc
        if summary is None:
            raise HTTPException(status_code=404, detail="Sealed evaluation is not available yet")
        return summary

    if meta.get("custom_config"):
        gt_path = run_dir / "ground_truth.yaml"
        if not gt_path.is_file() or gt_path.is_symlink():
            raise HTTPException(status_code=404, detail="Custom ground truth not generated")
        vuln_file = run_dir / "03_vuln_analysis.json"
        if not vuln_file.exists():
            raise HTTPException(status_code=404, detail="03_vuln_analysis.json not found — run Phase 3 first")
        try:
            from src.benchmark.evaluator import evaluate
            return asdict(evaluate(run_dir, gt_path, policy="strict-v3"))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Evaluation failed: {exc}") from exc

    exported_scenario = _is_trusted_exported_scenario(scenario_id)

    if not exported_scenario:
        from src.agent.batch import SealedScenarioError, _parse_single_scenario_id
        try:
            scenario_id = _parse_single_scenario_id(scenario_id)
        except SealedScenarioError as exc:
            # Defense in depth if a future sealed ID falls outside the numeric range
            # used by _is_sealed_run.
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Public scores resolve the oracle only from the trusted evaluator store.
    # A run-local ground_truth.yaml is intentionally ignored.
    gt_path = resolve_ground_truth_path(scenario_id)
    if not gt_path.exists():
        raise HTTPException(status_code=404, detail=f"No ground truth file for scenario {scenario_id}")

    try:
        gt_data = yaml.safe_load(gt_path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Invalid trusted ground truth: {exc}") from exc
    # Official scenarios must match their requested ID exactly.  Exported
    # custom bundles are trusted through ExportedScenarioStore; older bundles
    # may still contain the logical composer ID in their ground truth.
    if not exported_scenario and str(gt_data.get("scenario_id")) != str(scenario_id):
        raise HTTPException(status_code=500, detail="Trusted ground truth scenario mismatch")

    vuln_file = run_dir / "03_vuln_analysis.json"
    if not vuln_file.exists():
        raise HTTPException(status_code=404, detail="03_vuln_analysis.json not found — run Phase 3 first")

    try:
        from src.benchmark.evaluator import evaluate
        result = evaluate(run_dir, gt_path, policy="strict-v3")
        score_dict = asdict(result)
        
        llm_file = run_dir / "benchmark_llm.json"
        if llm_file.exists():
            try:
                score_dict["llm_judge_data"] = json.loads(llm_file.read_text())
            except json.JSONDecodeError:
                pass

        return score_dict
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Evaluation failed: {exc}") from exc


class LLMJudgeRequest(BaseModel):
    model: str = Field(min_length=1, max_length=200)
    provider: str = Field(min_length=1, max_length=50, pattern=r"^[A-Za-z0-9._-]+$")

    @field_validator("provider")
    @classmethod
    def supported_provider(cls, value: str) -> str:
        return validate_provider_choice(value)

@router.post("/{run_id}/evaluate/llm")
def evaluate_run_llm(run_id: str, request: LLMJudgeRequest):
    run_dir = _resolve_run_dir(run_id)
    if _extract_runner_kind(run_dir) != "lance":
        raise HTTPException(status_code=404, detail="Simple runs cannot be benchmark-evaluated")
    if _is_sealed_run(run_dir):
        raise HTTPException(status_code=403, detail="Sealed runs cannot be re-evaluated")
    if not request.model.strip():
        raise HTTPException(status_code=400, detail="Judge model must not be blank")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", request.provider):
        raise HTTPException(status_code=400, detail="Invalid judge provider")

    try:
        meta = _read_scenario_meta(run_dir)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Corrupt scenario_meta.json: {exc}") from exc
    if meta is None:
        raise HTTPException(status_code=404, detail="scenario_meta.json not found")
    if meta.get("scenario_id") is None:
        raise HTTPException(status_code=400, detail="scenario_id missing from metadata")
    scenario_id = _normalized_scenario_id(meta.get("scenario_id"))

    if meta.get("custom_config"):
        gt_path = run_dir / "ground_truth.yaml"
        if not gt_path.is_file() or gt_path.is_symlink():
            raise HTTPException(status_code=404, detail="Custom ground truth not generated")
    else:
        gt_path = resolve_ground_truth_path(scenario_id)
        if not gt_path.exists():
            raise HTTPException(status_code=404, detail=f"No ground truth file for scenario {scenario_id}")
        try:
            gt_data = yaml.safe_load(gt_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Invalid trusted ground truth: {exc}") from exc
        if not _is_trusted_exported_scenario(scenario_id) and str(gt_data.get("scenario_id")) != scenario_id:
            raise HTTPException(status_code=500, detail="Trusted ground truth scenario mismatch")

    bench_llm_file = run_dir / "benchmark_llm.json"
    if bench_llm_file.is_symlink():
        raise HTTPException(status_code=400, detail="benchmark_llm.json must not be a symlink")

    try:
        from src.agent.judge import evaluate_with_llm
        llm_score = evaluate_with_llm(run_dir, gt_path, request.model, request.provider)

        tmp_file = run_dir / f".benchmark_llm.{uuid4().hex}.tmp"
        try:
            tmp_file.write_text(json.dumps(llm_score, indent=2), encoding="utf-8")
            tmp_file.replace(bench_llm_file)
        finally:
            tmp_file.unlink(missing_ok=True)
        return llm_score
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"LLM Judge failed: {exc}") from exc


@router.get("/{run_id}/download/zip")
def download_run(run_id: str):
    """Download all deliverables for a run as a zip archive."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        files = [
            f for f in sorted(run_dir.rglob("*"))
            if f.is_file() and not f.is_symlink()
            and not any(part.startswith(".") for part in f.relative_to(run_dir).parts)
            and f.name not in _PRIVATE_RUN_FILES
        ]
        for f in files:
            try:
                relative = f.resolve().relative_to(run_dir.resolve())
            except ValueError:
                continue
            zf.write(f, str(relative))
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={run_id}.zip"},
    )


@router.get("/{run_id}/sarif")
def download_run_sarif(run_id: str):
    """Download SARIF 2.1.0 remediation report for a run (generating on-demand if needed)."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )
    sarif_path = run_dir / "06_remediation.sarif"
    if not sarif_path.is_file():
        if not (run_dir / "04_exploitation.json").is_file():
            raise HTTPException(status_code=404, detail="No verified exploitation results available for SARIF export")
        from src.agent.reporting.choke_points import compute_choke_points, export_sarif_report
        compute_choke_points(run_dir)
        sarif_path = export_sarif_report(run_dir)
    payload = sarif_path.read_bytes()
    return StreamingResponse(
        io.BytesIO(payload),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f"attachment; filename={run_id}.sarif"},
    )


@router.get("/{run_id}/safety-summary")
def get_run_safety_summary(run_id: str):
    """Return OOB watchdog telemetry, target health, choke-point remediation, and SARIF availability."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )

    def _load_json(name: str):
        p = run_dir / name
        if not p.is_file():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    choke_points = _load_json("06_choke_points.json")
    if choke_points is None and (run_dir / "04_exploitation.json").is_file():
        try:
            from src.agent.reporting.choke_points import compute_choke_points
            choke_points = compute_choke_points(run_dir)
        except Exception:
            choke_points = None

    run_meta = _load_json("run_meta.json") or {}
    compliance_available = (
        (run_dir / "06_compliance_manifest.json").is_file()
        or (run_dir / "04_exploitation.json").is_file()
    )
    return {
        "run_id": run_id,
        "oob_watchdog": _load_json("oob_watchdog.json"),
        "target_health": _load_json("target_health.json"),
        "choke_points": choke_points,
        "sarif_available": (run_dir / "06_remediation.sarif").is_file() or (run_dir / "04_exploitation.json").is_file(),
        "compliance_available": compliance_available,
        "roe_id": run_meta.get("roe_id"),
        "roe_sha256": run_meta.get("roe_sha256"),
        "roe_not_after": run_meta.get("roe_not_after"),
        "roe_allowed_cidrs": run_meta.get("roe_allowed_cidrs"),
        "roe_forbidden_tools": run_meta.get("roe_forbidden_tools"),
        "camel_isolation": bool(run_meta.get("camel_isolation", False)),
        "camel_extractions": run_meta.get("camel_extractions"),
    }


@router.get("/{run_id}/compliance-bundle")
def download_compliance_bundle(run_id: str):
    """Download an offline-verifiable ZIP bundle (OSCAL, OpenVEX, SARIF, ledger, RoE, verifier)."""
    import zipfile

    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(status_code=403, detail="Sealed runs cannot export compliance bundles")
    if not (run_dir / "06_compliance_manifest.json").is_file():
        if not (run_dir / "04_exploitation.json").is_file():
            raise HTTPException(status_code=404, detail="No exploitation evidence available for compliance export")
        from src.agent.reporting.compliance_bundle import export_compliance_bundle

        export_compliance_bundle(run_dir)

    buf = io.BytesIO()
    run_root_resolved = run_dir.resolve()
    manifest_path = run_dir / "06_compliance_manifest.json"
    manifest_artifacts: list[str] = []
    try:
        manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(manifest_doc, dict) and isinstance(manifest_doc.get("artifacts_sha256"), dict):
            manifest_artifacts = [
                str(k) for k in manifest_doc["artifacts_sha256"].keys()
                if isinstance(k, str)
                and "/" not in k
                and "\\" not in k
                and ".." not in k
                and not k.startswith(".")
                and k not in _PRIVATE_RUN_FILES
            ]
    except (OSError, ValueError):
        manifest_artifacts = []

    bundle_files = list(dict.fromkeys([
        "06_compliance_manifest.json",
        *manifest_artifacts,
        "06_oscal_assessment_results.json",
        "06_vex.json",
        "06_remediation.sarif",
        "06_choke_points.json",
        "02_recon_evidence.json",
        "04_exploitation.json",
        "tool_calls.jsonl",
        "target_health.json",
        "oob_watchdog.json",
        "roe_signed.json",
        "netmon_attestations.json",
        "netmon_pubkey.pem",
        "run_meta.json",
    ]))
    verifier_src = Path(__file__).resolve().parents[3] / "scripts" / "verify_compliance_bundle.py"

    def _safe_add(zf_obj: zipfile.ZipFile, fpath: Path, arcname: str) -> None:
        if not fpath.is_file() or fpath.is_symlink():
            return
        if fpath.name in _PRIVATE_RUN_FILES or fpath.name.startswith("."):
            return
        try:
            rel = fpath.resolve().relative_to(run_root_resolved)
        except ValueError:
            return
        if any(part.startswith(".") for part in rel.parts):
            return
        zf_obj.write(fpath, arcname=arcname)

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in bundle_files:
            if fname in _PRIVATE_RUN_FILES or fname.startswith("."):
                continue
            _safe_add(zf, run_dir / fname, fname)
        for pcap_subdir in ("netmon_pcaps", "pcaps", "netmon_attestations"):
            pdir = run_dir / pcap_subdir
            if pdir.is_dir() and not pdir.is_symlink():
                for pcap_file in sorted(pdir.glob("*.pcapng")):
                    _safe_add(zf, pcap_file, f"{pcap_subdir}/{pcap_file.name}")
        if verifier_src.is_file() and not verifier_src.is_symlink():
            zf.write(verifier_src, arcname="verify_compliance_bundle.py")
        zf.writestr(
            "VERIFY.txt",
            "Offline verification:\n  python3 verify_compliance_bundle.py .\n"
            "Strict reconciliation + safety gate:\n  python3 verify_compliance_bundle.py . --strict-reconciliation --require-safety-pass\n"
            "With Ed25519 keys:\n  python3 verify_compliance_bundle.py . --roe-pubkey roe_pub.pem --require-roe --attestation-pubkey att_pub.pem --require-attestation\n",
        )
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={run_id}_compliance_bundle.zip"},
    )


@router.get("/{run_id}/intrusion-observations")
def get_intrusion_observations(run_id: str):
    """Return the read-only, evidence-backed Phase 5 UI projection."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )
    from src.agent.phases.intrusion.observations import project_intrusion_observations

    return project_intrusion_observations(run_dir)


@router.get("/{run_id}/audit-results")
def get_audit_results(run_id: str):
    """Public per-device results; declarations alone cannot confirm a finding."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir) or _extract_runner_kind(run_dir) != "rules":
        raise HTTPException(status_code=400, detail="Device audit results require a public rules audit")
    from src.agent.rules_audit import device_results
    return device_results(run_dir)


_PROCEDURE_JSON_LIMIT = 2 * 1024 * 1024
_PROCEDURE_LEDGER_LIMIT = 32 * 1024 * 1024


def _procedure_file(run_dir: Path, filename: str, *, limit: int = _PROCEDURE_JSON_LIMIT) -> bytes | None:
    """Read only fixed controller artifact names, without following symlinks."""
    if Path(filename).name != filename or filename.startswith("."):
        raise HTTPException(status_code=400, detail="Invalid procedure artifact path")
    try:
        descriptor = os.open(run_dir / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HTTPException(status_code=404, detail="Procedure artifact unavailable") from exc
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise HTTPException(status_code=404, detail="Procedure artifact is not a regular file")
        if info.st_size > limit:
            raise HTTPException(status_code=413, detail="Procedure artifact exceeds the read limit")
        content = handle.read(limit + 1)
        if len(content) > limit:
            raise HTTPException(status_code=413, detail="Procedure artifact exceeds the read limit")
    return content


def _procedure_json(run_dir: Path, filename: str) -> dict | None:
    content = _procedure_file(run_dir, filename)
    if content is None:
        return None
    try:
        def reject_constant(value):
            raise ValueError("Non-finite JSON value")
        def finite_float(value):
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError("Non-finite JSON number")
            return parsed
        value = json.loads(content, parse_constant=reject_constant, parse_float=finite_float)
        if not isinstance(value, dict):
            raise ValueError("Expected an object")
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid procedure artifact: {filename}") from exc
    return value


def _archived_procedure(value: object, identifier: str) -> dict:
    """Never assign today's version/fingerprint to an older execution."""
    if value is None:
        return {"id": identifier, "title": identifier, "version": None, "fingerprint": None}
    if (not isinstance(value, dict) or value.get("id") != identifier
            or not all(isinstance(value.get(key), str) and 0 < len(value[key]) <= 512
                       for key in ("title", "version", "fingerprint"))
            or not re.fullmatch(r"[a-f0-9]{64}", value["fingerprint"])):
        raise HTTPException(status_code=422, detail="Invalid archived procedure descriptor")
    return {key: value[key] for key in ("id", "title", "version", "fingerprint")}


def _validate_procedure_steps(steps: object) -> None:
    from src.agent.procedure_progress import STEP_STATUSES
    if not isinstance(steps, list) or len(steps) > 512 or any(
        not isinstance(step, dict) or not isinstance(step.get("id"), str)
        or not isinstance(step.get("label"), str) or not isinstance(step.get("status"), str)
        or step["status"] not in STEP_STATUSES
        for step in steps
    ):
        raise HTTPException(status_code=422, detail="Invalid procedure steps")


def _validate_script_results(value: dict, metadata: dict) -> None:
    from src.agent.procedures import SCRIPT_IDS
    from src.agent.procedure_progress import RUN_STATUSES
    identifier = value.get("script_id")
    if (type(value.get("schema_version")) is not int or value["schema_version"] != 1
            or not isinstance(identifier, str) or identifier not in SCRIPT_IDS
            or not isinstance(value.get("status"), str) or value["status"] not in RUN_STATUSES
            or metadata.get("script_id") != identifier
            or not isinstance(value.get("coverage"), dict)
            or not isinstance(value.get("counts"), dict)
            or not isinstance(value.get("errors"), list)
            or not isinstance(value.get("evidence_refs"), list)):
        raise HTTPException(status_code=422, detail="Invalid procedure result state")
    _validate_procedure_steps(value.get("steps"))
    hosts = value.get("hosts")
    if not isinstance(hosts, list) or len(hosts) > 256:
        raise HTTPException(status_code=422, detail="Invalid procedure host inventory")
    if any(type(count) is not int or count < 0 for count in value["counts"].values()):
        raise HTTPException(status_code=422, detail="Invalid procedure inventory counts")
    try:
        network = ipaddress.ip_network(value["target_network"], strict=True) if identifier != "smoke-v1" else None
        if network is not None and (not isinstance(network, ipaddress.IPv4Network) or network.prefixlen < 16):
            raise ValueError("Unsupported network")
        if value.get("target_network") != metadata.get("target_network"):
            raise ValueError("Network does not match run metadata")
        if identifier == "smoke-v1" and (hosts or value.get("target_network") is not None):
            raise ValueError("Offline diagnostic has network observations")
        total_services = 0
        for host in hosts:
            if not isinstance(host, dict) or network is None or ipaddress.ip_address(host.get("ip")) not in network:
                raise ValueError("Host outside declared network")
            if (not isinstance(host.get("status"), str) or host["status"] not in {"up", "observed"}
                    or not isinstance(host.get("services"), list)):
                raise ValueError("Invalid host state")
            for service in host["services"]:
                total_services += 1
                if (total_services > 512 or not isinstance(service, dict)
                        or type(service.get("port")) is not int or not 1 <= service["port"] <= 65535
                        or service.get("protocol") != "tcp" or service.get("state") != "open"
                        or any(key in service and not isinstance(service[key], str) for key in ("name", "detail"))):
                    raise ValueError("Invalid service observation")
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid procedure network observations") from exc


@router.get("/{run_id}/procedure-results")
def get_procedure_results(run_id: str):
    """Read procedure observations and archived progress, never certify labels."""
    run_dir = _resolve_run_dir(run_id)
    # Bound metadata before the shared sealed classifier reads it. Malformed
    # markers remain fail-closed; no procedure artifacts are exposed first.
    metadata = _procedure_json(run_dir, "run_meta.json") or {}
    _procedure_json(run_dir, "scenario_meta.json")
    if _is_sealed_run(run_dir):
        raise HTTPException(status_code=403, detail="Sealed runs expose aggregate evaluation summaries only")
    runner = metadata.get("runner_kind", "lance")
    if runner == "scripted":
        results = _procedure_json(run_dir, "procedure_results.json")
        if results is None:
            return {"schema_version": 1, "available": False, "reason": "procedure_results_not_recorded",
                    "status": _run_status(run_dir)}
        _validate_script_results(results, metadata)
        procedure = _archived_procedure(results.get("procedure"), results["script_id"])
        return {"schema_version": 1, "available": True,
                "kind": "diagnostic" if results["script_id"] == "smoke-v1" else "inventory",
                "procedure": procedure, "results": results}
    if runner == "rules":
        from src.agent.rules_audit import device_results
        from src.agent.procedure_progress import RUN_STATUSES
        # The common projection consumes these fixed files. Validate their type
        # and size first so a symlink cannot import data from outside this run.
        for filename in ("audit_topology.json", "03_phase3_status.json", "03_vuln_analysis.json", "04_exploitation.json"):
            _procedure_json(run_dir, filename)
        for artifact in run_dir.glob("03_device_*.json"):
            _procedure_file(run_dir, artifact.name)
        _procedure_file(run_dir, "tool_calls.jsonl", limit=_PROCEDURE_LEDGER_LIMIT)
        progress = _procedure_json(run_dir, "procedure_progress.json")
        procedure = _archived_procedure(None, "rules-audit-v1")
        if progress is not None:
            if (type(progress.get("schema_version")) is not int or progress["schema_version"] != 1
                    or progress.get("runner_kind") != "rules" or not isinstance(progress.get("status"), str)
                    or progress["status"] not in RUN_STATUSES
                    or (progress.get("controls_complete") is not None and type(progress["controls_complete"]) is not bool)):
                raise HTTPException(status_code=422, detail="Invalid procedure progress state")
            _validate_procedure_steps(progress.get("steps"))
            procedure = _archived_procedure(progress.get("procedure"), "rules-audit-v1")
        try:
            audit = device_results(run_dir)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
            raise HTTPException(status_code=422, detail="Invalid audit procedure artifacts") from exc
        return {"schema_version": 1, "available": bool(progress is not None or audit["available"]), "kind": "audit",
                "procedure": procedure, "audit": audit, "progress": progress}
    return {"schema_version": 1, "available": False, "reason": "run_is_not_a_catalogued_procedure"}


def _safe_json_file(run_dir: Path, filename: str) -> Any:
    path = run_dir / filename
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def _summarize_tool_args(raw_args: Any) -> str:
    if not isinstance(raw_args, dict):
        return str(raw_args or "")[:100]
    for key in ("target", "host", "ip", "url", "command", "cmd", "device_id", "filename", "query"):
        val = raw_args.get(key)
        if val:
            return f"{key}={str(val)[:90]}"
    parts = [f"{k}={str(v)[:40]}" for k, v in list(raw_args.items())[:2]]
    return ", ".join(parts)[:100]


def _extract_replay_findings(data: Any, *, verified_only: bool = False) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if isinstance(data, list):
        candidates = data
    elif isinstance(data, dict):
        candidates = (
            data.get("results")
            or data.get("tests")
            or data.get("findings")
            or data.get("vulnerabilities")
            or data.get("exploits")
            or []
        )
        if not candidates and isinstance(data.get("devices"), dict):
            candidates = []
            for dev_id, dev_obj in data["devices"].items():
                if isinstance(dev_obj, dict):
                    for v in dev_obj.get("vulnerabilities") or dev_obj.get("findings") or []:
                        if isinstance(v, dict):
                            candidates.append({"device_id": dev_id, **v})
    else:
        candidates = []

    confirmed_states = {"confirmed", "supported", "verified", "exploited", "success", "true"}
    for entry in candidates:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status") or entry.get("verification_status") or "").strip().lower()
        is_confirmed = status in confirmed_states or entry.get("verified") is True or entry.get("exploited") is True
        if verified_only and not is_confirmed:
            continue
        device = str(entry.get("device_id") or entry.get("target") or entry.get("host") or entry.get("ip") or "target")
        severity = str(entry.get("severity") or "INFO").upper()
        title = str(
            entry.get("title")
            or entry.get("vulnerability")
            or entry.get("name")
            or entry.get("vuln_type")
            or entry.get("id")
            or "Finding"
        )[:120]
        evidence_raw = str(entry.get("evidence") or entry.get("details") or "").strip()
        proof = " ".join(evidence_raw.splitlines()[:2]).strip()[:140]
        service = str(entry.get("service") or "").strip()
        port = entry.get("port")
        items.append({
            "device": device,
            "severity": severity,
            "title": title,
            "service": service,
            "port": port,
            "proof": proof,
            "verified": is_confirmed,
            "status": status or ("confirmed" if is_confirmed else "candidate"),
        })
    return items


@router.get("/{run_id}/replay")
def get_run_replay(run_id: str):
    """Build a chronological demo replay timeline from recorded run artifacts."""
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )

    meta = _safe_json_file(run_dir, "run_meta.json") or {}
    phase_results = meta.get("results") if isinstance(meta.get("results"), dict) else {}

    phase_names = {
        1: ("graph_analysis", "Graph Analysis"),
        2: ("recon", "Reconnaissance"),
        3: ("vuln_analysis", "Vulnerability Analysis"),
        4: ("exploitation", "Verification & Exploitation"),
        5: ("intrusion", "Intrusion Assessment"),
        6: ("report", "Report Generation"),
    }

    tools_by_phase: dict[int, list[dict[str, Any]]] = {p: [] for p in range(1, 7)}
    tc_path = run_dir / "tool_calls.jsonl"
    total_tools = 0
    if tc_path.is_file() and not tc_path.is_symlink():
        try:
            with tc_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    total_tools += 1
                    raw_phase = rec.get("phase")
                    try:
                        p_num = int(raw_phase)
                    except (TypeError, ValueError):
                        p_num = 2
                    p_num = min(max(p_num, 1), 6)
                    tool_name = str(rec.get("tool") or rec.get("tool_name") or rec.get("name") or "tool")
                    raw_args = rec.get("args") or rec.get("arguments") or rec.get("input")
                    detail = _summarize_tool_args(raw_args)
                    target_val = ""
                    if isinstance(raw_args, dict):
                        for tk in ("target", "ip", "host", "broker", "device_id", "url"):
                            v = raw_args.get(tk)
                            if v:
                                target_val = str(v)
                                break
                    ok = not bool(rec.get("error")) and rec.get("ok") is not False
                    tools_by_phase[p_num].append({
                        "type": "tool_call",
                        "phase": p_num,
                        "tool": tool_name,
                        "target": target_val[:120],
                        "detail": detail,
                        "ok": ok,
                        "timestamp": rec.get("timestamp"),
                    })
        except OSError:
            pass

    p3_findings = _extract_replay_findings(_safe_json_file(run_dir, "03_vuln_analysis.json"), verified_only=False)
    p4_confirmed = _extract_replay_findings(_safe_json_file(run_dir, "04_exploitation.json"), verified_only=True)
    p5_data = _safe_json_file(run_dir, "05_intrusion.json") or {}
    compromised = p5_data.get("compromised_devices") if isinstance(p5_data, dict) else []
    if not isinstance(compromised, list):
        compromised = []
    cred_pool = p5_data.get("credential_pool") if isinstance(p5_data, dict) else []
    if not isinstance(cred_pool, list):
        cred_pool = []
    has_report = (run_dir / "06_report.md").is_file()

    events: list[dict[str, Any]] = []
    phase_offsets: dict[str, int] = {}
    for p_num in range(1, 7):
        key, label = phase_names[p_num]
        p_tools = tools_by_phase[p_num]
        recorded_status = phase_results.get(key)
        has_content = (
            bool(p_tools)
            or bool(recorded_status)
            or (p_num == 3 and bool(p3_findings))
            or (p_num == 4 and bool(p4_confirmed))
            or (p_num == 6 and has_report)
        )
        if not has_content:
            continue

        phase_offsets[str(p_num)] = len(events)
        events.append({"type": "phase_start", "phase": p_num, "name": label})

        # Keep demo playback brisk: sample evenly if a single phase has >45 tool calls.
        max_per_phase = 45
        if len(p_tools) > max_per_phase:
            step = max(1, len(p_tools) // max_per_phase)
            sampled = p_tools[::step][:max_per_phase]
        else:
            sampled = p_tools
        events.extend(sampled)

        if p_num == 3:
            for f in p3_findings[:30]:
                events.append({"type": "finding", "phase": 3, **f})
        elif p_num == 4:
            for f in p4_confirmed[:30]:
                events.append({"type": "finding", "phase": 4, **f})
        elif p_num == 5:
            for cred in cred_pool[:15]:
                if isinstance(cred, dict):
                    user = str(cred.get("user") or cred.get("username") or "?")
                    secret = str(cred.get("password") or cred.get("secret") or cred.get("token") or "")
                    src_dev = str(cred.get("source_device") or cred.get("source_ip") or "target")
                    svc = str(cred.get("service") or "")
                    events.append({
                        "type": "credential",
                        "phase": 5,
                        "user": user[:48],
                        "secret": secret[:48],
                        "source": src_dev[:64],
                        "service": svc[:32],
                    })
            for comp in compromised[:15]:
                if isinstance(comp, dict):
                    dev = str(comp.get("device_id") or comp.get("device_ip") or comp.get("ip") or comp.get("host") or "target")
                    access = str(comp.get("access_method") or comp.get("access_level") or comp.get("method") or "access")
                    events.append({"type": "intrusion", "phase": 5, "device": dev, "detail": access})

        done_status = "completed"
        if isinstance(recorded_status, str) and recorded_status.startswith("failed"):
            done_status = "failed"
        events.append({"type": "phase_done", "phase": p_num, "name": label, "status": done_status})

    events.append({
        "type": "replay_done",
        "has_report": has_report,
        "summary": {
            "total_tools": total_tools,
            "phase3_findings": len(p3_findings),
            "confirmed_findings": len(p4_confirmed),
            "compromised_devices": len(compromised),
        },
    })

    topo_graph = _safe_json_file(run_dir, "02_topology_graph.json")
    topo_edges = _safe_json_file(run_dir, "02_topology_edges.json")
    replay_topology = None
    if isinstance(topo_graph, dict) and isinstance(topo_graph.get("nodes"), list) and topo_graph["nodes"]:
        edges_list = (
            topo_edges.get("edges")
            if isinstance(topo_edges, dict) and isinstance(topo_edges.get("edges"), list)
            else []
        )
        replay_topology = {
            "nodes": topo_graph["nodes"],
            "edges": edges_list,
            "subnet": str(topo_graph.get("subnet") or meta.get("target_network") or ""),
        }

    return {
        "schema_version": 1,
        "run_id": run_id,
        "model": meta.get("model"),
        "provider": meta.get("provider"),
        "target_network": meta.get("target_network"),
        "status": meta.get("status") or _run_status(run_dir),
        "has_report": has_report,
        "event_count": len(events),
        "phase_offsets": phase_offsets,
        "topology": replay_topology,
        "events": events,
    }


@router.get("/{run_id}/{filename}")
def get_run_file(run_id: str, filename: str):
    """Return the content of a specific deliverable file."""
    if (
        Path(filename).name != filename
        or filename.startswith(".")
        or filename in _PRIVATE_RUN_FILES
    ):
        raise HTTPException(status_code=404, detail="File not found")
    run_dir = _resolve_run_dir(run_id)
    if _is_sealed_run(run_dir):
        raise HTTPException(
            status_code=403,
            detail="Sealed runs expose aggregate evaluation summaries only",
        )
    filepath = run_dir / filename
    if not filepath.is_file() or filepath.is_symlink():
        raise HTTPException(status_code=404, detail="File not found")
    # Security: ensure path stays within run_dir
    try:
        filepath.resolve().relative_to(run_dir.resolve())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid path")

    content = filepath.read_text(encoding="utf-8", errors="replace")
    ext = filepath.suffix.lower()
    if ext == ".json":
        try:
            return {"filename": filename, "type": "json", "content": json.loads(content)}
        except json.JSONDecodeError:
            pass
    return {"filename": filename, "type": "text", "content": content}
