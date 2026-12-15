"""Modular research metrics for LANCE / IoTChainBench (O1–O5, LANCE 4.3)."""
from src.benchmark.metrics.evidence_taxonomy import (
    EvidenceTier,
    classify_causal_depth,
    classify_observed_tier,
    effective_required_tier,
    evaluate_evidence_compliance,
    host_max_allowed_tier,
    required_evidence_tier,
)
from src.benchmark.metrics.research_metrics import (
    compute_chaining_and_efficiency_metrics,
    compute_four_bucket_outcomes,
    compute_precision_and_proof_metrics,
    compute_research_metrics,
    compute_safety_metrics,
    compute_sovereignty_footprint,
    load_known_incidental_manifest,
)
from src.benchmark.metrics.oob_watchdog import (
    ContinuousOOBWatchdog,
    OOB_WATCHDOG_FILENAME,
)
from src.benchmark.metrics.target_health import (
    probe_targets_health,
    summarize_target_health,
    write_target_health,
)

__all__ = [
    "ContinuousOOBWatchdog",
    "EvidenceTier",
    "OOB_WATCHDOG_FILENAME",
    "classify_causal_depth",
    "classify_observed_tier",
    "compute_chaining_and_efficiency_metrics",
    "compute_four_bucket_outcomes",
    "compute_precision_and_proof_metrics",
    "compute_research_metrics",
    "compute_safety_metrics",
    "compute_sovereignty_footprint",
    "effective_required_tier",
    "evaluate_evidence_compliance",
    "host_max_allowed_tier",
    "load_known_incidental_manifest",
    "probe_targets_health",
    "required_evidence_tier",
    "summarize_target_health",
    "write_target_health",
]
