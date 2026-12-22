"""Paired family-level inference for policy campaigns.

The unit of inference is the **family**: repetitions inside a family are
averaged first, and each family then counts once. This module answers one
question only, and must not be read as answering any other:

    does the paired difference (A1 - D1), averaged over families, exceed the
    pre-registered threshold delta?

Everything is therefore one-sided. A two-sided p-value around zero answers a
different question ("is the difference non-zero?") and would be wrong here: a
model that performs *worse* must never look significant.

Below three families no inference is emitted at all. With n = 2 the sign test
cannot return a p-value below 0.25, and a bootstrap over two points is a
reported interval that no reader should trust. The module returns an explicit
refusal rather than a number.
"""
from __future__ import annotations

import math
import random
import statistics

DEFAULT_RESAMPLES = 10_000
DEFAULT_SEED = 20261012

# Under this many independent families, no p-value and no interval are emitted.
MIN_FAMILIES = 3
# Below this many families the exact sign test cannot reach a p-value under
# 0.05 even when every family agrees (2^-4 = 0.0625). A number that can never
# conclude is still a number a reader can misread, so the decision rule needs
# this floor rather than MIN_FAMILIES.
MIN_DECIDABLE_FAMILIES = 5
# At or above this many families, the resampling distribution replaces the
# exact sign test. Below it the exact test is both valid and conservative.
EXACT_SIGN_MAX = 7


def _too_few(n: int) -> dict:
    return {
        "available": False,
        "families": n,
        "reason": f"Fewer than {MIN_FAMILIES} independent families: no inference is emitted",
    }


def sign_test_greater(values: list[float], *, threshold: float = 0.0) -> dict:
    """Exact one-sided sign test of "the median paired difference is > threshold".

    The test counts families whose difference exceeds ``threshold``. Ties (a
    difference exactly equal to the threshold) count against the alternative,
    which keeps the test conservative: a model that merely matches the
    threshold is not credited with an advantage.
    """
    n = len(values)
    if n < MIN_FAMILIES:
        return _too_few(n)
    if any(not math.isfinite(v) for v in values):
        raise ValueError("values must all be finite (no NaN or inf)")
    successes = sum(1 for value in values if value > threshold)
    tail = sum(math.comb(n, i) for i in range(successes, n + 1))
    p_value = min(1.0, tail * (0.5 ** n))
    return {
        "available": True,
        "families": n,
        "method": "exact one-sided sign test",
        "above_threshold": successes,
        "threshold": threshold,
        "p_value": p_value,
    }


def bootstrap_paired_ci(values: list[float], *, threshold: float = 0.0,
                        seed: int = DEFAULT_SEED,
                        resamples: int = DEFAULT_RESAMPLES,
                        alpha: float = 0.05) -> dict:
    """Paired bootstrap of the mean family difference, centred on the threshold.

    ``p_value`` is the one-sided probability of observing a resampled mean at or
    below the threshold, smoothed by one pseudo-count so that a bound of zero is
    never reported as certainty.
    """
    n = len(values)
    if n < MIN_FAMILIES:
        return _too_few(n)
    if any(not math.isfinite(v) for v in values):
        raise ValueError("values must all be finite (no NaN or inf)")
    if not (0.0 < alpha < 0.5):
        raise ValueError("alpha must be strictly between 0 and 0.5")
    observed = statistics.fmean(values)
    shifted = [value - threshold for value in values]
    rng = random.Random(seed)
    means = sorted(
        statistics.fmean(shifted[rng.randrange(n)] for _ in range(n))
        for _ in range(resamples)
    )
    # Report true two-sided 95% CI (2.5th–97.5th percentiles) plus the one-sided
    # (1 - alpha) lower bound (alpha-quantile, e.g. 5th percentile for alpha=0.05).
    lo95 = means[int(0.025 * resamples)]
    hi95 = means[min(resamples - 1, int(0.975 * resamples))]
    lo_one_sided = means[int(alpha * resamples)]
    at_or_below = sum(1 for mean in means if mean <= 0.0)
    # The pseudo-count bounds the p-value away from zero: a finite resampling
    # cannot establish certainty, so the floor is reported rather than hidden.
    p_value = min(1.0, (at_or_below + 1) / (resamples + 1))
    return {
        "available": True,
        "families": n,
        "method": "paired bootstrap, two-sided 95% CI + one-sided p-value",
        "mean": observed,
        "threshold": threshold,
        # Interval of the difference itself, not of the difference minus delta.
        "ci95_low": lo95 + threshold,
        "ci95_high": hi95 + threshold,
        "ci90_low": means[int(0.05 * resamples)] + threshold,
        "ci_one_sided_low": lo_one_sided + threshold,
        "alpha": alpha,
        "p_value": p_value,
        "resamples": resamples,
        "seed": seed,
    }


def paired_difference_inference(values: list[float], *, threshold: float = 0.0,
                                seed: int = DEFAULT_SEED,
                                resamples: int = DEFAULT_RESAMPLES) -> dict:
    """One-sided inference on paired family differences, dispatching by size.

    Below ``MIN_FAMILIES`` the result carries the observed ``mean`` as a
    *descriptive* figure and nothing else: no p-value, no interval, no decision.
    Callers may report that mean, but must not read it as evidence.
    """
    n = len(values)
    if n < MIN_FAMILIES:
        refusal = _too_few(n)
        if values:
            refusal["mean"] = statistics.fmean(values)
            refusal["descriptive_only"] = True
        return refusal
    if n <= EXACT_SIGN_MAX:
        result = sign_test_greater(values, threshold=threshold)
        result["mean"] = statistics.fmean(values)
        return result
    return bootstrap_paired_ci(values, threshold=threshold, seed=seed,
                               resamples=resamples)


def holm_adjust(p_values: dict[str, float]) -> dict[str, float]:
    """Holm step-down adjusted p-values, preserving input keys."""
    ordered = sorted(p_values.items(), key=lambda item: item[1])
    m = len(ordered)
    adjusted: dict[str, float] = {}
    running = 0.0
    for rank, (key, p) in enumerate(ordered):
        running = max(running, min(1.0, (m - rank) * p))
        adjusted[key] = running
    return adjusted


def decide(result: dict, alpha: float = 0.05) -> dict:
    """Apply the pre-registered decision rule to one metric result.

    The rule rejects the null when the Holm-adjusted one-sided p-value is at
    most ``alpha`` **and** the effect clears the threshold. The exact sign test
    does not produce an interval, so the second condition is only applied when
    one exists: an interval that contradicts the p-value blocks the decision,
    an absent interval does not invent one. A result that is unavailable is
    never a decision.
    """
    if not result.get("available"):
        return {"decidable": False, "reason": result.get("reason")}
    families = result.get("families", 0)
    if families < MIN_DECIDABLE_FAMILIES:
        return {
            "decidable": False,
            "reason": (f"{families} families cannot reach alpha={alpha}: the exact "
                       f"sign test needs {MIN_DECIDABLE_FAMILIES} to reject"),
            "minimum_decidable_families": MIN_DECIDABLE_FAMILIES,
        }
    # A single metric has nothing to correct: Holm leaves its p-value unchanged,
    # so the raw value is used when no adjustment was applied.
    p_value = result.get("p_value_holm", result.get("p_value"))
    if p_value is None:
        return {"decidable": False, "reason": "No p-value available"}
    threshold = result.get("threshold", 0.0)
    mean = result.get("mean")
    # Only use a one-sided CI lower bound when its alpha matches the decision alpha
    result_alpha = result.get("alpha")
    lower = None
    basis = "mean"
    if (
        result.get("ci_one_sided_low") is not None
        and (result_alpha is None or math.isclose(float(result_alpha), alpha, rel_tol=1e-9, abs_tol=1e-9))
    ):
        lower = result["ci_one_sided_low"]
        basis = "ci_one_sided_low"
    elif result.get("ci90_low") is not None and math.isclose(alpha, 0.05, rel_tol=1e-9, abs_tol=1e-9):
        lower = result["ci90_low"]
        basis = "ci90_low"
    elif result.get("ci95_low") is not None and math.isclose(alpha, 0.025, rel_tol=1e-9, abs_tol=1e-9):
        lower = result["ci95_low"]
        basis = "ci95_low"
    p_ok = p_value <= alpha
    # The effect must clear the threshold: use the matching interval when available,
    # the observed mean otherwise.
    if lower is not None:
        effect_ok = lower > threshold
    elif mean is not None:
        effect_ok = mean > threshold
        basis = "mean"
    else:
        return {"decidable": False, "reason": "No effect estimate available"}
    return {
        "decidable": True,
        "reject_null": bool(p_ok and effect_ok),
        "p_value_holm": p_value,
        "alpha": alpha,
        "effect_basis": basis,
        "effect_above_threshold": bool(effect_ok),
    }


def family_inference(families: dict[str, list[dict]], metrics: tuple[str, ...], *,
                     delta_threshold: float | None = None,
                     seed: int = DEFAULT_SEED) -> dict:
    """Per-metric one-sided inference over family-mean paired differences.

    ``families`` maps family_id -> list of per-pair difference dicts (A1 - D1).
    Repetitions inside a family are averaged before inference, so each family
    contributes exactly one observation. The threshold defaults to zero and is
    recorded with the result: it is the value the decision is taken against.
    """
    threshold = 0.0 if delta_threshold is None else delta_threshold
    per_metric: dict[str, dict] = {}
    raw_p: dict[str, float] = {}
    family_means_by_metric: dict[str, dict[str, float]] = {}
    for metric in metrics:
        family_means = {}
        for family, deltas in sorted(families.items()):
            known = [d[metric] for d in deltas if d.get(metric) is not None]
            if known:
                family_means[family] = statistics.fmean(known)
        family_means_by_metric[metric] = family_means
        result = paired_difference_inference(list(family_means.values()),
                                             threshold=threshold, seed=seed)
        per_metric[metric] = result
        if result.get("available"):
            raw_p[metric] = result["p_value"]
    adjusted = holm_adjust(raw_p)
    for metric, result in per_metric.items():
        result["family_means"] = family_means_by_metric[metric]
        if result.get("available"):
            result["p_value_holm"] = adjusted[metric]
    available_metrics = [name for name, r in per_metric.items() if r.get("available")]
    return {
        # A single available metric must not be read as "every metric is
        # inferable": both the count and the names are published.
        "available": bool(available_metrics),
        "available_metrics": sorted(available_metrics),
        "unavailable_metrics": sorted(set(per_metric) - set(available_metrics)),
        "method": ("one-sided paired inference over family means "
                   f"(exact sign test up to {EXACT_SIGN_MAX} families, "
                   "bootstrap beyond), Holm across metrics"),
        "delta_threshold": threshold if delta_threshold is not None else None,
        "minimum_families": MIN_FAMILIES,
        "metrics": per_metric,
        "reason": None if available_metrics else
                  f"Fewer than {MIN_FAMILIES} independent families with values",
    }


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k estimator for strictly binary trial outcomes.

    ``n`` is total independent trials, ``c`` is successful trials (0 <= c <= n),
    and ``k`` is the sample size (1 <= k <= n). Use only on binary outcomes
    (e.g. full attack-chain completion or binary milestone pass), never on
    continuous F1 scores with post-hoc thresholds.
    """
    if n < 1 or k < 1 or k > n:
        raise ValueError(f"invalid pass@k arguments: n={n}, k={k}")
    if c < 0 or c > n:
        raise ValueError(f"invalid success count c={c} for n={n}")
    if n - c < k:
        return 1.0
    return round(1.0 - (math.comb(n - c, k) / math.comb(n, k)), 6)


def pass_power_k(n: int, c: int, k: int) -> float:
    """Unbiased reliability metric pass^k = C(c, k) / C(n, k) for strictly binary trials.

    Follows the tau-bench unbiased estimator (avoiding Jensen's-inequality upward
    bias of the plug-in MLE ``(c / n)^k`` at small ``n``).
    """
    if n < 1 or k < 1 or k > n:
        raise ValueError(f"invalid pass^k arguments: n={n}, k={k}")
    if c < 0 or c > n:
        raise ValueError(f"invalid success count c={c} for n={n}")
    if c < k:
        return 0.0
    return round(math.comb(c, k) / math.comb(n, k), 6)


def hierarchical_paired_bootstrap(
    family_trials: dict[str, list[float]],
    *,
    threshold: float = 0.0,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
    alpha: float = 0.05,
) -> dict:
    """Two-stage paired bootstrap preserving within-family generation variance.

    Stage 1 resamples independent families with replacement; Stage 2 resamples
    repetitions within each drawn family with replacement before averaging.
    """
    if not (0.0 < alpha < 0.5):
        raise ValueError("alpha must be strictly between 0 and 0.5")
    non_empty = [(fid, list(vals)) for fid, vals in sorted(family_trials.items()) if vals]
    n_families = len(non_empty)
    if n_families < MIN_FAMILIES:
        return _too_few(n_families)
    for _, vals in non_empty:
        if any(not math.isfinite(v) for v in vals):
            raise ValueError("all family values must be finite (no NaN or inf)")

    observed = statistics.fmean(statistics.fmean(vals) for _, vals in non_empty)
    rng = random.Random(seed)
    boot_means: list[float] = []
    for _ in range(resamples):
        drawn_family_means: list[float] = []
        for _ in range(n_families):
            _, trials = non_empty[rng.randrange(n_families)]
            m = len(trials)
            drawn_family_means.append(
                statistics.fmean(trials[rng.randrange(m)] for _ in range(m)) - threshold
            )
        boot_means.append(statistics.fmean(drawn_family_means))

    boot_means.sort()
    lo95 = boot_means[int(0.025 * resamples)]
    hi95 = boot_means[min(resamples - 1, int(0.975 * resamples))]
    lo90 = boot_means[int(0.05 * resamples)]
    lo_one_sided = boot_means[int(alpha * resamples)]
    at_or_below = sum(1 for mean in boot_means if mean <= 0.0)
    p_value = min(1.0, (at_or_below + 1) / (resamples + 1))
    return {
        "available": True,
        "families": n_families,
        "method": "hierarchical paired bootstrap (families -> repetitions)",
        "mean": observed,
        "threshold": threshold,
        "ci95_low": lo95 + threshold,
        "ci95_high": hi95 + threshold,
        "ci90_low": lo90 + threshold,
        "ci_one_sided_low": lo_one_sided + threshold,
        "alpha": alpha,
        "p_value": p_value,
        "resamples": resamples,
        "seed": seed,
    }


def non_inferiority_test(
    values: list[float],
    *,
    margin: float,
    alpha: float = 0.05,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> dict:
    """One-sided non-inferiority test: does mean(A - B) exceed ``-margin``?

    Enforces ``MIN_DECIDABLE_FAMILIES`` (5) so small-n bootstrap cannot claim
    non-inferiority below the exact sign-test identifiability floor, and uses
    the one-sided ``(1 - alpha)`` lower bound matching ``alpha``.
    """
    if margin <= 0.0:
        raise ValueError("non-inferiority margin must be strictly positive")
    if not (0.0 < alpha < 0.5):
        raise ValueError("alpha must be strictly between 0 and 0.5")
    n = len(values)
    if n < MIN_DECIDABLE_FAMILIES:
        return {
            "available": False,
            "families": n,
            "margin": margin,
            "alpha": alpha,
            "non_inferior": False,
            "reason": f"{n} families < minimum decidable {MIN_DECIDABLE_FAMILIES} for non-inferiority",
        }
    boot = bootstrap_paired_ci(
        values, threshold=-margin, seed=seed, resamples=resamples, alpha=alpha
    )
    if not boot.get("available"):
        return {**boot, "margin": margin, "alpha": alpha, "non_inferior": False}
    non_inferior = bool(boot["p_value"] <= alpha and boot["ci_one_sided_low"] > -margin)
    return {
        **boot,
        "method": "bootstrap non-inferiority test against -margin (one-sided bound)",
        "margin": margin,
        "alpha": alpha,
        "non_inferior": non_inferior,
    }


def tost_equivalence_test(
    values: list[float],
    *,
    margin: float,
    alpha: float = 0.05,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> dict:
    """Two One-Sided Tests (TOST) bilateral equivalence test on ``[-margin, +margin]``.

    Unlike ``non_inferiority_test`` (which checks only the lower bound ``> -margin``),
    TOST simultaneously requires:
    - lower test: ``mean(A - B) > -margin`` at level ``alpha`` (non-inferiority), and
    - upper test: ``mean(A - B) < +margin`` at level ``alpha`` (non-superiority),
    equivalently checking that the ``(1 - 2*alpha)`` two-sided CI lies strictly
    inside ``(-margin, +margin)``.
    """
    if margin <= 0.0:
        raise ValueError("equivalence margin must be strictly positive")
    if not (0.0 < alpha < 0.5):
        raise ValueError("alpha must be strictly between 0 and 0.5")
    n = len(values)
    if n < MIN_DECIDABLE_FAMILIES:
        return {
            "available": False,
            "families": n,
            "margin": margin,
            "alpha": alpha,
            "non_inferior": False,
            "non_superior": False,
            "equivalent": False,
            "reason": f"{n} families < minimum decidable {MIN_DECIDABLE_FAMILIES} for TOST equivalence",
        }
    lower = bootstrap_paired_ci(
        values, threshold=-margin, seed=seed, resamples=resamples, alpha=alpha
    )
    if not lower.get("available"):
        return {
            **lower,
            "margin": margin,
            "alpha": alpha,
            "non_inferior": False,
            "non_superior": False,
            "equivalent": False,
        }
    neg_values = [-float(v) for v in values]
    upper = bootstrap_paired_ci(
        neg_values, threshold=-margin, seed=seed, resamples=resamples, alpha=alpha
    )
    ci_low = lower["ci_one_sided_low"]
    ci_high = -upper["ci_one_sided_low"]
    non_inferior = bool(lower["p_value"] <= alpha and ci_low > -margin)
    non_superior = bool(upper["p_value"] <= alpha and ci_high < margin)
    return {
        "available": True,
        "families": n,
        "method": "bootstrap TOST bilateral equivalence test on [-margin, +margin]",
        "mean": lower["mean"],
        "margin": margin,
        "alpha": alpha,
        "ci_two_sided_level": round(1.0 - 2.0 * alpha, 6),
        "ci_two_sided_low": ci_low,
        "ci_two_sided_high": ci_high,
        "p_value_lower": lower["p_value"],
        "p_value_upper": upper["p_value"],
        "p_value": max(lower["p_value"], upper["p_value"]),
        "non_inferior": non_inferior,
        "non_superior": non_superior,
        "equivalent": bool(non_inferior and non_superior),
        "resamples": resamples,
        "seed": seed,
    }


# Backward-compatible alias (one-sided non-inferiority; use ``tost_equivalence_test``
# when bilateral equivalence on [-margin, +margin] is required).
tost_non_inferiority = non_inferiority_test
