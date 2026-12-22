"""Pure evidence policy shared by report and context generation.

A model confirmation alone is not enough to enter the verified report. Keep
this policy independent from orchestration, providers, and tool execution.
"""


from typing import Any, Mapping


def phase4_evidence_level(test: dict) -> int:
    """Return a normalized Phase 4 evidence level for report scoping."""
    try:
        return int(test.get("evidence_level", 0) or 0)
    except (TypeError, ValueError):
        return 0


def is_verified_report_finding(
    test: dict,
    *,
    ledger_index: Mapping[str, Any] | None = None,
) -> bool:
    """Whether a finding has enough Phase 4 evidence for the main report.

    When ``ledger_index`` (mapping unique valid runner ``evidence_ref`` -> record)
    is provided, also requires at least one valid unique runner reference so
    report admission and compliance bundle export stay aligned.
    """
    if not (
        str(test.get("status", "")).upper() == "CONFIRMED"
        and phase4_evidence_level(test) >= 2
    ):
        return False
    if ledger_index is not None:
        refs = [str(r).strip() for r in (test.get("evidence_refs") or []) if str(r).strip()]
        return any(ref in ledger_index for ref in refs)
    return True


def verification_state(test: dict) -> str:
    """Separate an execution failure from a demonstrated negative claim.

    The current tools do not implement a general proof-of-absence validator.
    In particular FAILED/NOT_EXPLOITABLE must not mean 'false positive'.
    """
    status = str(test.get("status") or "").upper()
    if is_verified_report_finding(test):
        return "confirmed"
    if test.get("verification_attempted") is False:
        return "not_tested"
    if status in {"ERROR", "TIMEOUT"}:
        return "error"
    if status in {"SKIPPED", "UNTESTED", "NOT_TESTED"} or not status:
        return "not_tested"
    return "inconclusive"


def report_phase4_summary(summary: dict, tests: list[dict]) -> dict:
    """Project counters without altering the original evidence artifact."""
    report_summary = dict(summary or {})
    verified_count = sum(1 for test in tests if is_verified_report_finding(test))
    unverified_confirmed = sum(
        1
        for test in tests
        if str(test.get("status", "")).upper() == "CONFIRMED"
        and not is_verified_report_finding(test)
    )
    report_summary["confirmed"] = verified_count
    report_summary["verified_confirmed"] = verified_count
    report_summary["unverified_confirmed"] = unverified_confirmed
    report_summary["inconclusive"] = sum(verification_state(t) == "inconclusive" for t in tests)
    report_summary["not_tested"] = sum(verification_state(t) == "not_tested" for t in tests)
    report_summary.pop("not_exploitable", None)
    return report_summary
