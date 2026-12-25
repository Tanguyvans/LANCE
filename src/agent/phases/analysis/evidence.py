"""Normalize finding structure and tool suggestions without inventing observations."""
from __future__ import annotations
import os
import re
from urllib.parse import urlsplit
from src.benchmark.tool_registry import available_tool_names
from src.agent.exploit_evidence import extract_endpoint_paths as _extract_endpoint_paths


SCAN_EVIDENCE_ENTRY_MAX_CHARS = 2000


def scan_evidence_entry_budget() -> int:
    """Per-entry char budget for raw scanner evidence in model prompts."""
    try:
        value = int(str(os.environ.get("LANCE_PHASE3_SCAN_EVIDENCE_ENTRY_CHARS", "")).strip())
    except (TypeError, ValueError):
        return SCAN_EVIDENCE_ENTRY_MAX_CHARS
    return value if value > 0 else SCAN_EVIDENCE_ENTRY_MAX_CHARS


def _bound_tool_entries(entries: list, budget: int) -> list:
    """Cut verbose raw tool output and collapse identical soft-404 fallback clones in prompts.

    Raw persisted scan files on disk are never mutated; only the LLM prompt
    projection collapses redundant ``http_response_class == "catch_all_fallback"``
    entries into a single explicit summary per ``(origin, baseline_path)``.
    """
    kept = []
    fallback_groups: dict[tuple[str, str, str], list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            kept.append(entry)
            continue
        if entry.get("http_response_class") == "catch_all_fallback":
            url = str((entry.get("kwargs") or {}).get("url") or "")
            try:
                parsed = urlsplit(url)
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                origin = f"{parsed.scheme}://{parsed.hostname}:{port}" if parsed.hostname else ""
                path = parsed.path or "/"
            except ValueError:
                origin, path = "", url
            base = str(entry.get("matches_fallback_of") or "/")
            sha = str(entry.get("fallback_body_sha256") or "")
            fallback_groups.setdefault((origin, base, sha), []).append(path)
            continue
        result = entry.get("result")
        if isinstance(result, str) and len(result) > budget:
            entry = {
                **entry,
                "result": result[:budget] + f"…[evidence truncated: {len(result)} chars total]",
                "_evidence_truncated": True,
            }
        kept.append(entry)
    for (origin, base, sha), paths in fallback_groups.items():
        unique_paths = list(dict.fromkeys(paths))
        kept.append({
            "tool": "http_fallback_summary",
            "origin": origin,
            "baseline_path": base,
            "fallback_body_sha256": sha,
            "http_response_class": "catch_all_fallback",
            "identical_fallback_paths_count": len(unique_paths),
            "sample_paths": unique_paths[:8],
            "note": (
                f"{len(unique_paths)} probed paths returned an HTTP 200 body identical to "
                f"{base!r} (soft-404 catch-all); do not report them as separate exposed resources."
            ),
        })
    return kept


def bound_scan_evidence(scan_data: dict) -> dict:
    """Bound raw scanner evidence for full-profile device prompts.

    Accepts the device observation envelope (``scan_results`` plus the
    untouched ``findings`` list) or a bare service map. Only verbose raw
    tool output is cut, with an explicit marker and the original length;
    service entries are never dropped and finding dicts (no ``result``
    key) pass through unchanged, so nothing detected is hidden from the
    analyzer. Compact projections keep their shape (already short).
    """
    if not isinstance(scan_data, dict):
        return scan_data
    budget = scan_evidence_entry_budget()
    bounded: dict = {}
    for key, value in scan_data.items():
        if key == "scan_results" and isinstance(value, dict):
            bounded[key] = {
                service: _bound_tool_entries(entries, budget)
                if isinstance(entries, list) else entries
                for service, entries in value.items()
            }
        elif isinstance(value, list):
            bounded[key] = _bound_tool_entries(value, budget)
        else:
            bounded[key] = value
    return bounded


def _sanitize_suggested_tools(
    finding: dict,
    *,
    catalog_names: set[str] | None = None,
) -> list[str]:
    """Keep model-provided tool suggestions inside the repository catalog.

    Models often emit a CLI, package, or command-line recipe in
    ``suggested_tools`` (for example ``ffplay`` or ``nmap ssh-vulnscan``).
    Those are not callable provider functions and can steer a later phase
    toward an unavailable tool.  The raw candidate remains in the audit
    registry; the canonical finding receives only exact catalog names.  A
    hyphen is accepted solely as the display spelling of an underscored
    catalog name, such as ``ssh-audit`` -> ``ssh_audit``.
    """
    if "suggested_tools" not in finding:
        return []

    allowed = set(available_tool_names() if catalog_names is None else catalog_names)
    raw = finding.get("suggested_tools")
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, (list, tuple, set)):
        values = list(raw)
    else:
        values = []

    cleaned: list[str] = []
    for value in values:
        if not isinstance(value, (str, int, float)):
            continue
        value = str(value).replace("\n", ",")
        for item in re.split(r"[,;|\\n]+", str(value)):
            token = item.strip().strip("`'\"")
            if not token:
                continue
            canonical = token.casefold().replace("-", "_")
            if canonical in allowed and re.fullmatch(r"[a-z0-9_]+", canonical):
                if canonical not in cleaned:
                    cleaned.append(canonical)

    finding["suggested_tools"] = cleaned
    return cleaned


def _enrich_finding_structure(
    finding: dict,
    *,
    strict_schema: bool = False,
) -> dict:
    """Fill deterministic strict-v3 structure without inventing observations.

    The full profile emits the canonical strict-v3 queue, so nullable scalar
    fields from a model response are normalized to schema-neutral empty values
    before validation. Compact keeps its existing projection behavior; its
    caller deliberately leaves ``strict_schema`` disabled.
    """
    if strict_schema:
        for field in ("service", "protocol", "product", "version"):
            if finding.get(field) is None:
                finding[field] = ""
        if finding.get("endpoint") is None:
            finding["endpoint"] = ""
        if "port" not in finding:
            # The strict queue validator requires the key to be present
            # (null is accepted and means "no observed port"). One model
            # finding omitting it failed the whole Phase 3 aggregation.
            finding["port"] = None

    service = str(finding.get("service", "")).strip().casefold()
    if service and not str(finding.get("protocol", "")).strip():
        finding["protocol"] = "udp" if service in {"coap", "snmp", "bacnet"} else "tcp"
    elif str(finding.get("protocol", "")).strip().casefold() not in {"", "tcp", "udp"}:
        # protocol is the transport protocol in the strict queue. Models
        # sometimes copy the application protocol (for example http), which
        # made an otherwise valid Phase 3 artifact fail validation.
        finding["protocol"] = (
            "udp" if service in {"coap", "snmp", "bacnet"}
            else "tcp" if service else ""
        )
    if service in {"http", "https"}:
        raw_primary = str(finding.get("endpoint", "")).strip()
        stripped_primary = re.sub(
            r"(?i)^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+",
            "",
            raw_primary,
        ).strip()
        if stripped_primary != raw_primary:
            finding["endpoint"] = stripped_primary
        endpoints = _extract_endpoint_paths(
            finding.get("endpoints"), finding.get("endpoint"),
            finding.get("details"), finding.get("evidence"),
        )
        if endpoints:
            finding["endpoints"] = endpoints
            primary = str(finding.get("endpoint", "")).strip()
            # The singular field must identify one URL. Models sometimes
            # put a comma-and-space separated list of paths there. Preserve
            # its first path as primary and every path in the plural field;
            # do not split valid commas inside a path or query string.
            listed_paths = re.split(r",\s+(?=/)", primary)
            if len(listed_paths) > 1 and all(
                path.startswith("/") and not re.search(r"[\s?#]", path)
                for path in listed_paths
            ):
                finding["endpoint"] = listed_paths[0]
            elif not primary:
                finding["endpoint"] = endpoints[0]
    if not str(finding.get("endpoint", "")).strip():
        text = f"{finding.get('details', '')} {finding.get('evidence', '')}"
        match = re.search(r"https?://[^\s,]+", text)
        if match:
            finding["endpoint"] = urlsplit(match.group(0).rstrip(".)'\"")).path or "/"
    finding.setdefault("product", "")
    finding.setdefault("version", "")
    return finding
