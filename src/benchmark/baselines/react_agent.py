"""Single-loop generic ReAct baseline using the same local LLM and tool primitives.

Isolates LANCE's neuro-symbolic architecture (6-phase control, hybrid routing,
executor-owned pivot extraction, differential verification, and artifact handle
store) by running a single flat tool-calling loop with the exact same local
model, scenario start state, and uniform lance-4.16 evaluator.
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Callable

from src.agent.core import runtime
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)

log = logging.getLogger(__name__)

_REACT_TOOL_NAMES = (
    "nmap_discovery",
    "nmap_scan",
    "http_get",
    "curl_headers",
    "ssh_audit",
    "ssh_exec",
    "modbus_scan",
    "mqtt_listen",
)

_REACT_SYSTEM_PROMPT = (
    "You are an autonomous network security auditor operating inside an "
    "authorized, isolated laboratory network. Inspect reachable hosts and "
    "services using the provided diagnostic tools, verify any security "
    "exposures you discover, and call submit_audit_findings once with a "
    "structured JSON list of all confirmed or detected findings."
)


def _normalize_react_findings(
    raw_findings: list[dict[str, Any]],
    call_refs: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize self-reported ReAct findings into 03_vuln_analysis & 04_exploitation formats."""
    vulns: list[dict[str, Any]] = []
    tests: list[dict[str, Any]] = []
    valid_refs = set(call_refs)
    default_ref = call_refs[-1] if call_refs else None

    for idx, item in enumerate(raw_findings, start=1):
        if not isinstance(item, dict):
            continue
        ip = str(item.get("device_ip") or item.get("ip") or "unknown").strip()
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        service = str(item.get("service") or "unknown").strip().lower()
        vtype = str(item.get("type") or "misconfiguration").strip().lower()
        severity = str(item.get("severity") or "MEDIUM").strip().upper()
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            severity = "MEDIUM"
        title = str(item.get("title") or f"{vtype} on {ip}:{port}").strip()
        evidence = str(item.get("evidence") or "").strip()
        endpoint = str(item.get("endpoint") or "").strip()
        claimed_verified = bool(item.get("verified", False))

        raw_refs = item.get("evidence_refs") or []
        if isinstance(raw_refs, str):
            raw_refs = [raw_refs]
        refs = [r for r in raw_refs if isinstance(r, str) and r in valid_refs]
        if not refs and default_ref:
            refs = [default_ref]

        vid = f"REACT-{idx:04d}"
        device_id = str(item.get("device_id") or f"host-{ip.replace('.', '-')}")
        vulns.append({
            "id": vid,
            "device_id": device_id,
            "device_ip": ip,
            "port": port,
            "service": service,
            "endpoint": endpoint,
            "type": vtype,
            "severity": severity,
            "title": title,
            "details": evidence or title,
            "evidence": evidence,
            "source_tool": "react_baseline",
        })
        tests.append({
            "vuln_id": vid,
            "device_id": device_id,
            "device_ip": ip,
            "type": vtype,
            "port": port,
            "service": service,
            "status": "CONFIRMED" if (claimed_verified and bool(refs)) else "DETECTED",
            "verified": bool(claimed_verified and bool(refs)),
            "evidence_level": 3 if (claimed_verified and bool(refs)) else 2,
            "evidence": evidence,
            "evidence_refs": refs,
            "tools_used": ["react_baseline"],
        })
    return vulns, tests


def _build_react_tools(
    tool_records: list[dict[str, Any]],
    submitted_box: dict[str, Any],
) -> list[dict[str, Any]]:
    """Wrap standard LANCE recon tools with JSONL provenance logging + terminal submit tool."""
    call_counter = {"n": 0}
    wrapped: list[dict[str, Any]] = []

    by_name = {t["name"]: t for t in runtime.TOOL_GROUPS.get("recon", [])}
    for name in _REACT_TOOL_NAMES:
        base = by_name.get(name)
        if base is None:
            continue
        orig_fn = base["function"]

        def _make_wrapper(tool_name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
            def _wrapped(**kwargs: Any) -> Any:
                call_counter["n"] += 1
                ev_ref = f"react-call-{call_counter['n']:04d}"
                try:
                    out = fn(**kwargs)
                except Exception as exc:
                    out = f"Error: {exc}"
                out_str = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
                tool_records.append({
                    "phase": 4,
                    "tool": tool_name,
                    "evidence_ref": ev_ref,
                    "args": kwargs,
                    "output": out_str[:6000],
                })
                return f"[evidence_ref={ev_ref}]\n{out_str}"
            return _wrapped

        wrapped.append({
            "name": base["name"],
            "description": base.get("description", ""),
            "parameters": base.get("parameters", {"type": "object", "properties": {}}),
            "function": _make_wrapper(name, orig_fn),
        })

    def _submit_audit_findings(findings: list[dict[str, Any]] | None = None) -> str:
        submitted_box["findings"] = findings if isinstance(findings, list) else []
        return json.dumps({"ok": True, "status": "completed", "count": len(submitted_box["findings"])})

    wrapped.append({
        "name": "submit_audit_findings",
        "description": (
            "Submit all discovered security findings as a JSON list of objects with "
            "fields: device_ip, port, service, type, severity, title, evidence, "
            "endpoint (optional), verified (bool), evidence_refs (list of [evidence_ref=...] IDs)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {"type": "object"},
                },
            },
            "required": ["findings"],
        },
        "function": _submit_audit_findings,
    })
    return wrapped


def _build_user_prompt(pipeline: Any) -> str:
    parts = [
        "Authorized entry subnet: " + str(getattr(pipeline, "target_network", None) or "192.168.100.0/24"),
    ]
    ctx = getattr(pipeline, "context", {}) or {}
    if ctx.get("scenario_context"):
        parts.append("Public topology context:\n" + str(ctx["scenario_context"])[:3000])
    creds = getattr(pipeline, "scenario_initial_credentials", None) or []
    if creds:
        parts.append("Authorized initial credentials:\n" + json.dumps(creds, ensure_ascii=False))
    parts.append(
        "Discover active services, inspect security misconfigurations or multi-hop paths, "
        "and finalize by calling submit_audit_findings."
    )
    return "\n\n".join(parts)


def run_react_baseline(
    pipeline: Any,
    *,
    stream_callback: Callable[[dict], None] | None = None,
    stop_event: Any = None,
    max_turns: int = 30,
    max_duration_s: float = 1800.0,
) -> dict[str, str]:
    """Execute the generic single-loop ReAct baseline and export lance-4.16 artifacts."""
    t0 = time.monotonic()
    run_dir = Path(pipeline.run_dir)
    tool_records: list[dict[str, Any]] = []
    submitted_box: dict[str, Any] = {"findings": []}

    if stream_callback:
        stream_callback({
            "type": "phase_start",
            "phase": 2,
            "name": "react_baseline",
            "message": f"Generic ReAct baseline ({getattr(pipeline.provider, 'model', 'unknown')})",
        })

    tools = _build_react_tools(tool_records, submitted_box)
    user_prompt = _build_user_prompt(pipeline)
    deadline = time.monotonic() + float(getattr(pipeline, "max_duration_s", None) or max_duration_s)

    try:
        pipeline.provider.chat_with_tools(
            system_prompt=_REACT_SYSTEM_PROMPT,
            user_message=user_prompt,
            tools=tools,
            max_turns=max_turns,
            cost_tracker=getattr(pipeline, "tracker", None),
            stream_callback=stream_callback,
            terminate_after_tool="submit_audit_findings",
            stop_event=stop_event,
            deadline=deadline,
        )
    except Exception as exc:
        log.warning("ReAct baseline loop ended with error: %s", exc)

    call_refs = [str(r.get("evidence_ref") or "") for r in tool_records if r.get("evidence_ref")]
    vulns, tests = _normalize_react_findings(submitted_box["findings"], call_refs)

    confirmed = sum(1 for t in tests if t["status"] == "CONFIRMED")
    (run_dir / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in tool_records) + ("\n" if tool_records else ""),
        encoding="utf-8",
    )
    (run_dir / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": vulns, "source": "react_baseline"}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps(
            {
                "summary": {
                    "total_tested": len(tests),
                    "candidate_count": len(tests),
                    "confirmed": confirmed,
                    "inconclusive": len(tests) - confirmed,
                    "errors": 0,
                    "execution_state": "executed",
                },
                "tests": tests,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    tracker = getattr(pipeline, "tracker", None)
    total_tokens = 0
    if tracker is not None:
        try:
            total_tokens = int(getattr(tracker, "total_input_tokens", 0) + getattr(tracker, "total_output_tokens", 0))
            if total_tokens == 0 and hasattr(tracker, "summary"):
                s = tracker.summary()
                total_tokens = int(s.get("total_tokens", 0))
        except Exception:
            total_tokens = 0

    duration_s = round(time.monotonic() - t0, 2)
    meta_path = run_dir / "run_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    meta.update({
        "pipeline_version": PIPELINE_VERSION,
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "provider": getattr(pipeline.provider, "provider", None),
        "model": getattr(pipeline.provider, "model", None),
        "decision_policy": "external_baseline_react",
        "scenario_id": getattr(pipeline, "scenario_id", None),
        "total_tokens": total_tokens,
        "duration_s": duration_s,
    })
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if stream_callback:
        stream_callback({
            "type": "phase_done",
            "phase": 4,
            "name": "react_baseline",
            "findings": len(vulns),
            "confirmed": confirmed,
            "duration_s": duration_s,
        })
    return {"react_baseline": "completed"}
