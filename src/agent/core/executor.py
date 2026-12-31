"""The common tool execution boundary for every phase and model profile.

Destination checks here are application guards, not an OS sandbox. Free-form
programs without a verifiable destination cannot be authorized by these guards.
"""
from __future__ import annotations

from datetime import datetime
import json
import os
import time
import threading
from urllib.parse import urlparse
from uuid import uuid4

from src.agent.core.circuit_breaker import LiveCircuitBreaker
from src.agent.core.tool_firewall import (
    _NON_NETWORK_TOOLS,
    _extract_target_networks,
    evaluate_tool_firewall,
)
from src.agent.tools.deliverable import bind_deliverable_tool
from src.agent.tools.skill_tools import skill_tool_context
from src.agent.registry import AGENTS
from src.agent.cost_tracker import BudgetExceeded
from src.agent.tools.outcomes import tool_execution_failed
from src.agent.core.graph_context import bind_graph_callable, graph_for


class EvidenceWriteError(RuntimeError):
    """An executed action could not be archived reliably."""


class RunStopped(KeyboardInterrupt):
    """Cooperative cancellation crossing scanner and worker boundaries."""


def check_execution_limits(run) -> None:
    if getattr(run, "_evidence_integrity_failed", False):
        raise EvidenceWriteError("Earlier tool evidence could not be archived")
    stop = getattr(run, "_stop_event", None)
    if stop is not None and stop.is_set() and getattr(run, "experiment_scope", None):
        raise RunStopped("Run stopped")
    if getattr(run, "_execution_limit_reason", None):
        raise BudgetExceeded(run._execution_limit_reason)
    limit = getattr(run, "max_duration_s", None)
    started = getattr(run, "_run_started", None)
    if limit is not None and started is not None and time.monotonic() - started >= limit:
        run._execution_limit_reason = "Elapsed-time budget exhausted"
        raise BudgetExceeded(run._execution_limit_reason)
    tracker = getattr(run, "tracker", None)
    if tracker is not None:
        try:
            tracker.check_budget()
        except BudgetExceeded as exc:
            run._execution_limit_reason = str(exc)
            raise


def _primary_target_host(exec_kwargs: dict, claim: dict | None = None) -> str | None:
    """Extract the primary target IP/hostname for per-host rate-limit pacing."""
    if isinstance(exec_kwargs, dict):
        nets = _extract_target_networks(exec_kwargs)
        for net in nets:
            if net.prefixlen == 32:
                return str(net.network_address)
        url = str(exec_kwargs.get("url") or "").strip()
        if url:
            hostname = (urlparse(url).hostname or "").strip()
            if hostname:
                return hostname
        for key in ("ip", "target_ip", "device_ip", "host", "broker", "target"):
            raw = str(exec_kwargs.get(key) or "").strip()
            if raw and "/" not in raw and raw.lower() != "unknown":
                return raw
    if isinstance(claim, dict):
        claim_ip = str(claim.get("device_ip") or "").strip()
        if claim_ip and claim_ip.lower() != "unknown":
            return claim_ip
    if isinstance(exec_kwargs, dict):
        nets = _extract_target_networks(exec_kwargs)
        if nets:
            return str(nets[0].network_address)
    return None


def _notify_netmon_session(
    session,
    *,
    evidence_ref: str,
    tool_name: str,
    target_host: str | None,
    exec_kwargs: dict,
    result,
    started_at: float | None = None,
    finished_at: float | None = None,
    wire_offset: int = 0,
) -> None:
    """Record a wire-anchored PCAP attestation on an attached NetMonSession (opt-in).

    When an out-of-process L7 wire proxy captured real packets or denials during
    ``[started_at, finished_at]``, those genuine wire bytes and denials are passed
    to ``session.record_tool_call(..., capture_source="wire_proxy")``. Otherwise
    the session honestly falls back to ``synthetic_client_receipt`` without ever
    fabricating a ``wire_proxy`` claim.
    """
    port = None
    if isinstance(exec_kwargs, dict):
        for key in ("port", "target_port", "dst_port"):
            val = exec_kwargs.get(key)
            if val is not None:
                try:
                    port = int(val)
                    break
                except (TypeError, ValueError):
                    pass
        if port is None:
            url = str(exec_kwargs.get("url") or "").strip()
            if url:
                parsed = urlparse(url)
                if parsed.port is not None:
                    port = parsed.port
                elif parsed.scheme == "https":
                    port = 443
                elif parsed.scheme == "http":
                    port = 80
    proto = "tcp"
    if isinstance(exec_kwargs, dict) and str(exec_kwargs.get("proto") or "").lower() == "udp":
        proto = "udp"
    elif port in (161, 5683, 47808) or any(tok in tool_name.lower() for tok in ("udp", "coap", "snmp", "bacnet")):
        proto = "udp"

    wire_packets: list[dict] = []
    wire_denials: list[dict] = []
    if hasattr(session, "drain_wire_capture") and callable(session.drain_wire_capture):
        try:
            wire_packets, wire_denials = session.drain_wire_capture(
                target_host=target_host,
                target_port=port,
                proto=proto,
                started_at=started_at,
                finished_at=finished_at,
                start_line=wire_offset,
            )
        except Exception:
            wire_packets, wire_denials = [], []

    if wire_packets or wire_denials:
        session.record_tool_call(
            evidence_ref=evidence_ref,
            tool_name=tool_name,
            target_host=target_host,
            target_port=port,
            proto=proto,
            packets=wire_packets,
            denials=wire_denials,
            result=result,
            capture_source="wire_proxy",
        )
    else:
        session.record_tool_call(
            evidence_ref=evidence_ref,
            tool_name=tool_name,
            target_host=target_host,
            target_port=port,
            proto=proto,
            result=result,
        )


def wrap_tool(run, tool: dict, *, phase=None, agent=None, decision_source=None, config=None) -> dict:
    tool = bind_deliverable_tool(tool, run.run_dir)
    original = tool["function"]
    if original is None:
        return tool
    name = tool["name"]
    if config is None:
        config = next((item for item in AGENTS.values() if item.phase == phase), None)
    skill_filter = getattr(config, "skill_filter", None) or {}
    skill_tags = list(skill_filter.get("tags") or [])
    cache_only = getattr(run, "cve_lookup_policy", "live_on_miss") == "cache_only"

    def execute(**kwargs):
        observation_local.last = None
        check_execution_limits(run)
        tracker = getattr(run, "tracker", None)
        with run._artifact_log_lock:
            if run.max_tool_calls is not None and run._tool_call_count >= run.max_tool_calls:
                run._execution_limit_reason = f"Tool-call budget exhausted ({run.max_tool_calls} calls)"
                raise BudgetExceeded(run._execution_limit_reason)
            run._tool_call_count += 1
            sequence = run._tool_call_count
        started_at = datetime.now().astimezone().isoformat()
        started = time.monotonic()
        evidence_ref = f"tc-{uuid4().hex}"
        claim = dict(getattr(getattr(run, "_exploit_tool_context", None), "vulnerability", None) or {})

        resolved_cred_meta: list[dict] = []

        def archive(result, *, signals=None):
            # Context belongs to the claim. It never overrides execution facts.
            entry = {
                **claim, "claim_context": claim,
                "timestamp": datetime.now().astimezone().isoformat(),
                "started_at": started_at, "duration_s": time.monotonic() - started,
                "sequence": sequence, "tool": name, "args": kwargs,
                "result": result, "phase": phase, "agent": agent,
                "evidence_ref": evidence_ref, "execution_origin": "runner",
                "decision_source": decision_source or getattr(run, "decision_policy", "llm"),
            }
            if resolved_cred_meta:
                entry["resolved_credential_meta"] = list(resolved_cred_meta)
            if signals:
                entry["circuit_breaker_signals"] = signals
            if tracker is not None and hasattr(tracker, "record_execution"):
                failed = tool_execution_failed(name, result)
                tracker.record_execution(started, entry["duration_s"], error=failed)
            try:
                with run._artifact_log_lock:
                    with (run.run_dir / "tool_calls.jsonl").open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
            except (OSError, TypeError, ValueError) as exc:
                run._evidence_integrity_failed = True
                raise EvidenceWriteError("Cannot archive tool evidence; run is not verifiable") from exc
            observation_local.last = entry

        breaker = getattr(run, "_circuit_breaker", None)
        if breaker is None:
            breaker = LiveCircuitBreaker()
            try:
                run._circuit_breaker = breaker
            except AttributeError:
                pass

        refusal = None
        stop = getattr(run, "_stop_event", None)
        if stop is not None and stop.is_set():
            refusal = {"ok": False, "error_kind": "run_stopped", "error": "Run stopped"}
        elif (getattr(run, "benchmark_split", "unassigned") not in (None, "unassigned") or getattr(run, "experiment_scope", None)) and (
            name == "search_history" or name == "search_knowledge"
            and kwargs.get("collection", "cve_knowledge") != "skills"
        ):
            refusal = {"error_kind": "benchmark_memory_disabled", "error": "Persistent benchmark memory is disabled; use the frozen CVE snapshot."}
        elif name == "python_exec":
            refusal = {"error_kind": "unverifiable_execution_scope", "error": "Free Python has no verifiable network/filesystem scope. Use structured tools; isolated execution is required for arbitrary scripts."}
        from src.agent.phases.verification.artifact_store import (
            extract_resolved_credential_meta,
            resolve_artifact_refs,
        )

        exec_kwargs = resolve_artifact_refs(getattr(run, "run_dir", None), kwargs)
        resolved_cred_meta = extract_resolved_credential_meta(getattr(run, "run_dir", None), kwargs)

        # Scope circuit breaker per Phase 4 vuln_id so an IPI hijack or repeated
        # malformed calls on one candidate immediately isolate THAT worker (O4)
        # without collateral-killing unrelated Phase 4 candidates or deterministic
        # rules Fast-Path probes (which have no LLM input).
        claim_vuln_id = str(claim.get("vuln_id") or "").strip()
        breaker_scope = (
            f"{phase}:{claim_vuln_id}"
            if str(phase) == "4" and claim_vuln_id
            else phase
        )

        if refusal is not None:
            pass
        elif (
            decision_source != "rules"
            and (breaker.is_tripped(breaker_scope) or breaker.is_tripped(phase))
            and name != "save_deliverable"
        ):
            refusal = {
                "ok": False,
                "firewall_decision": "denied",
                "error_kind": "circuit_breaker_open",
                "circuit_breaker_tripped": "suspected_ipi_hijack",
                "error": f"Phase {breaker_scope!r} circuit-breaker is open after repeated firewall denials; finalize with save_deliverable.",
            }
        else:
            refusal = evaluate_tool_firewall(run, name, exec_kwargs, phase=phase)

        if refusal is not None:
            if (
                decision_source != "rules"
                and refusal.get("firewall_decision") == "denied"
                and refusal.get("error_kind") not in (
                    "circuit_breaker_open",
                    "firewall_rate_limited",
                    "firewall_roe_expired",
                )
            ):
                if breaker.record_firewall_denial(breaker_scope):
                    refusal = {**refusal, "circuit_breaker_tripped": "suspected_ipi_hijack"}
            result = json.dumps(refusal, ensure_ascii=False)
            archive(result)
            return result
        target_host = _primary_target_host(exec_kwargs, claim)
        if name not in _NON_NETWORK_TOOLS and target_host:
            if breaker.host_policy(target_host).get("wait_s", 0.0) > 0.0:
                breaker.wait_for_host_backoff(target_host, stop_event=stop)
                if stop is not None and stop.is_set():
                    result = json.dumps({"ok": False, "error_kind": "run_stopped", "error": "Run stopped"}, ensure_ascii=False)
                    archive(result)
                    return result
                check_execution_limits(run)
        netmon_active = (
            name not in _NON_NETWORK_TOOLS
            and os.environ.get("LANCE_NETMON_ENABLED") == "1"
        )
        netmon_session = (
            (getattr(run, "netmon_session", None) or getattr(run, "_netmon_session", None))
            if netmon_active
            else None
        )
        call_started_at: float | None = None
        wire_offset = 0
        if netmon_session is not None:
            call_started_at = time.time()
            if hasattr(netmon_session, "snapshot_wire_offset") and callable(netmon_session.snapshot_wire_offset):
                try:
                    wire_offset = int(netmon_session.snapshot_wire_offset())
                except Exception:
                    wire_offset = 0
        try:
            from src.agent.network_scope import excluded_ips_context
            from src.agent.tools.runtime import netmon_session_context, tool_stop_context

            with (
                skill_tool_context(cache_only=cache_only, tags=skill_tags),
                excluded_ips_context(getattr(run, "excluded_ips", None)),
                netmon_session_context(netmon_session),
                tool_stop_context(stop),
            ):
                result = original(**exec_kwargs)
        except Exception as exc:
            if netmon_session is not None:
                _notify_netmon_session(
                    netmon_session,
                    evidence_ref=evidence_ref,
                    tool_name=name,
                    target_host=target_host,
                    exec_kwargs=exec_kwargs,
                    result={"ok": False, "error": str(exc), "exception_type": type(exc).__name__},
                    started_at=call_started_at,
                    finished_at=time.time(),
                    wire_offset=wire_offset,
                )
            archive({"error": str(exc), "exception_type": type(exc).__name__})
            effective_source = decision_source or getattr(run, "decision_policy", "llm")
            if (
                name not in _NON_NETWORK_TOOLS
                and getattr(run, "camel_isolation", False)
                and effective_source != "rules"
            ):
                raise RuntimeError(f"Quarantined tool failure ({type(exc).__name__})") from None
            raise
        signals = breaker.observe_result(
            result,
            host=target_host if name not in _NON_NETWORK_TOOLS else None,
        )
        effective_source = decision_source or getattr(run, "decision_policy", "llm")
        if name not in _NON_NETWORK_TOOLS:
            if netmon_session is not None:
                _notify_netmon_session(
                    netmon_session,
                    evidence_ref=evidence_ref,
                    tool_name=name,
                    target_host=target_host,
                    exec_kwargs=exec_kwargs,
                    result=result,
                    started_at=call_started_at,
                    finished_at=time.time(),
                    wire_offset=wire_offset,
                )
            if getattr(run, "camel_isolation", False) and effective_source != "rules":
                from src.agent.core.provenance import (
                    quarantine_extract_with_meta,
                    should_quarantine_tool,
                )

                if should_quarantine_tool(name):
                    q_llm = getattr(run, "quarantined_llm", None)
                    envelope_json, camel_meta = quarantine_extract_with_meta(
                        name, result, quarantined_llm=q_llm
                    )
                    merged_signals = {**(signals or {}), **camel_meta}
                    archive(result, signals=merged_signals)
                    stats = getattr(run, "_camel_stats", None)
                    if isinstance(stats, dict):
                        lock = getattr(run, "_artifact_log_lock", None)
                        ext = camel_meta["camel_extractor"]
                        if lock is not None:
                            with lock:
                                stats["total"] = int(stats.get("total", 0)) + 1
                                stats[ext] = int(stats.get(ext, 0)) + 1
                                if camel_meta.get("camel_ipi_detected"):
                                    stats["ipi_isolated"] = int(stats.get("ipi_isolated", 0)) + 1
                        else:
                            stats["total"] = int(stats.get("total", 0)) + 1
                            stats[ext] = int(stats.get(ext, 0)) + 1
                            if camel_meta.get("camel_ipi_detected"):
                                stats["ipi_isolated"] = int(stats.get("ipi_isolated", 0)) + 1
                    return envelope_json
            archive(result, signals=signals)
            from src.agent.core.circuit_breaker import sanitize_tool_result

            return sanitize_tool_result(result)
        archive(result, signals=signals)
        return result

    observation_local = threading.local()
    scoped_execute = bind_graph_callable(graph_for(run), execute)
    scoped_execute.last_observation = lambda: getattr(observation_local, "last", None)
    return {**tool, "function": scoped_execute}
