"""Bounded verification policy using the same plans, executor and evidence rules."""
from __future__ import annotations

import errno
import json
import re
import subprocess
import threading

from src.agent.core.circuit_breaker import detect_rate_limit
from src.agent.core.executor import EvidenceWriteError, check_execution_limits
from src.agent.cost_tracker import BudgetExceeded
from src.agent.phases.verification.contract import (
    _phase4_verification_plan,
    unconfirmed_with_diagnostics,
)
from src.agent.phases.verification.evidence import _exploit_relpath, _tool_records_for_vuln
from src.agent.exploit_evidence import (
    collect_host_http_baseline_digests,
    synthesize_exploit_result,
)
from src.agent.tools.outcomes import tool_execution_failed


# These are observation rules, never proof rules. Verdicts stay in the common
# evidence synthesizer. Both the version and resource hash are archived.
MAX_TRANSIENT_RETRIES = 1
READ_ONLY_TOOLS = {"http_get", "curl_headers", "ssh_audit", "tls_inspect", "ftp_list"}


def _observation(raw, error=None, *, tool=None):
    raw_input = raw
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = {}
    data = raw if isinstance(raw, dict) else {}
    return_code = data.get("return_code")
    code = data.get("status_code")
    if type(code) is not int:
        match = re.search(r"(?im)^HTTP/\S+\s+(\d{3})\b", str(data.get("stdout", "")))
        code = int(match[1]) if match else None
    if (
        code in {401, 403}
        or (tool in {"mqtt_listen", "mqtt_ws_listen"} and return_code == 5)
        or (
            tool == "ftp_list"
            and type(return_code) is int
            and return_code == 67
            and not str(data.get("stdout") or "").strip()
            and not data.get("error")
            and not data.get("timed_out")
            and not data.get("cancelled")
            and not data.get("error_kind")
        )
        or (
            tool in {"ssh_login", "ssh_exec"}
            and type(return_code) is int
            and return_code in {5, 255}
            and not str(data.get("stdout") or "").strip()
            and not data.get("error")
            and not data.get("timed_out")
            and not data.get("cancelled")
            and not data.get("error_kind")
            and bool(re.search(r"(?i)\bpermission denied\b", str(data.get("stderr") or "")))
        )
    ):
        return "access_denied"
    if (
        code == 429
        or detect_rate_limit(data) is not None
        or (isinstance(raw_input, str) and not data and detect_rate_limit(raw_input) is not None)
    ):
        return "rate_limited"
    if tool == "tls_inspect" and data.get("status") == "not_tls":
        return "negative_response"
    if data.get("error_kind"):
        return "tool_refused"
    transient_exception = isinstance(error, (TimeoutError, ConnectionResetError, subprocess.TimeoutExpired)) or (
        isinstance(error, OSError) and error.errno in {errno.ETIMEDOUT, errno.ECONNRESET, errno.ECONNABORTED}
    )
    # Tool adapters sometimes return errors instead of raising them. Match only
    # their diagnostic fields, never arbitrary response-body prose.
    diagnostic = str(data.get("error") or "")
    transient_exit = type(return_code) is int and (
        tool in {"http_get", "curl_headers", "ftp_list"} and return_code in {28, 52, 55, 56}
        or tool in {"mqtt_listen", "mqtt_ws_listen"} and return_code == 27
        or return_code == -1 and str(data.get("stderr", "")).startswith("Command timed out after ")
    )
    if (transient_exception or data.get("timed_out") is True
            or code in {408, 502, 503, 504}
            or transient_exit
            or re.match(r"^(?:Timeout|ReadTimeout|ConnectTimeout|TimeoutError|ConnectionResetError|ConnectionAbortedError):", diagnostic)):
        return "transient_error"
    if error or tool_execution_failed(tool, data):
        return "tool_error"
    if code is not None and code >= 300:
        return "negative_response"
    return "response"


def _repeatable(tool, args):
    if tool == "ftp_list":
        return args.get("user") in (None, "", "anonymous:")
    if tool == "http_request":
        return str(args.get("method", "GET")).upper() in {"GET", "HEAD"} and not args.get("body")
    if tool in {"mqtt_listen", "mqtt_ws_listen"}:
        return not args.get("username") and not args.get("password")
    return tool in READ_ONLY_TOOLS


def _record_decision(run, identifier, attempt, tool, observation, decision, entry):
    record = {"vuln_id": identifier, "attempt": attempt, "tool": tool,
              "observation": observation, "decision": decision,
              "evidence_ref": entry.get("evidence_ref") if entry else None}
    try:
        with (run.run_dir / "04_rules_decisions.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
    except OSError as exc:
        run._evidence_integrity_failed = True
        raise EvidenceWriteError("Cannot archive rules decision") from exc


def _verify_candidate(run, vuln, tools):
    identifier = vuln["id"]
    plan = _phase4_verification_plan(vuln, compact=False)
    name, args = plan.get("tool"), plan.get("args_hint")
    if (
        name == "mysql_query"
        and not callable(tools.get("mysql_query", {}).get("function"))
        and isinstance(args, dict)
        and args.get("host")
    ):
        if callable(tools.get("try_credential", {}).get("function")):
            name = "try_credential"
            args = {
                "ip": str(args["host"]),
                "service": "mysql",
                "user": str(args.get("user") or "root"),
                "password": "",
                "port": int(args.get("port") or 3306),
            }
        elif callable(tools.get("nmap_scan", {}).get("function")):
            name = "nmap_scan"
            args = {
                "target": str(args["host"]),
                "ports": str(args.get("port") or 3306),
                "scripts": "mysql-empty-password",
                "skip_discovery": True,
            }
    if plan.get("plan_error") or not args or not callable(tools.get(name, {}).get("function")):
        run._phase4_execution_errors[identifier] = [{
            "stage": "rules_plan", "kind": "unsupported",
            "reason": str(plan.get("plan_error") or "No available bounded probe with complete arguments"),
        }]
        _record_decision(run, identifier, 0, name, "unsupported", "stop_indeterminate", None)
        return
    breaker = getattr(run, "_circuit_breaker", None)
    host_cb = (
        breaker.host_policy(vuln.get("device_ip"))
        if breaker is not None and hasattr(breaker, "host_policy")
        else {}
    )
    host_rate_limited_on_entry = bool(host_cb.get("rate_limited"))
    retries, attempt, used_alternative = 0, 0, False
    while True:
        check_execution_limits(run)
        attempt += 1
        fn = tools[name]["function"]
        raw, error = None, None
        try:
            raw = fn(**args)
        except (BudgetExceeded, EvidenceWriteError):
            raise
        except Exception as exc:
            error = exc
        observation = _observation(raw, error, tool=name)
        _host_baselines = (
            collect_host_http_baseline_digests(
                run.run_dir,
                str(vuln.get("device_ip") or ""),
                vuln.get("port") if isinstance(vuln.get("port"), int) else None,
            )
            if str(vuln.get("service") or "").strip().lower() in {"http", "https", "web", ""}
            else None
        )
        verdict = synthesize_exploit_result(
            vuln,
            _tool_records_for_vuln(run.run_dir, identifier),
            compact=False,
            extra_baseline_digests=_host_baselines,
        )
        raw_dict = raw if isinstance(raw, dict) else {}
        if isinstance(raw, str):
            try:
                parsed_raw = json.loads(raw)
                if isinstance(parsed_raw, dict):
                    raw_dict = parsed_raw
            except ValueError:
                raw_dict = {}
        curl_tls_error = (
            observation == "tool_error"
            and name in {"http_get", "curl_headers"}
            and type(raw_dict.get("return_code")) is int
            and raw_dict.get("return_code") in {35, 51, 58, 60, 77}
        )
        alternative = (
            not host_rate_limited_on_entry
            and not used_alternative
            and (observation == "response" or curl_tls_error)
            and name in {"http_get", "curl_headers"} and set(args) == {"url"}
            and callable(tools.get("http_request", {}).get("function"))
        )
        retry = (
            not host_rate_limited_on_entry
            and observation == "transient_error" and _repeatable(name, args)
            and retries < MAX_TRANSIENT_RETRIES
        )
        if observation == "rate_limited":
            decision = "stop_rate_limited"
        elif verdict["status"] == "EXPLOITED":
            decision = "stop_confirmed"
        elif retry:
            decision = "retry_same_probe"
        elif alternative:
            decision = "inspect_http_response"
        else:
            decision = "stop_unconfirmed"
        entry = fn.last_observation() if hasattr(fn, "last_observation") else None
        _record_decision(run, identifier, attempt, name, observation, decision, entry)
        if decision == "stop_rate_limited":
            run._phase4_execution_errors[identifier] = [{
                "stage": "rules_probe", "kind": "rate_limited",
                "exception_type": None,
            }]
            return
        if decision == "retry_same_probe":
            retries += 1
            continue
        if decision == "inspect_http_response":
            # Same URL and anonymous GET; no new path, identity, redirect or
            # write operation is invented. The structured response adds status
            # and headers to body-only/truncated curl observations (and handles
            # self-signed HTTPS certificates cleanly when curl exits with a TLS error).
            alt_args = {"url": args["url"], "method": "GET", "follow_redirects": False}
            if curl_tls_error:
                alt_args["verify_tls"] = False
            name, args = "http_request", alt_args
            used_alternative = True
            continue
        if decision == "stop_confirmed":
            _verify_additional_declared_endpoints(run, vuln, tools, name, args)
            return
        if decision != "stop_confirmed" and observation in {"transient_error", "tool_error", "tool_refused"}:
            run._phase4_execution_errors[identifier] = [{
                "stage": "rules_probe", "kind": observation,
                "exception_type": type(error).__name__ if error else None,
            }]
        return


_MAX_EXTRA_DECLARED_ENDPOINTS = 4


def _verify_additional_declared_endpoints(
    run,
    vuln: dict,
    tools: dict,
    primary_tool: str,
    primary_args: dict,
) -> None:
    """Probe remaining declared HTTP endpoints on multi-endpoint disclosure claims.

    When Phase 3 groups multiple sensitive paths on one host/port (e.g.
    ``/backup/db_backup.sql`` and ``/config/app.config``) into a single
    ``data_exposure`` or ``directory_listing`` candidate, probing each declared
    path (capped at 4 extras) ensures every exposed resource carries an
    independent Phase 4 proof record in ``tool_calls.jsonl``.
    """
    vtype = str(vuln.get("type") or "").strip().lower()
    if vtype not in {"data_exposure", "directory_listing"}:
        return
    if primary_tool not in {"http_get", "http_request"}:
        return
    raw_url = primary_args.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return
    fn = tools.get(primary_tool, {}).get("function")
    if not callable(fn):
        return
    endpoints = vuln.get("endpoints")
    if not isinstance(endpoints, list) or len(endpoints) < 2:
        return
    from urllib.parse import urlsplit, urlunsplit
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return
    seen_paths = {parsed.path or "/"}
    extra_paths: list[str] = []
    for raw_ep in endpoints:
        ep = str(raw_ep or "").strip()
        if not ep or not ep.startswith("/"):
            continue
        if ep in seen_paths:
            continue
        seen_paths.add(ep)
        extra_paths.append(ep)
        if len(extra_paths) >= _MAX_EXTRA_DECLARED_ENDPOINTS:
            break
    for ep in extra_paths:
        check_execution_limits(run)
        extra_args = dict(primary_args)
        extra_args["url"] = urlunsplit((parsed.scheme, parsed.netloc, ep, "", ""))
        try:
            fn(**extra_args)
        except (BudgetExceeded, EvidenceWriteError):
            raise
        except Exception:
            continue


def verify(run, config, stream_callback=None):
    candidates = json.loads((run.run_dir / "03_vuln_analysis.json").read_text())["vulnerabilities"]
    tools = {t["name"]: t for t in run._resolve_tools(config)}
    run._exploit_tool_context = threading.local()
    run._phase4_execution_errors = {}
    run._chain_verified_tests = []
    run._phase4_execution_status = "completed"
    run._phase4_schedule = {
        "candidate_count": len(candidates), "scheduled_count": len(candidates),
        "scheduled_vuln_ids": [v["id"] for v in candidates],
        "skipped_count": 0, "skipped_candidates": [],
    }
    for vuln in candidates:
        check_execution_limits(run)
        identifier = vuln["id"]
        run._exploit_tool_context.vulnerability = {
            "vuln_id": identifier, "device_id": vuln.get("device_id"),
            "device_ip": vuln.get("device_ip"), "vuln_type": vuln.get("type"),
            **{key: vuln.get(key, "") for key in ("service", "port", "protocol", "endpoint", "product")},
        }
        run.tracker.start_phase(f"rules_verify_{identifier}")
        try:
            _verify_candidate(run, vuln, tools)
            _host_baselines = (
                collect_host_http_baseline_digests(
                    run.run_dir,
                    str(vuln.get("device_ip") or ""),
                    vuln.get("port") if isinstance(vuln.get("port"), int) else None,
                )
                if str(vuln.get("service") or "").strip().lower() in {"http", "https", "web", ""}
                else None
            )
            result = synthesize_exploit_result(
                vuln,
                _tool_records_for_vuln(run.run_dir, identifier),
                compact=False,
                extra_baseline_digests=_host_baselines,
            )
            if unconfirmed_with_diagnostics(run, identifier, result):
                run._phase4_execution_status = "executed_with_worker_errors"
        finally:
            run._exploit_tool_context.vulnerability = None
            run.tracker.end_phase()
        path = run.run_dir / _exploit_relpath(vuln.get("device_id", "unknown"), vuln.get("type", ""), identifier)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    # Deterministic artifact chaining parity with Hybrid/Full (representation parity R1 vs H1):
    # harvest confirmed footholds, extract shared artifacts, and unlock auth barriers without LLM.
    stop_event = getattr(run, "_stop_event", None)

    def _stop_requested() -> bool:
        return bool(stop_event is not None and stop_event.is_set())

    from src.agent.phases.verification.artifact_chaining import (
        chaining_mode_enabled,
        collect_auth_barriers,
        harvest_confirmed_footholds,
        run_deterministic_barrier_unlock,
    )
    from src.agent.phases.verification.artifact_store import collect_wave0_artifacts

    if chaining_mode_enabled() and not _stop_requested():
        harvest_wrapped = {
            name: tool
            for name, tool in tools.items()
            if name in {"redis_cmd", "mqtt_acl_probe", "mtls_request"}
            and isinstance(tool, dict)
            and callable(tool.get("function"))
        }
        if harvest_wrapped:
            check_execution_limits(run)
            harvest_confirmed_footholds(
                run,
                candidates,
                harvest_wrapped,
                stop_requested=_stop_requested,
            )
        artifacts = collect_wave0_artifacts(run.run_dir, persist=True)
        if isinstance(getattr(run, "context", None), dict):
            run.context["shared_artifacts"] = list(artifacts)
        barriers = collect_auth_barriers(run.run_dir, candidates)
        if (
            barriers
            and artifacts
            and bool({"mqtt_acl_probe", "mtls_request"} & set(harvest_wrapped))
            and not _stop_requested()
        ):
            check_execution_limits(run)
            seen_chain_ids: set[str] = set()
            for item in run_deterministic_barrier_unlock(
                run,
                barriers,
                list(artifacts),
                harvest_wrapped,
                stop_requested=_stop_requested,
                tested_edges=set(),
            ):
                cid = str(item.get("vuln_id") or "")
                if cid and cid in seen_chain_ids:
                    continue
                if cid:
                    seen_chain_ids.add(cid)
                run._chain_verified_tests.append(item)

    run._aggregate_exploit_results()
