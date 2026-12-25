"""Independent entry points for the LANCE harness and bounded baseline runners.

The baseline runners deliberately expose only structured, scoped reconnaissance
tools. They share the pipeline's destination guard, evidence log, cost tracker,
cooperative cancellation and laboratory reservation.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import re
import signal
import sys
import threading
import time
from datetime import datetime
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from src.agent.core import runtime
from src.agent.core.executor import RunStopped, wrap_tool
from src.agent.cost_tracker import BudgetExceeded, CostTracker
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.tools.runtime import run_cooperatively, tool_stop_context
from src.benchmark.lab_lock import LabWaitCancelled, LabWaitDeadlineExceeded, reserve_lab
from src.agent.procedures import SCRIPT_IDS, INVENTORY_PORTS
from src.agent.procedure_observations import MAX_INVENTORY_HOSTS, ProcedureProgress, parse_nmap


_SIMPLE_TOOL_NAMES = frozenset({"nmap_discovery", "nmap_scan"})
_PORTS = re.compile(r"[0-9,-]+\Z")
log = logging.getLogger(__name__)


def validate_target_network(value: str | None) -> ipaddress.IPv4Network:
    if (not isinstance(value, str) or not value.strip() or value != value.strip()
            or "/" not in value):
        raise ValueError("An explicit authorized IPv4 CIDR is required")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("target_network must be one canonical IPv4 CIDR") from exc
    if not isinstance(network, ipaddress.IPv4Network) or network.prefixlen < 16:
        raise ValueError("target_network must be an IPv4 CIDR of /16 or narrower")
    if network.is_multicast or network.is_unspecified or network.is_loopback:
        raise ValueError("target_network is not an auditable network")
    return network


def _target_in_scope(value: object, network: ipaddress.IPv4Network, *, address_only=False) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or any(c.isspace() for c in value):
        raise ValueError("Target must be one explicit IP or CIDR")
    try:
        target = ipaddress.ip_address(value) if address_only else ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("Target must be one explicit IP or CIDR") from exc
    if not isinstance(target, (ipaddress.IPv4Address, ipaddress.IPv4Network)):
        raise ValueError("Only IPv4 targets are supported")
    outside = target not in network if address_only else not target.subnet_of(network)
    if outside:
        raise ValueError("Target is outside the authorized CIDR")
    return value


def _checked_args(name: str, args: dict, network: ipaddress.IPv4Network) -> dict:
    """Reject model-supplied options outside the small baseline tool contract."""
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be an object")
    if name == "nmap_discovery":
        if set(args) != {"target"}:
            raise ValueError("nmap_discovery accepts only target")
        return {"target": _target_in_scope(args["target"], network)}
    if name == "nmap_scan":
        if not {"target"} <= set(args) or set(args) - {"target", "ports"}:
            raise ValueError("nmap_scan accepts only target and ports")
        checked = {"target": _target_in_scope(args["target"], network, address_only=True)}
        if "ports" in args:
            ports = args["ports"]
            if not isinstance(ports, str) or not _PORTS.fullmatch(ports) or len(ports) > 128:
                raise ValueError("Invalid port list")
            for part in ports.split(","):
                numbers = part.split("-")
                if len(numbers) > 2 or any(not n or not 1 <= int(n) <= 65535 for n in numbers):
                    raise ValueError("Invalid port list")
                if len(numbers) == 2 and int(numbers[0]) > int(numbers[1]):
                    raise ValueError("Invalid port range")
            checked["ports"] = ports
        return checked
    raise ValueError("Tool is not available in baseline runners")


def _baseline_nmap(run: "SimpleRunner", name: str, args: dict) -> str:
    """Execute a fixed argv with DNS disabled and the remaining run budget."""
    remaining = run._deadline - time.monotonic()
    if remaining <= 0:
        raise BudgetExceeded("Elapsed-time budget exhausted")
    from src.agent.network_scope import nmap_exclude_args

    exclude_args = nmap_exclude_args(getattr(run, "excluded_ips", None))
    if name == "nmap_discovery":
        command = ["nmap", "-n", "-sn", *exclude_args, args["target"]]
        tool_timeout = 30.0
    elif name == "nmap_scan":
        command = ["nmap", "-n", "-sV", "-T4", "--max-retries=1", *exclude_args]
        if "ports" in args:
            command.extend(["-p", args["ports"]])
        command.append(args["target"])
        tool_timeout = 300.0
    else:
        raise ValueError("Unsupported baseline tool")
    deadline_limited = remaining <= tool_timeout
    stdout, stderr, return_code, timed_out, cancelled = run_cooperatively(
        command, timeout=min(tool_timeout, remaining),
    )
    # Retain the completion marker and count before limiting evidence size.
    # An nmap summary with zero hosts is still a valid negative observation.
    scan_completed = "Nmap done:" in stdout
    discovered_hosts = sum(line.startswith("Nmap scan report for ")
                           for line in stdout.splitlines())
    stdout_truncated = len(stdout) > 4000
    stderr_truncated = len(stderr) > 1000
    observations = parse_nmap(stdout, run.network,
                              target=args["target"] if name == "nmap_scan" else None)
    return json.dumps({
        "stdout": stdout[:4000], "stderr": stderr[:1000],
        "stdout_truncated": stdout_truncated, "stderr_truncated": stderr_truncated,
        "scan_completed": scan_completed, "discovered_hosts": discovered_hosts,
        "observations": observations,
        "return_code": return_code,
        "timed_out": timed_out, "cancelled": cancelled,
        "deadline_exceeded": timed_out and deadline_limited,
        "argv": command,
    })


def _nmap_observation(result: object) -> bool:
    """An exit code alone does not prove any usable scan observation."""
    try:
        payload = json.loads(result) if isinstance(result, str) else result
    except (TypeError, ValueError):
        return False
    return bool(
        isinstance(payload, dict)
        and payload.get("return_code") == 0
        and not payload.get("error")
        and not payload.get("timed_out") and not payload.get("cancelled")
        and isinstance(payload.get("stdout"), str)
        and (payload.get("scan_completed") is True or "Nmap done:" in payload["stdout"])
    )


def _tool_catalog(run: "SimpleRunner") -> list[dict]:
    candidates = [tool for tool in runtime.RECON_TOOLS if tool["name"] in _SIMPLE_TOOL_NAMES]
    filtered, unavailable = runtime.filter_unavailable_tools(candidates)
    run.runtime_unavailable_tools = unavailable
    available = {tool["name"]: tool for tool in filtered}
    tools = []
    for name in ("nmap_discovery", "nmap_scan"):
        source = available.get(name)
        if source is None or not callable(source.get("function")):
            continue
        def checked_call(*, _name=name, **kwargs):
            checked = _checked_args(_name, kwargs, run.network)
            # Keep the existing application destination guard as an independent
            # defence if a future tool schema is broadened.
            refusal = _intrusion_scope_violation(_name, checked, str(run.network))
            if refusal is not None:
                return json.dumps(refusal)
            return _baseline_nmap(run, _name, checked)

        schema = {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
            "additionalProperties": False,
        }
        if name == "nmap_scan":
            schema["properties"]["ports"] = {"type": "string", "description": "Comma-separated TCP ports or ranges"}
        narrow = {**source, "description": {
            "nmap_discovery": "Find live hosts in the authorized CIDR with nmap -sn.",
            "nmap_scan": "Inspect TCP services on one in-scope IPv4 address; optional ports.",
        }[name], "input_schema": schema, "function": checked_call}
        wrapped = wrap_tool(run, narrow, phase="baseline", agent=run.runner_kind,
                            decision_source=run.runner_kind)
        executor = wrapped["function"]

        def with_stop(*, _executor=executor, **kwargs):
            try:
                with tool_stop_context(run._stop_event):
                    result = _executor(**kwargs)
            finally:
                # Even a cancelled/failed scan retains observations and the
                # evidence reference already committed by the executor.
                if run.procedure is not None:
                    entry = _executor.last_observation()
                    if entry is not None:
                        run.procedure.record(entry)
            # The shared wrapper has already archived this result. Preserve
            # the process-level reason before the provider can turn it into a
            # generic tool error or a no-observation result.
            try:
                payload = json.loads(result) if isinstance(result, str) else result
            except (TypeError, ValueError):
                payload = None
            if isinstance(payload, dict) and payload.get("cancelled"):
                raise RunStopped("Run stopped")
            if isinstance(payload, dict) and payload.get("deadline_exceeded"):
                run._execution_limit_reason = "Elapsed-time budget exhausted"
                raise BudgetExceeded(run._execution_limit_reason)
            if _nmap_observation(result):
                run._usable_observations += 1
            return result

        tools.append({**wrapped, "function": with_stop})
    return tools


class SimpleRunner:
    """One independent run with the same evidence boundary as the harness."""

    def __init__(self, *, kind: str, provider, network: ipaddress.IPv4Network | None,
                 script_id: str | None, max_cost_usd: float | None,
                 max_tool_calls: int, max_duration_s: float,
                 output_dir: Path | None, excluded_ips: list[str] | None = None,
                 roe_policy: dict | None = None):
        self.runner_kind = kind
        self.provider = provider
        self.network = network
        self.target_network = str(network) if network is not None else None
        self.roe_policy = dict(roe_policy) if isinstance(roe_policy, dict) else None
        merged_excluded = list(excluded_ips or [])
        if self.roe_policy:
            for item in self.roe_policy.get("excluded_ips") or []:
                if item not in merged_excluded:
                    merged_excluded.append(item)
        self.excluded_ips = merged_excluded
        self.script_id = script_id
        self.benchmark_split = "unassigned"
        self.experiment_scope = "baseline"
        self.decision_policy = kind
        self.max_tool_calls = max_tool_calls
        self.max_duration_s = max_duration_s
        self.max_cost_usd = max_cost_usd
        self._tool_call_count = 0
        self._usable_observations = 0
        self._artifact_log_lock = threading.Lock()
        self._stop_event = None
        self._execution_limit_reason = None
        self._evidence_integrity_failed = False
        self.context = {"target_subnet": str(network)} if network is not None else {}
        if self.roe_policy is not None:
            self.context["roe"] = self.roe_policy
        self.tracker = CostTracker(model=getattr(provider, "model", ""),
                                   provider=getattr(provider, "provider", ""),
                                   max_cost_usd=max_cost_usd)
        self.tracker.execution_metrics = True
        root = Path(output_dir if output_dir is not None else runtime.OUTPUT_DIR).resolve()
        root.mkdir(parents=True, exist_ok=True)
        self.run_dir = root / f"{datetime.now():%Y-%m-%d_%H%M%S}_{uuid4().hex[:12]}"
        self.run_dir.mkdir()
        self._roe_meta: dict = {}
        if self.roe_policy is not None:
            from src.agent.roe import archive_roe
            self._roe_meta = archive_roe(self.run_dir, self.roe_policy)
        self.procedure = (ProcedureProgress(script_id, network, self.run_dir)
                          if kind == "scripted" else None)

    def _metadata(self, status: str, **extra) -> dict:
        meta = {
            "runner_kind": self.runner_kind,
            "status": status,
            "target_network": self.target_network,
            "benchmark_split": self.benchmark_split,
            "max_cost_usd": self.max_cost_usd,
            "max_tool_calls": self.max_tool_calls,
            "max_duration_s": self.max_duration_s,
            "git_commit": runtime._get_git_commit(),
            "started_at": self.started_at,
        }
        if self.runner_kind == "scripted":
            meta["script_id"] = self.script_id
            meta["procedure_version"] = self.procedure.descriptor["version"]
            meta["procedure_fingerprint"] = self.procedure.descriptor["fingerprint"]
        else:
            meta.update(model=getattr(self.provider, "model", None),
                        provider=getattr(self.provider, "provider", None))
        if self._roe_meta:
            meta.update(self._roe_meta)
        meta.update(extra)
        return meta

    def _write_meta(self, status: str, **extra) -> None:
        (self.run_dir / "run_meta.json").write_text(
            json.dumps(self._metadata(status, **extra), indent=2), encoding="utf-8")

    def run(self, stream_callback=None, stop_event=None) -> dict[str, str]:
        self._stop_event = stop_event
        self._run_started = time.monotonic()
        self._deadline = self._run_started + self.max_duration_s
        self.started_at = datetime.now().astimezone().isoformat()
        self.tracker.start_run()
        self._finalized = False
        self._write_meta("waiting")
        if stream_callback:
            stream_callback({"type": "runner_started", "runner_kind": self.runner_kind,
                             "target_network": self.target_network,
                             "script_id": self.script_id,
                             "run_dir": str(self.run_dir)})
        if self.procedure is not None:
            self.procedure.callback = stream_callback
            self.procedure.data["status"] = "waiting"
            self.procedure.publish()
        try:
            if self.script_id == "smoke-v1":
                # A UI/API/CLI smoke test must not contend for or touch the lab.
                return self._run_reserved(stream_callback=stream_callback, stop_event=stop_event)
            with reserve_lab(stop_event=stop_event, callback=stream_callback,
                             deadline=self._deadline):
                return self._run_reserved(stream_callback=stream_callback, stop_event=stop_event)
        except LabWaitCancelled:
            result = {self.runner_kind: "stopped"}
            self._finalize("stopped", result, "Run stopped while waiting for the laboratory.",
                           stream_callback)
            return result
        except LabWaitDeadlineExceeded:
            result = {self.runner_kind: "budget_exceeded"}
            self._finalize("budget_exceeded", result,
                           "Run exceeded its time budget while waiting for the laboratory.",
                           stream_callback)
            return result
        except Exception:
            if not self._finalized:
                self._finalize("failed", {self.runner_kind: "failed"},
                               "Run failed before execution.", stream_callback)
            raise

    def _run_reserved(self, stream_callback=None, stop_event=None) -> dict[str, str]:
        status = "failed"
        result: dict[str, str] = {}
        detail = ""
        self._write_meta("running")
        if self.procedure is not None:
            self.procedure.data["status"] = "running"
        try:
            if stop_event is not None and stop_event.is_set():
                raise RunStopped("Run stopped")
            tools = [] if self.script_id == "smoke-v1" else _tool_catalog(self)
            by_name = {tool["name"]: tool for tool in tools}
            if self.script_id == "smoke-v1":
                self.tracker.start_phase(self.runner_kind)
                try:
                    self.procedure.step("checked", "running")
                    if stream_callback:
                        stream_callback({"type": "script_step", "script_id": self.script_id,
                                         "step": "checked", "message": "Mode hors ligne validé ; aucun scan lancé."})
                    detail = ("Procedure: smoke-v1.\n\n"
                              "Offline launch, event stream and artifact smoke test. "
                              "No network probe, model call or laboratory reservation was made. "
                              "This is not an audit result.")
                    self.procedure.step("checked", "completed")
                finally:
                    self.tracker.end_phase()
            elif self.runner_kind == "scripted":
                self.tracker.start_phase(self.runner_kind)
                try:
                    detail = self._run_procedure(by_name, stream_callback, stop_event)
                finally:
                    self.tracker.end_phase()
            if stop_event is not None and stop_event.is_set():
                raise RunStopped("Run stopped")
            if self._execution_limit_reason:
                raise BudgetExceeded(self._execution_limit_reason)
            if self.script_id != "smoke-v1" and self._usable_observations == 0:
                raise RuntimeError("No usable in-scope Nmap observations were recorded")
            if time.monotonic() - self._run_started >= self.max_duration_s:
                raise BudgetExceeded("Elapsed-time budget exhausted")
            self.tracker.check_budget()
            status = "partial" if self.procedure and self.procedure.data["coverage"]["partial"] else "completed"
            result = {self.runner_kind: status}
            return result
        except (RunStopped, KeyboardInterrupt):
            status = "stopped"
            detail = "Run stopped."
            result = {self.runner_kind: "stopped"}
            return result
        except BudgetExceeded:
            status = "budget_exceeded"
            detail = "Run stopped by its execution budget."
            result = {self.runner_kind: "budget_exceeded"}
            return result
        except TimeoutError:
            if time.monotonic() < self._deadline:
                detail = "Run failed (TimeoutError)."
                result = {self.runner_kind: "failed"}
                raise
            status = "budget_exceeded"
            detail = "Run stopped by its execution time budget."
            result = {self.runner_kind: "budget_exceeded"}
            return result
        except Exception as exc:
            detail = f"Run failed ({type(exc).__name__})."
            result = {self.runner_kind: "failed"}
            if self.procedure is not None:
                self.procedure.data["errors"].append({"kind": type(exc).__name__, "message": str(exc)[:512]})
            raise
        finally:
            self._finalize(status, result, detail, stream_callback)

    def _finalize(self, status: str, result: dict[str, str], detail: str,
                  stream_callback=None) -> None:
        if self.procedure is not None:
            self.procedure.finish(status)
        self.tracker.finalize()
        (self.run_dir / "cost_summary.json").write_text(self.tracker.to_json(), encoding="utf-8")
        (self.run_dir / "run_summary.md").write_text(
            f"# {self.runner_kind.title()} run\n\n"
            f"Status: {status}\n\nTarget: {self.target_network or 'none (offline test)'}\n\n"
            f"{detail}\n", encoding="utf-8")
        self._write_meta(status, finished_at=datetime.now().astimezone().isoformat(),
                         total_cost_usd=self.tracker.total_cost(),
                         total_tool_calls=self._tool_call_count)
        self._finalized = True
        if stream_callback:
            terminal = {"runner_kind": self.runner_kind, "status": status,
                        "results": result, "run_dir": str(self.run_dir),
                        "total_cost_usd": self.tracker.total_cost()}
            stream_callback({"type": "runner_done", **terminal})
            stream_callback({"type": "pipeline_done", **terminal})

    def _run_procedure(self, by_name, callback, stop_event):
        progress = self.procedure

        def scan(name, **args):
            observation = by_name[name]["function"](**args)
            if callback:
                callback({"type": "tool_result", "name": name, "tool": name, "result": observation})
            if stop_event is not None and stop_event.is_set():
                raise RunStopped("Run stopped")
            if not _nmap_observation(observation):
                raise RuntimeError(f"{name} produced no usable Nmap observation")
            return observation

        progress.step("discovery", "running")
        required = {"nmap_discovery", "nmap_scan"} if self.script_id == "service-inventory-v1" else {"nmap_discovery"}
        for name in sorted(required):
            if name not in by_name:
                raise RuntimeError(f"{name} is unavailable")
        scan("nmap_discovery", target=self.target_network)
        progress.step("discovery", "completed")
        if self.script_id == "service-inventory-v1":
            from src.agent.network_scope import is_ip_excluded

            hosts = sorted((host["ip"] for host in progress.data["hosts"]
                            if host["status"] == "up" and not is_ip_excluded(host["ip"], self.excluded_ips)),
                           key=ipaddress.IPv4Address)
            if len(hosts) != len(progress.data["hosts"]):
                progress.incomplete("unconfirmed_host_state")
            selected, skipped = hosts[:MAX_INVENTORY_HOSTS], hosts[MAX_INVENTORY_HOSTS:]
            if skipped:
                progress.data["coverage"].update(host_limit_reached=True, skipped_hosts=skipped)
                progress.incomplete("host_limit")
            progress.step("services", "running")
            for host in selected:
                step_id = f"host-{host}"
                progress.step(step_id, "running", label=f"Services TCP · {host}", target=host)
                scan("nmap_scan", target=host, ports=INVENTORY_PORTS)
                # A normal process exit can still mean that the previously
                # discovered host no longer answered the scanner's probes.
                # Only its matching live report attests an actual inspection.
                inspection_status = "completed" if host in progress.inspected else "partial"
                progress.step(step_id, inspection_status, target=host)
            services_complete = not progress.data["coverage"]["partial"]
            progress.data["coverage"]["services_complete"] = services_complete
            progress.step("services", "completed" if services_complete else "partial")
        return (f"Procedure: {self.script_id}.\n\n"
                f"Discovered hosts reported by nmap: {progress.data['counts']['discovered_hosts']}.\n\n"
                f"Inspected hosts: {progress.data['counts']['inspected_hosts']}.\n\n"
                "See procedure_results.json and tool_calls.jsonl for observations and coverage limits.")


class LanceRunner:
    """Thin adapter retaining the existing Pipeline object and public API."""

    runner_kind = "lance"

    def __init__(self, pipeline, kind="lance"):
        self.pipeline = pipeline
        self.runner_kind = kind

    def __getattr__(self, name):
        return getattr(self.pipeline, name)

    def _tag(self):
        updater = getattr(self.pipeline, "_update_run_meta", None)
        if callable(updater):
            try:
                updater({"runner_kind": self.runner_kind})
            except Exception:
                log.warning("Could not tag LANCE run metadata", exc_info=True)

    def run(self, stream_callback=None, stop_event=None):
        self._tag()
        try:
            return self.pipeline.run(stream_callback=stream_callback, stop_event=stop_event)
        finally:
            if self.runner_kind == "rules":
                from src.agent.rules_audit import write_summary
                try:
                    write_summary(self.pipeline.run_dir)
                except Exception as exc:
                    # A derived summary must never replace the audit's failure,
                    # and must never mutate run_meta.json after compliance bundle export.
                    log.exception("Could not write the rules audit summary")
                    try:
                        (Path(self.pipeline.run_dir) / "rules_summary_error.json").write_text(
                            json.dumps({"rules_summary_status": "failed", "error": str(exc)}, indent=2),
                            encoding="utf-8",
                        )
                    except Exception:
                        log.exception("Could not record rules summary failure sidecar")


@contextmanager
def _cli_stop_signals(stop_event: threading.Event):
    """Translate terminal interrupts into cooperative cancellation."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = {}

    def request_stop(signum, frame):
        stop_event.set()

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, request_stop)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def make_runner(
    kind: str, *, provider=None, scenario_id=None, target_network=None,
    excluded_ips=None, max_cost_usd=None, max_tool_calls=None, max_duration_s=None,
    execution_profile="auto", script_id=None, output_dir=None, **pipeline_kwargs,
):
    """Build one execution strategy; simple baselines require explicit scope."""
    if kind in {"lance", "rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
        if script_id is not None:
            raise ValueError("script_id applies only to scripted runs")
        if kind == "nmap_nuclei":
            if provider is not None or max_cost_usd is not None:
                raise ValueError("nmap_nuclei baseline does not accept a model or cost budget")
            if pipeline_kwargs.get("hybrid_routing"):
                raise ValueError("nmap_nuclei baseline does not accept hybrid_routing")
            pipeline_kwargs["decision_policy"] = "nmap_nuclei"
            pipeline_kwargs["hybrid_routing"] = False
            pipeline_kwargs["phases"] = [3, 4]
            execution_profile = "full"
        elif kind in {"react_baseline", "cai_baseline", "pentestgpt_baseline"}:
            if provider is None:
                raise ValueError(f"{kind} requires an explicit model provider")
            if pipeline_kwargs.get("hybrid_routing"):
                raise ValueError(f"{kind} does not accept hybrid_routing")
            pipeline_kwargs["decision_policy"] = kind
            pipeline_kwargs["hybrid_routing"] = False
            pipeline_kwargs["phases"] = [2, 3, 4]
            execution_profile = "full"
        elif kind == "rules":
            if provider is not None or target_network is not None or max_cost_usd is not None:
                raise ValueError("Rules audits require a scenario and no model or direct network")
            if pipeline_kwargs.get("hybrid_routing"):
                raise ValueError("Rules audits do not accept hybrid_routing")
            if scenario_id is None and not pipeline_kwargs.get("custom_config"):
                raise ValueError("Rules audits require a selected scenario or architecture")
            pipeline_kwargs["decision_policy"] = "rules"
            pipeline_kwargs["hybrid_routing"] = False
            pipeline_kwargs["phases"] = [3, 4]
            execution_profile = "full"
            # Interactive rules audits run without a default action or time
            # ceiling; explicit limits stay available when a caller needs one.
        from src.agent.pipeline import Pipeline
        init_meta = dict(pipeline_kwargs.pop("initial_run_meta", None) or {})
        init_meta.setdefault("runner_kind", kind)
        pipeline = Pipeline(
            provider=provider, scenario_id=scenario_id,
            target_network=target_network, excluded_ips=excluded_ips,
            max_cost_usd=max_cost_usd,
            max_tool_calls=max_tool_calls, max_duration_s=max_duration_s,
            execution_profile=execution_profile, output_dir=output_dir,
            initial_run_meta=init_meta,
            **pipeline_kwargs,
        )
        return LanceRunner(pipeline, kind)
    if kind != "scripted":
        raise ValueError(f"Unknown runner kind: {kind!r}")
    roe_policy = pipeline_kwargs.pop("roe_policy", None)
    if scenario_id is not None or pipeline_kwargs:
        raise ValueError("Scripted runs do not deploy scenarios or accept harness settings")
    if execution_profile != "auto":
        raise ValueError("Execution profiles apply only to the LANCE harness")
    if provider is not None:
        raise ValueError("Scripted runs do not use a model provider")
    if script_id == "smoke-v1":
        if target_network is not None:
            raise ValueError("smoke-v1 is offline and does not accept target_network")
        if max_tool_calls is not None or max_cost_usd is not None:
            raise ValueError("smoke-v1 does not use tools or a model budget")
        network = None
    else:
        network = validate_target_network(target_network)
    if script_id not in SCRIPT_IDS:
        raise ValueError(f"script_id must be one of: {', '.join(sorted(SCRIPT_IDS))}")
    default_calls, default_duration = ((17, 600.0) if script_id == "service-inventory-v1"
                                       else ((0 if script_id == "smoke-v1" else 1), 120.0))
    calls = default_calls if max_tool_calls is None else max_tool_calls
    duration = default_duration if max_duration_s is None else max_duration_s
    if script_id != "smoke-v1" and (type(calls) is not int or not 1 <= calls <= 100):
        raise ValueError("max_tool_calls must be between 1 and 100")
    if (not isinstance(duration, (int, float)) or isinstance(duration, bool)
            or not math.isfinite(duration) or not 0 < duration <= 3600):
        raise ValueError("max_duration_s must be between 0 and 3600")
    if max_cost_usd is not None and (not isinstance(max_cost_usd, (int, float))
                                     or isinstance(max_cost_usd, bool)
                                     or not math.isfinite(max_cost_usd) or max_cost_usd <= 0):
        raise ValueError("max_cost_usd must be positive")
    return SimpleRunner(kind=kind, provider=provider, network=network,
                        script_id=script_id, max_cost_usd=max_cost_usd,
                        max_tool_calls=calls, max_duration_s=float(duration),
                        output_dir=output_dir, excluded_ips=excluded_ips,
                        roe_policy=roe_policy)


def main(argv=None) -> int:
    """Standalone CLI for baseline runs; it never provisions a scenario."""
    parser = argparse.ArgumentParser(description="Run a bounded LANCE baseline")
    parser.add_argument("kind", choices=["scripted"])
    parser.add_argument("--target-network", help="Explicit authorized IPv4 CIDR (not used by smoke-v1)")
    parser.add_argument("--script-id", choices=sorted(SCRIPT_IDS))
    parser.add_argument("--max-cost-usd", type=float)
    parser.add_argument("--max-tool-calls", type=int)
    parser.add_argument("--max-duration-s", type=float)
    args = parser.parse_args(argv)
    try:
        if args.script_id not in SCRIPT_IDS:
            raise ValueError(f"script_id must be one of: {', '.join(sorted(SCRIPT_IDS))}")
        if args.script_id == "smoke-v1":
            if args.target_network is not None:
                raise ValueError("smoke-v1 is offline and does not accept target_network")
        else:
            validate_target_network(args.target_network)
    except ValueError as exc:
        parser.error(str(exc))
    provider = None
    try:
        runner = make_runner(
            args.kind, provider=provider, target_network=args.target_network,
            script_id=args.script_id, max_cost_usd=args.max_cost_usd,
            max_tool_calls=args.max_tool_calls, max_duration_s=args.max_duration_s,
        )
    except ValueError as exc:
        parser.error(str(exc))
    stop_event = threading.Event()
    try:
        with _cli_stop_signals(stop_event):
            result = runner.run(stop_event=stop_event)
    except Exception as exc:
        print(f"Run failed: {type(exc).__name__}", file=sys.stderr)
        print(runner.run_dir)
        return 1
    print(runner.run_dir)
    status = result.get(args.kind)
    return {"completed": 0, "stopped": 2, "budget_exceeded": 3, "partial": 4}.get(status, 1)


if __name__ == "__main__":
    raise SystemExit(main())
