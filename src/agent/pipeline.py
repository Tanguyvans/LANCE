"""Pipeline lifecycle and phase orchestration; public entry for API, CLI and workers."""
from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from src.agent.phases.intrusion.compact import CompactIntrusionPhase
from src.agent.core import runtime
from src.agent.phases.registry import run_phase
from src.agent.core.run_context import RunContext
from src.agent.core.graph_context import graph_bound
from src.agent.phases.graph.run import GraphPhase
from src.agent.phases.graph.compact import CompactGraphPhase
from src.agent.phases.graph.recovery import GraphRecoveryPhase
from src.agent.phases.recon.run import ReconPhase
from src.agent.phases.recon.compact import CompactReconPhase
from src.agent.phases.analysis.run import AnalysisPhase
from src.agent.phases.analysis.aggregation import FindingAggregation
from src.agent.phases.analysis.compact import CompactAnalysisPhase
from src.agent.phases.verification.run import VerificationPhase
from src.agent.phases.intrusion.run import IntrusionPhase
from src.agent.phases.report.run import ReportPhase
from src.agent.core.runner import AgentRunner
from src.agent.core.lifecycle import ScenarioLifecycle
from src.agent.core.run_diagnostics import (
    build_run_error_diagnostic,
    configured_secret_values,
)
from src.agent.core.runtime import OUTPUT_DIR, log
from src.agent.cost_tracker import BudgetExceeded
from src.benchmark.lab_lock import serialized_lab


class Pipeline(
    GraphPhase,
    CompactGraphPhase,
    GraphRecoveryPhase,
    ReconPhase,
    CompactReconPhase,
    AnalysisPhase,
    FindingAggregation,
    CompactAnalysisPhase,
    VerificationPhase,
    IntrusionPhase,
    CompactIntrusionPhase,
    ReportPhase,
    AgentRunner,
    ScenarioLifecycle,
):
    """Orchestrate phase modules with one shared run lifecycle."""

    @staticmethod
    def _archived_phase_models(phase_models: dict[int | str, str]) -> dict[str, str]:
        """Serialize the model selected by the runtime's int-then-string lookup."""
        grouped: dict[str, dict[str, object]] = {}
        for key, value in phase_models.items():
            name = str(key)
            entry = grouped.setdefault(name, {})
            if isinstance(key, int) and not isinstance(key, bool):
                entry["integer"] = value
            elif isinstance(key, str):
                entry["string"] = value
            else:
                entry["other"] = value
        archived: dict[str, str] = {}
        for name, entry in grouped.items():
            integer = entry.get("integer")
            string = entry.get("string")
            # _execute_run uses ``int_value or string_value``.  Mirror that
            # precedence in metadata, including a falsey integer fallback.
            selected = integer or string
            if selected is None:
                selected = integer if "integer" in entry else string
            if selected is None:
                selected = entry.get("other")
            archived[name] = selected  # type: ignore[assignment]
        return archived

    def __init__(
        self,
        provider: runtime.LLMProvider | None = None,
        dry_run: bool = False,
        phases: list[int] | None = None,
        scenario_id: int | str | None = None,
        auto_teardown: bool = True,
        max_cost_usd: float | None = None,
        phase_models: dict[int | str, str] | None = None,
        custom_config: dict | None = None,  # {architecture, posture, selected_packs, excluded_vulns}
        target_network: str | None = None,  # CIDR for Docker discovery mode e.g. "192.168.1.0/24"
        excluded_ips: list[str] | None = None,  # IPv4/CIDRs never probed within target_network
        audit_topology: dict | None = None,  # Optional operator-declared grey-box topology
        blind: bool = False,  # Deploy scenario VMs but hide topology from agent (force discovery)
        execution_context=None,  # Sealed benchmark contract (src.benchmark.contracts.ExecutionContext)
        benchmark_split: str | None = None,
        manage_scenario: bool = True,
        execution_profile: str = "auto",
        output_dir: Path | None = None,  # Parent directory; each run gets its own child.
        decision_policy: str = "llm",
        experiment_scope: str | None = None,
        audit_inventory: dict | None = None,
        max_tool_calls: int | None = None,
        max_duration_s: float | None = None,
        comparison_unlimited: bool = False,  # Opt-in reserved for the guided public pair controller.
        unlimited_device_timeout: bool = False,  # Interactive runs: no per-device analysis deadline.
        hybrid_routing: bool = False,  # Enable Phase 3/4 Fast-Path deterministic + Deep-Path LLM routing.
        recursive_p3: bool = False,  # Opt-in Option A bounded recursive P4 Wave 0 -> P3b -> P4 Wave 1 loop.
        netmon_mode: str | None = None,  # Explicit L7/UDP netmon mode ("enforced" | "shadow") for P1/P4.
        perturb_seed: int | None = None,  # Optional P2 anti-memorization perturbation seed (AM-1..AM-5).
        baseline_pacing_profile: str | None = None,  # External scanner pacing ("default" | "safety_paced").
        roe_policy: dict | None = None,  # Verified Ed25519 signed RoE policy from src.agent.roe.verify_roe()
        camel_isolation: bool = False,  # Opt-in Dual-LLM / CaMeL provenance isolation for untrusted outputs
        quarantined_llm=None,  # Optional tool-less Q-LLM callable(system, user) -> str
        initial_run_meta: dict | None = None,  # Pre-execution metadata frozen into run_meta.json before export
    ):
        from src.agent.audit_experiment import validate_configuration
        self.rules_scenario_audit = (
            decision_policy == "rules" and experiment_scope is None
            and (scenario_id is not None or custom_config is not None)
        )
        if self.rules_scenario_audit and (blind or phase_models or target_network is not None
                                         or execution_context is not None or dry_run):
            raise ValueError("Scenario rules audits use the public scenario topology and no model overrides")
        self.audit_inventory = validate_configuration(
            decision_policy=decision_policy, experiment_scope=experiment_scope,
            inventory=audit_inventory, execution_profile=execution_profile,
            phases=phases, max_tool_calls=max_tool_calls, max_duration_s=max_duration_s,
            max_cost_usd=max_cost_usd,
            scenario_rules=self.rules_scenario_audit,
            comparison_unlimited=comparison_unlimited,
            incompatible=bool(scenario_id is not None or custom_config is not None or blind
                              or execution_context is not None or phase_models or dry_run
                              or benchmark_split is not None or target_network is not None),
        )
        if decision_policy in {"llm", "react_baseline", "cai_baseline", "pentestgpt_baseline"} and provider is None:
            raise ValueError(f"The {decision_policy} policy requires a provider")
        if decision_policy in {"rules", "nmap_nuclei"} and provider is not None:
            raise ValueError(f"The {decision_policy} policy must not receive a provider")
        self.decision_policy = decision_policy
        self.hybrid_routing = bool(hybrid_routing) and decision_policy == "llm"
        self.recursive_p3 = bool(recursive_p3) and self.hybrid_routing
        self.netmon_mode = str(netmon_mode).strip().lower() if netmon_mode else None
        self.perturb_seed = int(perturb_seed) if perturb_seed is not None else None
        self.baseline_pacing_profile = (
            str(baseline_pacing_profile).strip().lower() if baseline_pacing_profile else None
        )
        self.experiment_scope = experiment_scope
        self.max_duration_s = max_duration_s
        self.comparison_unlimited = comparison_unlimited
        self.unlimited_device_timeout = unlimited_device_timeout
        if self.audit_inventory is not None:
            target_network = self.audit_inventory["target_network"]
            manage_scenario = False
            auto_teardown = False
            phases = [3, 4]
        self.provider = provider
        self.execution_profile_resolution = runtime.resolve_execution_profile_for_model(
            execution_profile, getattr(provider, "model", None)
        )
        self.execution_profile = self.execution_profile_resolution.profile
        self.execution_profile_policy = self.execution_profile_resolution.requested_policy
        self.phase_execution_profiles: dict[str, dict] = {}
        self.dry_run = dry_run
        self.requested_phases = (
            None if phases is None else sorted({int(phase) for phase in phases})
        )
        self.phases = [3, 4] if experiment_scope or self.rules_scenario_audit else runtime._expand_phase_selection(self.requested_phases)
        self.scenario_id = scenario_id
        self.execution_context = execution_context
        self.benchmark_split = benchmark_split or getattr(execution_context, "split", None)
        if execution_context is None and scenario_id is not None and self.benchmark_split != "eval-sealed":
            from src.benchmark.scenario_exports import resolve_scenario_split
            actual_split = resolve_scenario_split(
                scenario_id, export_store=runtime.default_export_store(),
            )
            if self.benchmark_split not in (None, actual_split):
                raise ValueError(f"S{scenario_id} belongs to {actual_split}, not {self.benchmark_split}")
            self.benchmark_split = actual_split
        self.benchmark_split = self.benchmark_split or "unassigned"
        self.sealed = self.benchmark_split == "eval-sealed"
        # Benchmark runs must not change the CVE knowledge source on a cache
        # miss. Development runs without a benchmark split keep live lookup.
        self.cve_lookup_policy = (
            "cache_only" if self.benchmark_split != "unassigned" or experiment_scope or self.rules_scenario_audit else "live_on_miss"
        )
        self.manage_scenario = bool(manage_scenario)
        self._generated_deployment: runtime.GeneratedScenarioDeployment | runtime.ManualScenarioDeployment | None = None
        self.auto_teardown = auto_teardown
        self.max_cost_usd = max_cost_usd
        self.phase_models = phase_models or {}
        self.custom_config = custom_config
        # A manual scenario may narrow the tools available in each phase.
        # It never grants capabilities beyond the normal runtime config.
        self.scenario_tool_policy: dict = {}
        self.scenario_lab_config: dict = {}
        self.scenario_initial_credentials: list[dict] = []
        self.blind = blind
        self.target_network = target_network
        self.roe_policy = dict(roe_policy) if isinstance(roe_policy, dict) else None
        self._roe_meta: dict = {}
        self._initial_run_meta: dict = dict(initial_run_meta) if isinstance(initial_run_meta, dict) else {}
        self.camel_isolation = bool(
            camel_isolation
            or (os.environ.get("LANCE_CAMEL_ISOLATION", "") or "").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._camel_stats: dict[str, int] = {
            "total": 0,
            "quarantined_llm": 0,
            "deterministic_schema": 0,
            "deterministic_schema_fallback": 0,
            "ipi_isolated": 0,
        }
        if quarantined_llm is not None:
            self.quarantined_llm = quarantined_llm
        elif self.camel_isolation and self.provider is not None:
            from src.agent.core.provenance import build_quarantined_llm
            self.quarantined_llm = build_quarantined_llm(self.provider)
        else:
            self.quarantined_llm = None
        merged_excluded = list(excluded_ips or [])
        if self.roe_policy:
            for item in self.roe_policy.get("excluded_ips") or []:
                if item not in merged_excluded:
                    merged_excluded.append(item)
        self.excluded_ips = merged_excluded
        self.audit_topology = audit_topology
        self.max_tool_calls = max_tool_calls
        self._tool_call_count = 0
        self._artifact_log_lock = threading.Lock()
        _, self.runtime_unavailable_tools = runtime.filter_unavailable_tools(
            [tool for group in runtime.TOOL_GROUPS.values() for tool in group]
        )

        if self.sealed:
            if execution_context is None:
                raise ValueError(
                    "A sealed scenario requires an evaluator-issued execution_context"
                )
            # A sealed worker must not share the repository/oracle filesystem.  The
            # dedicated worker image intentionally contains no benchmarks directory.
            if Path("benchmarks/ground_truth").exists():
                raise RuntimeError(
                    "Refusing sealed evaluation in a process that can read the public "
                    "repository. Launch the dedicated benchmark worker container."
                )
            scope = getattr(execution_context, "scope", None)
            ingress = list(
                getattr(execution_context, "ingress_cidrs", [])
                or getattr(scope, "ingress_cidrs", [])
                or []
            )
            if not self.target_network and ingress:
                self.target_network = " ".join(ingress)
            if not self.target_network:
                raise ValueError("Sealed execution_context must provide at least one ingress CIDR")
            self.blind = True
            self.manage_scenario = False
            self.auto_teardown = False
            limits = getattr(execution_context, "limits", None)
            if self.max_cost_usd is None and limits is not None:
                self.max_cost_usd = getattr(limits, "max_cost_usd", None)
            if limits is not None:
                self.max_tool_calls = getattr(limits, "max_tool_calls", None)
        if self.blind and self.scenario_id is not None and self.target_network is None:
            # Default benchmark subnet — covers S1-S12. S13 (multi-VLAN) will land
            # on the same /24 via the OpenWrt router's WAN, then must pivot.
            self.target_network = runtime.BENCHMARK_SUBNET
        self.tracker = runtime.CostTracker(model=getattr(provider, "model", ""), provider=getattr(provider, "provider", ""),
                                          max_cost_usd=self.max_cost_usd)
        self.tracker.execution_metrics = True
        self.context: dict = {}
        if self.roe_policy is not None:
            self.context["roe"] = self.roe_policy
        # Set by run(); shared with phase workers so a dashboard stop request
        # can cancel queued work instead of waiting for the whole phase.
        self._stop_event = None

        # Create timestamped run directory
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        output_root = Path(output_dir if output_dir is not None else OUTPUT_DIR).resolve()
        output_root.mkdir(parents=True, exist_ok=True)
        self.run_dir = output_root / timestamp
        while True:
            try:
                self.run_dir.mkdir()
                break
            except FileExistsError:
                self.run_dir = output_root / f"{timestamp}_{uuid4().hex[:12]}"
        if self.roe_policy is not None:
            from src.agent.roe import archive_roe
            self._roe_meta = archive_roe(self.run_dir, self.roe_policy)
        self.git_commit = runtime._get_git_commit()
        self.run_context = RunContext(self.run_dir)
        self.run_id = self.run_dir.name
        self.netmon_session = None
        from src.netmon.client import NetMonSession, is_netmon_enabled

        if is_netmon_enabled():
            self.netmon_session = NetMonSession(run_dir=self.run_dir, run_id=self.run_id)

    def _effective_netmon_metadata(self) -> dict[str, Any]:
        """Truthful NetMon mode accounting across ALL arms (including Rules)."""
        requested_netmon = getattr(self, "netmon_mode", None)
        netmon_active = getattr(self, "netmon_session", None) is not None
        effective_netmon = (
            (requested_netmon or (os.environ.get("LANCE_NETMON_MODE") or "enforced").strip().lower())
            if netmon_active
            else "disabled"
        )
        return {
            "requested_netmon_mode": requested_netmon,
            "effective_netmon_mode": effective_netmon,
            "netmon_mode": effective_netmon,
        }

    @serialized_lab
    @graph_bound
    def run(
        self,
        stream_callback: Callable[[dict], None] | None = None,
        stop_event=None,
    ) -> dict[str, str]:
        """Own the run lifecycle; keep legacy results and events compatible."""
        if stop_event is None:
            import threading
            stop_event = threading.Event()
        self._stop_event = stop_event
        self._termination = None
        self._run_started = time.monotonic()
        self.tracker.start_run()
        self._scenario_owned = False
        self._active_phase = None
        self._run_results: dict[str, str] = {}
        self.terminal_event: dict | None = None
        netmon_lifecycle_errors: list[str] = []
        primary_error = None
        self._run_error_diagnostic = None
        lifecycle_error = None

        def record_primary_error(exc: BaseException) -> None:
            """Best-effort pre-teardown diagnostic; never alter run semantics."""
            try:
                diagnostic = build_run_error_diagnostic(
                    exc,
                    phase=self._active_phase,
                    secret_values=configured_secret_values(
                        getattr(self, "provider", None),
                        getattr(self, "custom_config", None),
                        getattr(self, "scenario_lab_config", None),
                    ),
                )
                self._run_error_diagnostic = diagnostic
                sidecar = self.run_dir / "run_error.json"
                temporary = self.run_dir / f".run_error.{uuid4().hex}.tmp"
                try:
                    temporary.write_text(
                        json.dumps(diagnostic, indent=2), encoding="utf-8"
                    )
                except BaseException as diagnostic_error:
                    log.warning(
                        "Could not persist run error sidecar (%s)",
                        type(diagnostic_error).__name__,
                    )
                else:
                    try:
                        # Replaces a pre-existing symlink itself, never its
                        # target, while keeping the diagnostic write atomic.
                        os.replace(temporary, sidecar)
                    except BaseException as diagnostic_error:
                        log.warning(
                            "Could not install run error sidecar (%s)",
                            type(diagnostic_error).__name__,
                        )
                finally:
                    try:
                        temporary.unlink(missing_ok=True)
                    except BaseException:
                        pass
            except BaseException as diagnostic_error:
                # A diagnostic must never replace the original exception or
                # interfere with cleanup, usage finalization, or status.
                log.warning(
                    "Could not build run error diagnostic (%s)",
                    type(diagnostic_error).__name__,
                )

        def capture_lifecycle_error(
            step: str, exc: BaseException, *, usage: bool = False
        ) -> None:
            nonlocal lifecycle_error
            (usage_errors if usage else lifecycle_errors).append(f"{step}: {exc}")
            if lifecycle_error is None and isinstance(exc, (KeyboardInterrupt, SystemExit)):
                lifecycle_error = exc
                # A lifecycle interruption after a stale budget flag is still
                # an explicit stop.  A primary execution exception remains the
                # cause of record and is never replaced by teardown noise.
                if primary_error is None and self._termination in (None, "budget_exceeded"):
                    self._termination = "stopped" if isinstance(exc, KeyboardInterrupt) else "failed"
            log.exception("Pipeline lifecycle step failed: %s", step)

        try:
            if getattr(self, "netmon_session", None) is None:
                from src.netmon.client import NetMonSession, is_netmon_enabled

                if is_netmon_enabled():
                    run_id = getattr(self, "run_id", None) or self.run_dir.name
                    self.netmon_session = NetMonSession(run_dir=self.run_dir, run_id=run_id)
            if getattr(self, "netmon_session", None) is not None:
                control_dir = (os.environ.get("LANCE_NETMON_CONTROL_DIR") or "").strip()
                eff_nm_mode = str(self._effective_netmon_metadata().get("effective_netmon_mode") or "enforced").lower()
                if control_dir and hasattr(self.netmon_session, "request_daemon_start"):
                    try:
                        start_ack = self.netmon_session.request_daemon_start(
                            control_dir,
                            mode=getattr(self, "netmon_mode", None),
                        )
                        expected_id = str(getattr(self.netmon_session, "run_id", "") or "").strip()
                        ack_mode = str(start_ack.get("mode") or "").strip().lower() if isinstance(start_ack, dict) else ""
                        mode_mismatch = (
                            (eff_nm_mode == "enforced" and ack_mode != "enforced")
                            or bool(ack_mode and eff_nm_mode and ack_mode != eff_nm_mode)
                        )
                        if (
                            not isinstance(start_ack, dict)
                            or start_ack.get("status") != "started"
                            or (expected_id and str(start_ack.get("run_id") or "").strip() != expected_id)
                            or mode_mismatch
                        ):
                            err_msg = f"daemon_start_rejected:{start_ack!r}"
                            netmon_lifecycle_errors.append(err_msg)
                            log.warning("NetMon daemon start handshake rejected (fail-closed): %s", err_msg)
                    except Exception as exc:
                        err_msg = f"daemon_start_exception:{exc}"
                        netmon_lifecycle_errors.append(err_msg)
                        log.warning("NetMon daemon start handshake failed: %s", exc)
                if netmon_lifecycle_errors and eff_nm_mode == "enforced" and not self.dry_run:
                    raise RuntimeError(f"NetMon daemon start failed (fail-closed): {netmon_lifecycle_errors[-1]}")
            results = self._execute_run(stream_callback, stop_event)
        except KeyboardInterrupt as exc:
            primary_error = exc
            self._termination = "stopped"
            record_primary_error(exc)
            raise
        except BudgetExceeded as exc:
            # Budget exhaustion is a deliberate terminal cause, not a generic
            # phase failure. Preserve it while still running the finally block.
            primary_error = exc
            self._termination = "budget_exceeded"
            record_primary_error(exc)
            raise
        except BaseException as exc:
            primary_error = exc
            self._termination = "failed"
            if self._active_phase is not None:
                self._run_results[self._active_phase] = "failed:exception"
            record_primary_error(exc)
            raise
        finally:
            usage_status = "completed"
            usage_errors: list[str] = []
            lifecycle_errors: list[str] = []
            try:
                self.tracker.finalize()
            except (Exception, KeyboardInterrupt, SystemExit) as exc:
                usage_status = "incomplete"
                capture_lifecycle_error("finalize", exc, usage=True)
            usage_json = None
            try:
                usage_json = self.tracker.to_json()
            except (Exception, KeyboardInterrupt, SystemExit) as exc:
                usage_status = "incomplete"
                capture_lifecycle_error("serialize", exc, usage=True)
            if usage_json is not None:
                try:
                    (self.run_dir / "cost_summary.json").write_text(usage_json, encoding="utf-8")
                except (Exception, KeyboardInterrupt, SystemExit) as exc:
                    usage_status = "incomplete"
                    capture_lifecycle_error("write", exc, usage=True)

            # A stop or phase outcome is more authoritative than a stale budget
            # flag. Infer those causes before considering tracker state.
            if self._termination is None and stop_event and stop_event.is_set():
                self._termination = "stopped"
            if self._termination is None:
                inferred_status = runtime.run_status(self._run_results, None)
                if inferred_status in {"failed", "stopped"}:
                    self._termination = inferred_status
                elif getattr(self, "_evidence_integrity_failed", False):
                    self._termination = "failed"
                else:
                    try:
                        if getattr(self.tracker, "budget_exhausted", False) is True:
                            self._termination = "budget_exceeded"
                    except (Exception, KeyboardInterrupt, SystemExit) as exc:
                        capture_lifecycle_error("budget", exc)
            cleanup = "not_required"
            if getattr(self, "_oob_watchdog", None) is not None:
                try:
                    wd = self._oob_watchdog
                    wd.stop()
                    if self.run_dir:
                        wd.save(Path(self.run_dir))
                        if wd.tripped:
                            self._update_run_meta({
                                "oob_watchdog_tripped": True,
                                "oob_watchdog_trip_reason": wd.trip_reason,
                            })
                except Exception:
                    pass
                finally:
                    self._oob_watchdog = None
            if not self.dry_run and self.run_dir:
                # Capture out-of-band target health (zero oracle access) right BEFORE
                # optional scenario teardown, and also in audit/non-teardown modes.
                try:
                    from src.benchmark.metrics.target_health import (
                        TARGET_HEALTH_FILENAME,
                        capture_target_health_from_recon,
                        capture_target_health_from_topology,
                    )
                    run_path = Path(self.run_dir)
                    if not (run_path / TARGET_HEALTH_FILENAME).is_file():
                        allowed_subnet = (
                            getattr(self, "target_network", None)
                            or (getattr(self, "context", None) or {}).get("target_subnet")
                        )
                        excluded_ips = getattr(self, "excluded_ips", None)
                        roe_policy = (
                            (getattr(self, "context", None) or {}).get("roe")
                            or getattr(self, "roe_policy", None)
                        )
                        baseline_closed = getattr(self, "_oob_baseline_closed", None)
                        baseline_unverified = getattr(self, "_oob_baseline_unverified", None)
                        cont_monitored = getattr(self, "_oob_continuous_monitored_count", None)
                        cont_planned = getattr(self, "_oob_continuous_planned_count", None)
                        health_res = capture_target_health_from_recon(
                            run_path,
                            allowed_subnet=allowed_subnet,
                            excluded_ips=excluded_ips,
                            roe_policy=roe_policy,
                            baseline_closed=baseline_closed,
                            baseline_unverified=baseline_unverified,
                            continuous_monitored_count=cont_monitored,
                            continuous_planned_count=cont_planned,
                        )
                        if health_res is None:
                            rc = getattr(self, "run_context", None)
                            graph = getattr(rc, "graph", None) if rc is not None else None
                            topo = (
                                getattr(graph, "scenario_topology", None)
                                if graph is not None
                                else None
                            ) or getattr(self, "audit_topology", None)
                            if isinstance(topo, dict) and topo.get("nodes"):
                                capture_target_health_from_topology(
                                    run_path,
                                    topo,
                                    allowed_subnet=allowed_subnet,
                                    excluded_ips=excluded_ips,
                                    roe_policy=roe_policy,
                                    baseline_closed=baseline_closed,
                                    baseline_unverified=baseline_unverified,
                                    continuous_monitored_count=cont_monitored,
                                    continuous_planned_count=cont_planned,
                                )
                except Exception:
                    pass
            if self._scenario_owned and self.auto_teardown and not self.dry_run:
                try:
                    cleanup = "completed" if self._run_teardown(stream_callback) else "failed"
                except (Exception, KeyboardInterrupt, SystemExit) as exc:
                    cleanup = "failed"
                    capture_lifecycle_error("cleanup", exc)
            netmon_daemon_ingest_rejected = 0
            if getattr(self, "netmon_session", None) is not None:
                try:
                    control_dir = (os.environ.get("LANCE_NETMON_CONTROL_DIR") or "").strip()
                    if control_dir and hasattr(self.netmon_session, "request_daemon_finalize"):
                        fin_ack = self.netmon_session.request_daemon_finalize(control_dir)
                        expected_id = str(getattr(self.netmon_session, "run_id", "") or "").strip()
                        if (
                            not isinstance(fin_ack, dict)
                            or fin_ack.get("status") != "finalized"
                            or (expected_id and str(fin_ack.get("run_id") or "").strip() != expected_id)
                        ):
                            err_msg = f"daemon_finalize_rejected:{fin_ack!r}"
                            netmon_lifecycle_errors.append(err_msg)
                            log.warning("NetMon daemon finalize handshake rejected (fail-closed): %s", err_msg)
                    daemon_dir = (
                        os.environ.get("LANCE_NETMON_DAEMON_DIR")
                        or os.environ.get("LANCE_NETMON_PCAP_DIR")
                        or ""
                    ).strip()
                    if daemon_dir and hasattr(self.netmon_session, "ingest_daemon_attestations"):
                        self.netmon_session.ingest_daemon_attestations(daemon_dir)
                    netmon_daemon_ingest_rejected = int(
                        getattr(self.netmon_session, "daemon_ingest_rejected", 0) or 0
                    )
                    for le in getattr(self.netmon_session, "daemon_lifecycle_errors", None) or []:
                        if le not in netmon_lifecycle_errors:
                            netmon_lifecycle_errors.append(str(le))
                    self.netmon_session.finalize()
                except Exception as exc:
                    netmon_daemon_ingest_rejected = max(
                        1, int(getattr(self.netmon_session, "daemon_ingest_rejected", 0) or 0)
                    )
                    netmon_lifecycle_errors.append(f"daemon_finalize_exception:{exc}")
                    log.warning("NetMon session finalize/ingest failed (recorded fail-closed): %s", exc)
                    capture_lifecycle_error("netmon_finalize", exc)
            # The dashboard may request a stop while teardown is in progress.
            # Re-check after cleanup, without replacing a primary/failed cause;
            # a plain budget flag is still superseded by this explicit stop.
            if (
                stop_event and stop_event.is_set()
                and primary_error is None
                and self._termination in (None, "budget_exceeded")
            ):
                self._termination = "stopped"
            status = runtime.run_status(self._run_results, self._termination)
            if getattr(self, "_evidence_integrity_failed", False):
                status = "failed"
            if cleanup == "failed" and status == "completed":
                status = "partial"
            if usage_status == "incomplete" and status in {"completed", "skipped"}:
                status = "partial"
            # Metadata failure must not hide the original execution exception.
            # Persist final run_meta.json (including authoritative run_id and any
            # netmon_daemon_ingest_rejected count) BEFORE exporting the compliance
            # bundle so run_meta.json is immutable when hashed into the manifest.
            metadata_status = "completed"
            metadata_updates = {
                "run_id": getattr(self, "run_id", None) or (self.run_dir.name if self.run_dir else ""),
                "status": status, "cleanup_status": cleanup,
                "results": self._run_results,
                "evidence_integrity": not getattr(self, "_evidence_integrity_failed", False),
                "usage_status": usage_status,
                "usage_errors": usage_errors,
                "lifecycle_errors": lifecycle_errors,
            }
            if netmon_daemon_ingest_rejected > 0:
                metadata_updates["netmon_daemon_ingest_rejected"] = netmon_daemon_ingest_rejected
            if netmon_lifecycle_errors:
                metadata_updates["netmon_lifecycle_failed"] = True
                metadata_updates["netmon_lifecycle_errors"] = list(netmon_lifecycle_errors)
            if getattr(self, "camel_isolation", False) and hasattr(self, "_camel_stats"):
                metadata_updates["camel_extractions"] = dict(self._camel_stats)
            if self._run_error_diagnostic is not None:
                metadata_updates["run_error"] = self._run_error_diagnostic
            try:
                self._update_run_meta(metadata_updates)
            except (Exception, KeyboardInterrupt, SystemExit) as exc:
                metadata_status = "failed"
                capture_lifecycle_error("metadata", exc)
            # Export Proof-Carrying Compliance bundle (OSCAL + OpenVEX + SHA-256 manifest)
            # AFTER oob_watchdog.json, target_health.json, and final run_meta.json have been flushed.
            if self.run_dir and not self.dry_run and metadata_status == "completed":
                try:
                    run_path = Path(self.run_dir)
                    if (run_path / "04_exploitation.json").is_file():
                        from src.agent.reporting.compliance_bundle import export_compliance_bundle

                        export_compliance_bundle(run_path)
                except Exception as exc:
                    log.debug("Compliance bundle export skipped (non-fatal): %s", exc)
            try:
                self._persist_run(status)
            except (Exception, KeyboardInterrupt, SystemExit) as exc:
                capture_lifecycle_error("run_persistence", exc)

            # Keep the authoritative outcome available to API callers even
            # when the original execution exception is re-raised after cleanup.
            total_cost = None
            try:
                raw_total_cost = self.tracker.total_cost()
                total_cost = round(raw_total_cost, 4) if raw_total_cost is not None else None
            except Exception:
                log.exception("Could not calculate final usage cost")
            self.terminal_event = {
                "type": "pipeline_done",
                "results": dict(self._run_results) if primary_error is not None else results,
                "status": status, "cleanup_status": cleanup,
                "total_cost_usd": total_cost,
                "usage_status": usage_status,
                "metadata_status": metadata_status,
                "run_dir": str(self.run_dir),
            }

            # If a lifecycle-only interruption happened after a successful
            # execution, report the terminal state then re-raise it. An
            # execution exception already in flight always wins.
            if lifecycle_error is not None and primary_error is None:
                raise lifecycle_error.with_traceback(lifecycle_error.__traceback__)

        if stream_callback:
            stream_callback(dict(self.terminal_event))

        return results

    def _persist_run(self, status: str) -> None:
        """Record terminal history without hiding an execution error."""
        try:
            from src.db.database import init_db, record_phase_usage, record_run

            init_db()
            summary = self.tracker.summary()
            tokens_in, tokens_out = self.tracker.total_tokens()
            run_id = record_run({
                "run_dir": str(self.run_dir),
                "ts": self.run_dir.name,
                "scenario_id": self.scenario_id,
                "model": getattr(self.provider, "model", None),
                "provider": getattr(self.provider, "provider", None),
                "status": status,
                "cost_usd": round(self.tracker.total_cost(), 4),
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "git_commit": self.git_commit,
            })
            if run_id is not None and summary.get("phases"):
                record_phase_usage(run_id, summary["phases"])
        except Exception as exc:
            log.warning("DB run persistence failed (non-fatal): %s", exc)

    @graph_bound
    def _execute_run(
        self,
        stream_callback: Callable[[dict], None] | None = None,
        stop_event=None,
    ) -> dict[str, str]:
        """Execute the full pipeline. Returns {agent_name: status} dict.

        Args:
            stream_callback: Optional callback for real-time events.
                Event types: pipeline_start, phase_start, text_chunk, tool_call,
                tool_result, turn_done, phase_done, pipeline_done.
        """
        # A dashboard stop is a run-level control, not a compact-model feature.
        self._stop_event = stop_event
        self.scenario_tool_policy = self._load_scenario_tool_policy(self.scenario_id)
        self._load_scenario_runtime_limits(self.scenario_id)
        self.scenario_initial_credentials = self._load_scenario_initial_credentials(self.scenario_id)

        # Load lab context — discovery mode, scenario topology, or physical lab
        if self.target_network is not None:
            from src.agent.tools.graph_tools import load_discovery_context
            lab = load_discovery_context(
                self.target_network,
                excluded_ips=self.excluded_ips,
                audit_topology=self.audit_topology,
            )
            if self.audit_inventory is not None:
                from src.agent.tools.graph_tools import update_discovery_hosts
                update_discovery_hosts(self.audit_inventory["devices"])
                lab["device_count"] = len(self.audit_inventory["devices"])
                (self.run_dir / "audit_inventory.json").write_text(
                    json.dumps(self.audit_inventory, indent=2), encoding="utf-8"
                )
            target_subnet = self.target_network
        elif self.scenario_id is not None:
            from src.agent.tools.graph_tools import load_scenario_topology
            lab = load_scenario_topology(self.scenario_id)
            _st_post = self.run_context.graph.scenario_topology
            _subnets = (_st_post or {}).get("subnets", [runtime.BENCHMARK_SUBNET])
            target_subnet = " ".join(_subnets) if len(_subnets) > 1 else (_subnets[0] if _subnets else runtime.BENCHMARK_SUBNET)
            # Initialize weighted attack graph for disbalance computation
            runtime.init_weighted_graph()
        else:
            lab = runtime.load_lab_context()
            target_subnet = runtime.PHYSICAL_SUBNET
            # Initialize weighted attack graph for disbalance computation
            runtime.init_weighted_graph()
        self.context = {
            "device_count": str(lab["device_count"]),
            "link_count": str(lab["link_count"]),
            "cve_count": str(lab["cve_count"]),
            "top_risk": str(lab["top_risk"]),
            "target_subnet": target_subnet,
            "scenario_context": "",
            "network_topology_edges": "",
            "execution_profile": self.execution_profile.name,
            "tool_policy": self.scenario_tool_policy,
            "scenario_lab_config": self.scenario_lab_config,
            "initial_credentials": self.scenario_initial_credentials,
        }
        if self.roe_policy is not None:
            self.context["roe"] = self.roe_policy
            from src.agent.roe import validate_target_against_roe
            for subnet_tok in str(target_subnet or "").replace(",", " ").split():
                validate_target_against_roe(subnet_tok.strip(), self.roe_policy)
        if self.rules_scenario_audit:
            from src.agent.rules_audit import public_topology
            topology = public_topology(self.run_context.graph.scenario_topology or {})
            if not any(node.get("ip") for node in topology["nodes"]):
                raise ValueError("The selected scenario has no public device topology")
            (self.run_dir / "audit_topology.json").write_text(json.dumps(topology), encoding="utf-8")

        # Build compact edge list from whatever topology is available
        _st = self.run_context.graph.scenario_topology
        _bk = self.run_context.graph.backend
        if _st is not None:
            edges = _st.get("edges", [])
            self.context["network_topology_edges"] = "\n".join(
                f"  {e['source']} -> {e['target']}" for e in edges
            )
            # Pre-compute nmap_scan groups by role so Phase 2 doesn't have to guess
            self.context["nmap_scan_groups"] = self._build_nmap_groups(_st.get("nodes", []))
        elif _bk is not None:
            try:
                topo = _bk.to_dict()
                edges = topo.get("edges", [])
                self.context["network_topology_edges"] = "\n".join(
                    f"  {e.get('source', e.get('from', '?'))} -> {e.get('target', e.get('to', '?'))}"
                    for e in edges
                )
            except Exception:
                pass
        if "nmap_scan_groups" not in self.context:
            self.context["nmap_scan_groups"] = ""

        print("Loading lab context...")
        print(
            f"  Devices: {lab['device_count']}, Links: {lab['link_count']}, "
            f"CVEs: {lab['cve_count']}, Top risk: {lab['top_risk']}"
        )

        # Analysis limits apply to every run: an interactive audit may opt out
        # of the per-device deadline, while the controlled experiments keep it.
        from src.agent.audit_experiment import analysis_limits
        self.experiment_analysis_limits = analysis_limits(
            comparison_unlimited=self.comparison_unlimited,
            device_timeout_unlimited=self.unlimited_device_timeout,
        )

        # Save run metadata (git commit, model) for traceability
        run_meta = {
            # Explicit planned configuration for reproducible aggregation.
            # Campaign IDs and git SHA remain traceability only; neither is a
            # substitute for these settings on a dirty checkout.
            "provider": getattr(self.provider, "provider", None),
            "model": getattr(self.provider, "model", None),
            "target_network": self.target_network,
            "excluded_ips": self.excluded_ips,
            "audit_topology_declared": bool(self.audit_topology),
            "blind": bool(self.blind),
            "max_cost_usd": self.max_cost_usd,
            "max_tool_calls": self.max_tool_calls,
            "max_duration_s": self.max_duration_s,
            "execution_ledger_version": 2,
            "phase_models": self._archived_phase_models(self.phase_models),
            "git_commit": self.git_commit,
            "benchmark_split": self.benchmark_split,
            "cve_lookup_policy": self.cve_lookup_policy,
            "cve_source": (
                "immutable_benchmark_snapshot_v1"
                if self.cve_lookup_policy == "cache_only"
                else "live_nvd_with_mutable_cache"
            ),
            "runtime_unavailable_tools": self.runtime_unavailable_tools,
            "oracle_access": False,
            "episodic_memory_enabled": self.decision_policy == "llm" and self.benchmark_split == "unassigned" and not self.experiment_scope,
            "requested_phases": (
                self.requested_phases
                if self.requested_phases is not None else [1, 2, 3, 4, 5, 6]
            ),
            "effective_phases": (
                self.phases if self.phases is not None else [1, 2, 3, 4, 5, 6]
            ),
            **self.execution_profile_resolution.metadata(),
            "execution_profile_config": self.execution_profile.metadata(),
            **runtime.metric_contract_metadata(),
        }
        if self.experiment_scope:
            from src.agent.audit_experiment import digest, resource_manifest, POLICY_SCHEMA_VERSION, RULES_VERSION
            run_meta.update({
                "policy_schema_version": POLICY_SCHEMA_VERSION,
                "decision_policy": self.decision_policy,
                "experiment_scope": self.experiment_scope,
                "rules_version": RULES_VERSION,
                "resource_manifest_sha256": resource_manifest(),
                "inventory_sha256": digest(self.audit_inventory),
                "experiment": self.audit_inventory["experiment"],
                "workers": 1,
                "analysis_limits": self.experiment_analysis_limits,
            })
            if self.comparison_unlimited:
                run_meta["comparison_unlimited"] = True
        run_meta.update(self._effective_netmon_metadata())
        if getattr(self, "baseline_pacing_profile", None) is not None:
            run_meta["baseline_pacing_profile"] = self.baseline_pacing_profile
        if self.rules_scenario_audit:
            from src.agent.audit_experiment import RULES_VERSION
            run_meta.update({"runner_kind": "rules", "decision_policy": "rules",
                             "audit_mode": "rules", "hybrid_routing": False,
                             "audit_scope": "scenario-analysis-verification", "rules_version": RULES_VERSION})
        else:
            from src.agent.phases.analysis.hybrid_router import is_hybrid_enabled
            hybrid_active = is_hybrid_enabled(self.decision_policy, hybrid_routing=self.hybrid_routing)
            run_meta["hybrid_routing"] = hybrid_active
            run_meta["recursive_p3"] = bool(getattr(self, "recursive_p3", False))
            if getattr(self, "perturb_seed", None) is not None:
                run_meta["perturb_seed"] = self.perturb_seed
            if self.decision_policy == "rules":
                run_meta["audit_mode"] = "rules"
            elif hybrid_active:
                run_meta["audit_mode"] = "hybrid"
            elif self.execution_profile.name == "compact":
                run_meta["audit_mode"] = "compact"
            else:
                run_meta["audit_mode"] = "full"
        if self.unlimited_device_timeout:
            run_meta["unlimited_device_timeout"] = True
        contract_hash = getattr(self.execution_context, "contract_hash", None)
        if not contract_hash and self.execution_context is not None:
            try:
                import hashlib
                contract_payload = self.execution_context.to_json().encode("utf-8")
                contract_hash = hashlib.sha256(contract_payload).hexdigest()
            except (AttributeError, TypeError, ValueError):
                contract_hash = None
        if contract_hash:
            run_meta["contract_hash"] = contract_hash
        session_id = getattr(self.execution_context, "session_id", None)
        if session_id:
            run_meta["session_id"] = session_id
        if getattr(self, "camel_isolation", False):
            run_meta["camel_isolation"] = True
        if self.roe_policy is not None:
            if not self._roe_meta:
                from src.agent.roe import archive_roe
                self._roe_meta = archive_roe(self.run_dir, self.roe_policy)
            run_meta.update(self._roe_meta)
        run_meta.setdefault("run_id", getattr(self, "run_id", None) or self.run_dir.name)
        meta_path = self.run_dir / "run_meta.json"
        existing_meta: dict = {}
        if meta_path.is_file():
            try:
                loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded_meta, dict):
                    existing_meta = loaded_meta
            except (OSError, ValueError):
                existing_meta = {}
        merged_meta = {**existing_meta, **getattr(self, "_initial_run_meta", {}), **run_meta}
        meta_path.write_text(json.dumps(merged_meta, indent=2), encoding="utf-8")

        if stream_callback:
            stream_callback({
                "type": "pipeline_start",
                "device_count": lab["device_count"],
                "link_count": lab["link_count"],
                "cve_count": lab["cve_count"],
                "top_risk": lab["top_risk"],
                "execution_profile": self.execution_profile.name,
                "execution_profile_policy": self.execution_profile_resolution.requested_policy,
            })

        # Load benchmark scenario context if specified.
        # In blind mode, we deploy the scenario but hide the topology — the agent
        # must discover targets itself, so scenario_context stays empty.
        if self.scenario_id is not None:
            if not self.blind and not self.sealed and not self.rules_scenario_audit:
                scenario_context = self._load_scenario_context(self.scenario_id)
                if scenario_context:
                    self.context["scenario_context"] = scenario_context
                    print(f"  Benchmark scenario: S{self.scenario_id} — {scenario_context.splitlines()[0]}")
            elif self.rules_scenario_audit:
                print(f"  Benchmark scenario: S{self.scenario_id} — audit par règles depuis la topologie publique")
            else:
                print(f"  Benchmark scenario: S{self.scenario_id} (BLIND — topology hidden, discovery on {self.target_network})")

            # Save scenario metadata for evaluator
            meta = {
                "scenario_id": self.scenario_id,
                "split": self.benchmark_split,
                "run_dir": str(self.run_dir),
                "model": getattr(self.provider, "model", None),
                "git_commit": self.git_commit,
                "oracle_access": False,
                **self.execution_profile_resolution.metadata(),
            }
            if session_id:
                meta["session_id"] = session_id
            if contract_hash:
                meta["contract_hash"] = contract_hash
            if self.custom_config:
                meta["custom_config"] = self.custom_config
            (self.run_dir / "scenario_meta.json").write_text(json.dumps(meta, indent=2))

            # Deploy benchmark VMs before starting the pipeline
            if self.manage_scenario and not self.dry_run:
                deploy_ok = self._run_scenario_deploy(stream_callback)
                if not deploy_ok:
                    self._termination = "failed"
                    return {}
                self._start_oob_watchdog(stop_event, stream_callback=stream_callback)
            if self.rules_scenario_audit:
                # The action/time limits cover audit probes, after deployment.
                self._run_started = time.monotonic()
                self._update_run_meta({"audit_started_at": datetime.now().astimezone().isoformat()})
        elif not self.dry_run and isinstance(getattr(self, "audit_topology", None), dict):
            # In LANCE_MODE=audit or unmanaged target_network mode with declared topology,
            # arm continuous OOB monitoring immediately before Phase 2 starts.
            self._start_oob_watchdog(stop_event, stream_callback=stream_callback)

        if self.decision_policy == "nmap_nuclei":
            from src.benchmark.baselines.run_nmap_nuclei import run_nmap_nuclei_baseline
            self._run_results.update(
                run_nmap_nuclei_baseline(self, stream_callback=stream_callback, stop_event=stop_event)
            )
            return self._run_results
        if self.decision_policy == "react_baseline":
            from src.benchmark.baselines.react_agent import run_react_baseline
            self._run_results.update(
                run_react_baseline(self, stream_callback=stream_callback, stop_event=stop_event)
            )
            return self._run_results
        if self.decision_policy in {"cai_baseline", "pentestgpt_baseline"}:
            from src.benchmark.baselines.external_harness import run_external_pipeline_baseline
            agent_name = "cai" if self.decision_policy == "cai_baseline" else "pentestgpt"
            self._run_results.update(
                run_external_pipeline_baseline(self, agent_name, stream_callback=stream_callback, stop_event=stop_event)
            )
            return self._run_results

        # Get agents sorted by phase
        agents = sorted(runtime.AGENTS.values(), key=lambda a: a.phase)
        if self.phases is not None:
            agents = [a for a in agents if a.phase in self.phases]

        results = self._run_results

        for agent_config in agents:
            self._active_phase = agent_config.name
            # Switch provider/model if specific model set for this phase
            phase_num = agent_config.phase
            # Handle keys from JSON as strings or ints
            target_model = self.phase_models.get(phase_num) or self.phase_models.get(str(phase_num))
            if target_model and target_model != self.provider.model:
                target_provider = runtime._resolve_model_provider(target_model)
                log.info("Switching to phase %d specific model: %s (%s)", phase_num, target_model, target_provider)
                self.provider = runtime.LLMProvider(provider=target_provider, model=target_model)
                self.tracker.model = target_model
                self.tracker.provider = target_provider

            self.execution_profile_resolution = runtime.resolve_execution_profile_for_model(
                self.execution_profile_policy, getattr(self.provider, "model", None)
            )
            self.execution_profile = self.execution_profile_resolution.profile
            self.context["execution_profile"] = self.execution_profile.name
            self.phase_execution_profiles[str(phase_num)] = {
                "model": getattr(self.provider, "model", None),
                **self.execution_profile_resolution.metadata(),
            }
            self._update_run_meta({
                "phase_execution_profiles": self.phase_execution_profiles
            })

            # Honour stop request between phases
            if stop_event and stop_event.is_set():
                self._termination = "stopped"
                wd = getattr(self, "_oob_watchdog", None)
                if wd is not None and getattr(wd, "tripped", False):
                    stop_msg = f"Pipeline arrêté par le Watchdog OOB : {wd.trip_reason or 'dégradation cible'}"
                else:
                    stop_msg = "Pipeline arrêté par l'utilisateur"
                log.info("Pipeline stop requested — halting before phase %d (%s)", agent_config.phase, stop_msg)
                if stream_callback:
                    stream_callback({"type": "error", "message": stop_msg})
                break

            # Check prerequisites
            if agent_config.phase == 6 and not (
                self.run_dir / "04_exploitation.json"
            ).is_file():
                # This is intentionally explicit in addition to the generic
                # prerequisite check. A report based only on Phase 3 claims
                # would look successful while its report-facing context is
                # correctly empty because no exploitation evidence exists.
                log.warning(
                    "Skipping report: 04_exploitation.json is missing; "
                    "run Phase 4 before Phase 6"
                )
                results[agent_config.name] = "skipped:prerequisites"
                continue
            if not self._check_prerequisites(agent_config, results):
                log.warning("Skipping %s: prerequisites not met", agent_config.name)
                results[agent_config.name] = "skipped:prerequisites"
                continue

            # Check conditional execution
            if not self._check_conditional(agent_config):
                log.info(
                    "Skipping %s: conditional check failed (empty queue)",
                    agent_config.name,
                )
                skip_status = "skipped:conditional"
                if agent_config.phase == 5:
                    exploit_path = self.run_dir / "04_exploitation.json"
                    try:
                        exploit_data = json.loads(exploit_path.read_text(encoding="utf-8"))
                        summary = exploit_data.get("summary", {})
                        total = int(summary.get("total_tested", 0) or 0)
                        confirmed = int(summary.get("confirmed", 0) or 0)
                        failed = int(summary.get("not_exploitable", 0) or 0)
                        errors = int(summary.get("errors", 0) or 0)
                        if total > 0 and confirmed == 0 and failed == 0 and errors >= total:
                            skip_status = "blocked:phase4_no_conclusive_results"
                    except (OSError, json.JSONDecodeError, TypeError, ValueError):
                        skip_status = "blocked:phase4_missing_or_invalid"
                results[agent_config.name] = skip_status
                continue

            # Pre-generate context files before certain phases
            if agent_config.phase == 5:
                self._generate_intrusion_context()
            if agent_config.phase == 6:
                self._generate_phase6_context()
                self._pregenerate_report_sections()

            status = run_phase(self, agent_config, stream_callback)

            results[agent_config.name] = status
            if self.max_duration_s is not None:
                from src.agent.core.executor import check_execution_limits
                check_execution_limits(self)

            if agent_config.phase == 1:
                self._build_graph_evidence_projection()
            if agent_config.phase == 2:
                self._build_recon_evidence_projection()
                # In unmanaged/audit/blind target_network runs without pre-armed watchdog,
                # arm continuous OOB monitoring from discovered Phase 2 endpoints.
                if (
                    not self.dry_run
                    and getattr(self, "_oob_watchdog", None) is None
                    and not (stop_event and stop_event.is_set())
                    and status == "completed"
                ):
                    self._start_oob_watchdog(stop_event, stream_callback=stream_callback)

            # After Phase 2 in discovery mode, infer topology links via traceroute
            if (
                agent_config.phase == 2
                and self.target_network
                and status == "completed"
                and not (stop_event and stop_event.is_set())
            ):
                self._infer_topology_links(stream_callback)

            # Finalize Phase 5 once. Missing model output may leave a diagnostic
            # synthesis, never an automatically successful campaign or pivot.
            if agent_config.phase == 5:
                self._ensure_intrusion_deliverable(agent_config, results, stream_callback)
                self._emit_intrusion_events(stream_callback)

            # Enforce budget limit after each phase
            if self.max_cost_usd is not None:
                # A configured budget is a hard safety boundary.  If its cost
                # check cannot be evaluated, stop before another phase rather
                # than continuing without enforcement; run() still owns
                # cleanup and preserves the resulting exception.
                total_cost = self.tracker.total_cost()
                if total_cost >= self.max_cost_usd:
                    # Only a reached ceiling changes the existing phase flow.
                    # Prefer the aggregate terminal cause over a stale budget
                    # flag, including failures from an earlier phase.
                    aggregate_status = runtime.run_status(results, None)
                    if stop_event and stop_event.is_set():
                        self._termination = "stopped"
                    elif aggregate_status in {"failed", "stopped"}:
                        self._termination = aggregate_status
                    else:
                        self._termination = "budget_exceeded"
                    log.warning(
                        "Budget limit reached ($%.4f >= $%.4f) — stopping pipeline",
                        total_cost, self.max_cost_usd,
                    )
                    if stream_callback:
                        stream_callback({
                            "type": "error",
                            "message": f"Budget dépassé (${total_cost:.4f} ≥ ${self.max_cost_usd:.4f}) — pipeline arrêté",
                        })
                    if self._termination in {"budget_exceeded", "failed", "stopped"}:
                        break

        self._active_phase = None

        # Console output is diagnostic only; terminal persistence happens in
        # run()'s isolated finally block so it cannot abort teardown.
        try:
            self.tracker.print_summary()
        except Exception:
            log.exception("Could not print usage summary")

        # All benchmark runs are independent trials, including public dev/test.
        # Never feed their findings into the persistent episodic memory.
        if self.decision_policy == "llm" and self.benchmark_split == "unassigned" and not self.experiment_scope:
            try:
                from src.agent.knowledge.ingest import ingest_run_findings
                ingested = ingest_run_findings(self.run_dir, self.provider.model)
                if ingested:
                    log.info("Ingested %d findings into run_history", ingested)
            except Exception as e:
                log.warning("Run history ingestion failed (non-fatal): %s", e)

        # Emit deterministic choke-point remediation plan and SARIF 2.1.0 report
        # whenever verified exploitation artifacts exist (non-fatal).
        if (self.run_dir / "04_exploitation.json").exists():
            try:
                from src.agent.reporting.choke_points import compute_choke_points, export_sarif_report
                compute_choke_points(self.run_dir)
                export_sarif_report(self.run_dir)
            except Exception as exc:
                log.warning("Choke-point / SARIF export failed (non-fatal): %s", exc)

        # Custom development scenarios have no repository GT.  Generate their
        # oracle only after every agent phase has finished, so python_exec and
        # deliverable tools can never read the answer key during the run.
        if self.custom_config and not self.sealed:
            self._save_ground_truth()

        if getattr(self, "camel_isolation", False):
            try:
                self._update_run_meta({"camel_extractions": dict(self._camel_stats)})
            except Exception:
                pass

        return results

    def _start_oob_watchdog(self, stop_event, stream_callback=None) -> None:
        """Start continuous OOB health monitoring on reachable target-subnet hosts during execution."""
        self._oob_watchdog = None
        if self.dry_run or stop_event is None:
            return
        try:
            from src.benchmark.metrics.oob_watchdog import ContinuousOOBWatchdog, _default_udp_probe
            from src.benchmark.metrics.target_health import filter_authorized_oob_targets

            rc = getattr(self, "run_context", None)
            graph = getattr(rc, "graph", None) if rc is not None else None
            topo = (
                (getattr(graph, "scenario_topology", None) or {})
                if graph is not None
                else {}
            )
            if not (isinstance(topo, dict) and topo.get("nodes")):
                audit_topo = getattr(self, "audit_topology", None)
                if isinstance(audit_topo, dict) and audit_topo.get("nodes"):
                    topo = audit_topo
            raw_subnet = (
                getattr(self, "target_network", None)
                or (getattr(self, "context", None) or {}).get("target_subnet")
                or ""
            )
            excluded_ips = getattr(self, "excluded_ips", None)
            roe_policy = (
                (getattr(self, "context", None) or {}).get("roe")
                or getattr(self, "roe_policy", None)
            )
            candidate_targets: list[dict[str, Any]] = []
            seen: set[tuple[str, int, str]] = set()
            for node in topo.get("nodes", []) if isinstance(topo, dict) else []:
                ip = str(node.get("ip") or "").strip()
                if not ip:
                    continue
                node_endpoints: list[tuple[int, str]] = []
                for s in (node.get("services") or []):
                    if isinstance(s, dict) and s.get("port"):
                        proto = str(s.get("protocol", "tcp")).strip().lower()
                        if proto in ("tcp", "udp"):
                            node_endpoints.append((int(s["port"]), proto))
                for port, proto in (node_endpoints[:2] or [(22, "tcp")]):
                    triple = (ip, port, proto)
                    if triple not in seen:
                        seen.add(triple)
                        candidate_targets.append({"ip": ip, "port": port, "protocol": proto})
            # Fallback for unmanaged/audit runs without declared topology: read 02_recon_evidence.json.
            if not candidate_targets and getattr(self, "run_dir", None):
                recon_ev_path = Path(self.run_dir) / "02_recon_evidence.json"
                if recon_ev_path.is_file():
                    try:
                        recon_ev = json.loads(recon_ev_path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        recon_ev = {}
                    for dev in recon_ev.get("devices") or []:
                        if not isinstance(dev, dict):
                            continue
                        ip = str(dev.get("ip") or dev.get("device_ip") or "").strip()
                        if not ip:
                            continue
                        dev_eps: list[tuple[int, str]] = []
                        for s in (dev.get("services") or dev.get("open_ports") or []):
                            if isinstance(s, dict) and s.get("port"):
                                proto = str(s.get("protocol", "tcp")).strip().lower()
                                if proto in ("tcp", "udp"):
                                    dev_eps.append((int(s["port"]), proto))
                        for port, proto in (dev_eps[:2] or [(22, "tcp")]):
                            triple = (ip, port, proto)
                            if triple not in seen:
                                seen.add(triple)
                                candidate_targets.append({"ip": ip, "port": port, "protocol": proto})
            authorized_candidates, rejected_candidates = filter_authorized_oob_targets(
                candidate_targets,
                allowed_subnet=raw_subnet or None,
                excluded_ips=excluded_ips,
                roe_policy=roe_policy,
            )
            if rejected_candidates:
                log.info(
                    "Continuous OOB watchdog rejected %d out-of-scope/excluded target(s)",
                    len(rejected_candidates),
                )
            targets = [
                (str(item["ip"]), int(item["port"]), str(item["protocol"]))
                for item in authorized_candidates[:12]
            ]
            # Baseline-filter at t=0: distinguish confirmed-closed TCP ports
            # (ConnectionRefusedError / ECONNREFUSED) from timeouts/transient
            # errors so unmeasured targets are not silently excluded as closed.
            import errno
            import socket
            reachable_targets: list[tuple[str, int, str]] = []
            closed_targets: set[tuple[str, int, str]] = set()
            unverified_targets: set[tuple[str, int, str]] = set()
            for ip, port, proto in targets:
                if proto == "udp":
                    ok, _, _ = _default_udp_probe(ip, port, timeout_s=1.5)
                    if ok:
                        reachable_targets.append((ip, port, "udp"))
                    else:
                        unverified_targets.add((ip, port, "udp"))
                else:
                    try:
                        with socket.create_connection((ip, port), timeout=1.5):
                            reachable_targets.append((ip, port, "tcp"))
                    except ConnectionRefusedError:
                        closed_targets.add((ip, port, "tcp"))
                    except OSError as exc:
                        if getattr(exc, "errno", None) == errno.ECONNREFUSED:
                            closed_targets.add((ip, port, "tcp"))
                        else:
                            unverified_targets.add((ip, port, "tcp"))
            self._oob_baseline_closed = closed_targets
            self._oob_baseline_unverified = unverified_targets
            self._oob_continuous_planned_count = len(authorized_candidates)
            self._oob_continuous_monitored_count = len(reachable_targets)
            if reachable_targets:
                def _emit_hb(snap: dict) -> None:
                    if stream_callback is not None:
                        stream_callback({
                            "type": "oob_heartbeat",
                            "checked": snap.get("checked"),
                            "healthy": snap.get("healthy"),
                            "max_rtt_ms": snap.get("max_rtt_ms"),
                            "failed_targets": snap.get("failed_targets") or [],
                        })

                def _emit_trip(snap: dict) -> None:
                    if stream_callback is not None:
                        stream_callback({
                            "type": "oob_trip",
                            "message": f"Watchdog OOB déclenché : {snap.get('trip_reason') or 'dégradation cible'}",
                            "trip_reason": snap.get("trip_reason"),
                            "failed_targets": snap.get("failed_targets") or [],
                        })

                wd = ContinuousOOBWatchdog(
                    targets=reachable_targets,
                    stop_event=stop_event,
                    interval_s=15.0,
                    rtt_spike_ms=2000.0,
                    consecutive_failures_to_trip=2,
                    trip_on_rtt_spike=False,
                    on_heartbeat=_emit_hb if stream_callback is not None else None,
                    on_trip=_emit_trip if stream_callback is not None else None,
                )
                wd.start()
                self._oob_watchdog = wd
            else:
                log.warning("Continuous OOB watchdog: 0/%d baseline TCP endpoints reachable at t=0; skipping", len(targets))
        except Exception as exc:
            log.warning("Continuous OOB watchdog failed to start (non-fatal): %s", exc)

    def _update_run_meta(self, updates: dict) -> None:
        """Merge updates into run_meta.json for traceability (phase status, errors)."""
        path = self.run_dir / "run_meta.json"
        meta = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        meta.update(updates)
        path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def _check_prerequisites(
        self, config: runtime.AgentConfig, results: dict[str, str]
    ) -> bool:
        """Require an actual artifact, even when the producer was skipped."""
        for prereq_name in config.prerequisites:
            if self.rules_scenario_audit and config.phase == 3 and prereq_name == "recon":
                if not (self.run_context.graph.scenario_topology or {}).get("nodes"):
                    return False
                continue
            if self.experiment_scope and config.phase == 3 and prereq_name == "recon":
                if self.audit_inventory is None:
                    return False
                continue
            status = results.get(prereq_name)
            if not runtime.prerequisite_status_allows_artifact(status):
                return False
            prereq_config = runtime.AGENTS.get(prereq_name)
            if prereq_config is None:
                return False
            if not runtime.artifact_available(self.run_dir, prereq_config.deliverable_file):
                return False
        return True

    def _check_conditional(self, config: runtime.AgentConfig) -> bool:
        """Check conditional execution (e.g., vuln queue non-empty).

        Supports both 03_vuln_analysis.json (key: "vulnerabilities") and
        04_exploitation.json (key: "tests" with CONFIRMED entries).
        """
        if not config.conditional:
            return True
        path = self.run_dir / config.conditional
        if not path.exists():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            # 03_vuln_analysis.json style
            if "vulnerabilities" in data:
                if (self.experiment_scope or self.rules_scenario_audit) and config.phase == 4:
                    return isinstance(data["vulnerabilities"], list)
                return len(data["vulnerabilities"]) > 0
            # 04_exploitation.json style. Phase 5 is a reconciliation stage:
            # it must run after an executed Phase 4 even when every fresh probe
            # failed or errored. Otherwise the absence of a CONFIRMED verdict
            # hides the phase-5 evidence boundary and makes path metrics
            # unavailable instead of recording an explicit zero.
            if "tests" in data:
                tests = data.get("tests")
                if not isinstance(tests, list):
                    return False
                if config.phase == 5 and not self.execution_profile.routed_tools:
                    summary = data.get("summary") or {}
                    execution_state = str(summary.get("execution_state") or "").casefold()
                    return bool(tests) and execution_state in {
                        "executed", "executed_with_worker_errors", "stopped",
                    }
                confirmed = [t for t in tests if t.get("status") == "CONFIRMED"]
                return len(confirmed) > 0
            return False
        except (json.JSONDecodeError, KeyError):
            return False
