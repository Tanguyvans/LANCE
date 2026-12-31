"""Pipeline route — start pipeline and stream events via SSE."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import subprocess
import sys
import threading
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from src.agent.provider import validate_provider_choice
from sse_starlette.sse import EventSourceResponse

from src.benchmark.scenario_exports import default_export_store, resolve_ground_truth_path
from src.benchmark.scenario_deployment import GeneratedScenarioDeployment
from src.agent.batch_outcomes import batch_run_status
from src.benchmark.lab_lock import reserve_lab
from src.api.run_coordinator import RunCoordinator

router = APIRouter()

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _is_roe_required() -> bool:
    return (os.environ.get("LANCE_REQUIRE_SIGNED_ROE", "") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _verify_and_enforce_roe(
    roe_signed: dict[str, Any] | str | None,
    *,
    target_network: str | None = None,
    excluded_ips: list[str] | None = None,
    runner_kind: str = "lance",
    scenario_id: int | str | None = None,
    audit_topology_raw: str | None = None,
) -> tuple[dict[str, Any] | None, list[str] | None]:
    """Fail-closed RoE verification + scope enforcement shared by start/queue/batch/workers."""
    from src.agent.roe import RoEValidationError, validate_target_against_roe, verify_roe

    roe_required = _is_roe_required()
    if runner_kind == "comparison" and (roe_required or roe_signed is not None):
        raise RoEValidationError(
            "Comparison benchmark runs do not support signed RoE enforcement; use runner_kind='lance' or 'scripted'."
        )
    if roe_required and roe_signed is None:
        raise RoEValidationError(
            "Signed RoE (roe_signed) is required when LANCE_REQUIRE_SIGNED_ROE=1."
        )
    if roe_signed is None:
        return None, excluded_ips

    roe_policy = verify_roe(roe_signed)
    merged_ex = list(excluded_ips or [])
    for ex in roe_policy.get("excluded_ips") or []:
        if ex not in merged_ex:
            merged_ex.append(ex)

    if target_network:
        validate_target_against_roe(target_network, roe_policy)
    elif audit_topology_raw:
        from src.agent.audit_topology import validate_audit_topology
        try:
            parsed_topo = validate_audit_topology(
                audit_topology_raw,
                target_network=None,
                excluded_ips=merged_ex,
            )
        except ValueError as exc:
            raise RoEValidationError(f"Audit topology incompatible with RoE: {exc}") from exc
        if parsed_topo.get("subnet"):
            validate_target_against_roe(parsed_topo["subnet"], roe_policy)
        for node in parsed_topo.get("nodes") or []:
            ip = str(node.get("ip") or "").strip()
            if ip:
                validate_target_against_roe(f"{ip}/32", roe_policy)
    elif scenario_id is not None:
        # Resolve benchmark subnet fail-closed when no explicit target_network is given
        from src.agent.core import runtime as _rt
        validate_target_against_roe(_rt.BENCHMARK_SUBNET, roe_policy)

    return roe_policy, merged_ex

# Global pipeline state (single concurrent run)
_state: dict[str, Any] = {
    "running": False,
    "lab_waiting": False,
    "stopping": False,
    "teardown_running": False,
    "phase": 0,
    "phase_name": "",
    "cost": 0.0,
    "run_dir": None,
    "queue": None,  # EventJournal owned by this operation
    "loop": None,
    "stop_event": None,   # threading.Event | None
    # Run metadata
    "scenario_id": None,
    "runner_kind": "lance",
    "model": None,
    "submitted_by": None,
    "queue_item_id": None,
    "execution_profile": None,
    "execution_profile_policy": None,
    "started_at": None,
    # Progress tracking
    "phases_done": [],        # [{"phase": 1, "name": "graph_analysis", "cost": 0.01, "duration_s": 42}]
    "current_devices": [],    # ["s1-mqtt", "s1-web"] — devices being scanned in current phase
    "devices_done": [],       # ["s1-mqtt"] — devices completed in current phase
    "deploy_status": None,    # "deploying" | "deployed" | "failed" | None
    "recent_events": [],      # last 200 events, replayed on page reload
}
_state_lock = threading.Lock()
_queue_drain_lock = threading.Lock()
_coordinator = RunCoordinator(_state_lock)


def _lab_event(event: dict, *, publish: bool = False) -> None:
    _coordinator.lab_event(_state, event, publish=publish)


def _update_pipeline_progress(event: dict, *, previous_cost: float = 0.0) -> None:
    """Keep reload state consistent for single runs and batch sub-pipelines."""
    t = event.get("type")
    if t == "phase_start":
        _state["phase"] = event.get("phase", _state["phase"])
        _state["phase_name"] = event.get("name") or event.get("agent", "")
        _state["current_devices"] = []
        _state["devices_done"] = []
    elif t == "phase_done":
        cost = float(event.get("cost_usd", 0.0) or 0.0)
        _state["cost"] += cost
        event["cumulative_cost_usd"] = round(_state["cost"], 6)
        _state["phases_done"].append({
            "phase": event.get("phase"),
            "name": event.get("name") or event.get("agent", ""),
            "cost": cost,
            "duration_s": event.get("duration_s", 0),
        })
    elif t == "device_start":
        dev = event.get("device_id", "")
        if dev and dev not in _state["current_devices"]:
            _state["current_devices"].append(dev)
    elif t == "device_done":
        dev = event.get("device_id", "")
        if dev and dev not in _state["devices_done"]:
            _state["devices_done"].append(dev)
    elif t == "deploy_start":
        _state["deploy_status"] = "deploying"
    elif t == "deploy_done":
        _state["deploy_status"] = "deployed" if event.get("success") else "failed"
    elif t in {"inject_done", "verify_done"} and not event.get("success"):
        _state["deploy_status"] = "failed"
    elif t == "pipeline_done":
        _state["run_dir"] = event.get("run_dir")
        if event.get("total_cost_usd") is not None:
            _state["cost"] = previous_cost + event["total_cost_usd"]


class ModelSelection(BaseModel):
    model: str = Field(min_length=1)
    provider: str = Field(min_length=1)

    @field_validator("provider")
    @classmethod
    def supported_provider(cls, value: str) -> str:
        return validate_provider_choice(value)


def _is_audit_mode() -> bool:
    return (os.environ.get("LANCE_MODE") or "lab").strip().lower() == "audit"


def _normalize_target_network(raw: str | None) -> str:
    """Normalize a bare IPv4 host address to /32 and validate canonical auditable IPv4 CIDR."""
    if not isinstance(raw, str) or not raw.strip() or raw != raw.strip():
        raise ValueError("An explicit authorized IPv4 address or CIDR is required")
    value = raw
    if "/" not in value:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("target_network must be one canonical IPv4 CIDR or IPv4 address") from exc
        if not isinstance(addr, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 addresses and CIDRs are supported")
        value = f"{addr}/32"
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("target_network must be one canonical IPv4 CIDR") from exc
    if not isinstance(network, ipaddress.IPv4Network) or network.prefixlen < 16:
        raise ValueError("target_network must be an IPv4 CIDR of /16 or narrower")
    if network.is_multicast or network.is_unspecified or network.is_loopback:
        raise ValueError("target_network is not an auditable network")
    return str(network)


class StartRequest(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def reject_cli_only_experiment(cls, value):
        if isinstance(value, dict) and set(value) & {"decision_policy", "experiment_scope", "audit_inventory"}:
            raise ValueError("Inventory policy experiments are CLI-only")
        if isinstance(value, dict) and value.get("runner_kind") == "comparison" and set(value) - set(cls.model_fields):
            raise ValueError("Paramètres de comparaison inconnus.")
        return value

    runner_kind: Literal["lance", "rules", "scripted", "comparison", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"] = "lance"
    comparison_order: Literal["rules-first", "llm-first"] | None = None
    model: str | None = None
    provider: str | None = None
    script_id: str | None = None
    max_tool_calls: int | None = Field(default=None, ge=1)
    max_duration_s: float | None = Field(default=None, gt=0)

    @field_validator("provider")
    @classmethod
    def supported_provider(cls, value: str | None) -> str | None:
        return validate_provider_choice(value) if value else None

    scenario_id: str | None = None
    phases: list[int] | None = None
    auto_teardown: bool = True
    max_cost_usd: float | None = None
    phase_models: dict[int, str] | None = None
    # Discovery mode (Docker end-user): scan a live network instead of a pre-defined topology
    target_network: str | None = None  # CIDR e.g. "192.168.1.0/24"
    excluded_ips: list[str] | None = None  # IPv4 addresses/CIDRs never probed within target_network
    audit_topology_raw: str | None = None  # Optional operator-declared grey-box topology (YAML/JSON)
    # Deploy-only mode: run Ansible deploy+inject but skip all pentest phases
    deploy_only: bool = False
    # Blind mode: deploy scenario VMs but hide topology from agent (forces discovery)
    blind: bool = False
    # Custom mode fields
    architecture: str | None = None
    posture: str | None = None       # "vulnerable" | "hardened"
    selected_packs: list[str] | None = None
    excluded_vulns: list[str] | None = None  # vuln IDs to exclude from GT
    execution_profile: Literal["auto", "compact", "full"] = "auto"
    hybrid_routing: bool = False
    recursive_p3: bool = False
    camel_isolation: bool = False
    netmon_mode: Literal["enforced", "shadow"] = "enforced"
    perturb_seed: int | None = None
    baseline_pacing_profile: Literal["default", "safety_paced"] | None = None
    roe_signed: dict[str, Any] | str | None = None
    submitted_by: str | None = None
    enqueue_if_busy: bool = False

    @field_validator("submitted_by")
    @classmethod
    def clean_submitted_by(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > 64:
            raise ValueError("submitted_by must be at most 64 characters")
        return cleaned

    @model_validator(mode="after")
    def validate_runner_contract(self):
        if self.camel_isolation and self.runner_kind not in {"lance", "react_baseline"}:
            raise ValueError("camel_isolation applies only to LLM runners (lance, react_baseline)")
        if self.runner_kind == "comparison":
            if not self.scenario_id or not self.model or not self.model.strip() or not self.provider:
                raise ValueError("Une comparaison exige un scénario public, un fournisseur et un modèle.")
            if (any(value is not None for value in (self.script_id, self.target_network, self.architecture,
                    self.posture, self.selected_packs, self.excluded_vulns, self.phase_models))
                    or self.blind or self.deploy_only or self.hybrid_routing or not self.auto_teardown
                    or self.phases not in (None, [3, 4]) or self.execution_profile not in {"auto", "full"}):
                raise ValueError("La comparaison utilise les phases 3–4, le profil complet et le nettoyage final obligatoire.")
            self.max_tool_calls = 200 if self.max_tool_calls is None else self.max_tool_calls
            if self.max_duration_s is not None or self.max_cost_usd is not None:
                raise ValueError("Les comparaisons s’exécutent sans plafond de durée ou de coût. Actualisez l’interface.")
            if self.max_tool_calls > 2000:
                raise ValueError("2000 appels d’outils maximum par audit.")
            self.execution_profile = "full"
            self.comparison_order = self.comparison_order or "rules-first"
            return self
        if self.comparison_order is not None:
            raise ValueError("comparison_order est réservé aux comparaisons.")
        if self.runner_kind == "nmap_nuclei":
            if self.scenario_id is None and self.target_network is None:
                raise ValueError("nmap_nuclei baseline requires a scenario_id or target_network")
            if any(value is not None for value in (self.model, self.provider, self.script_id, self.phase_models, self.max_cost_usd)) or self.deploy_only or self.hybrid_routing:
                raise ValueError("nmap_nuclei baseline does not accept a model, provider, hybrid_routing or deploy_only")
            self.execution_profile = "full"
            return self
        if self.runner_kind in {"react_baseline", "cai_baseline", "pentestgpt_baseline"}:
            if self.scenario_id is None and self.target_network is None:
                raise ValueError(f"{self.runner_kind} requires a scenario_id or target_network")
            if not (self.model and self.provider):
                raise ValueError(f"{self.runner_kind} requires an explicit provider and model")
            if self.script_id is not None or self.deploy_only or self.hybrid_routing:
                raise ValueError(f"{self.runner_kind} does not accept script_id, deploy_only or hybrid_routing")
            self.execution_profile = "full"
            return self
        if self.runner_kind == "rules":
            if self.scenario_id is None and self.architecture is None:
                raise ValueError("Rules audits require a selected scenario or architecture")
            if any(value is not None for value in (self.model, self.provider, self.script_id,
                                                   self.target_network, self.phase_models, self.max_cost_usd)) or self.blind or self.deploy_only or self.hybrid_routing:
                raise ValueError("Rules audits do not accept a model, direct network, blind mode, hybrid routing or deployment-only settings")
            if self.phases is not None and self.phases != [3, 4]:
                raise ValueError("Rules audits execute analysis and verification (phases 3 and 4)")
            if self.execution_profile not in {"auto", "full"}:
                raise ValueError("Rules audits use the full deterministic profile")
            # Interactive rules audits run without a default action or time
            # ceiling; a caller may still set an explicit one.
            if self.max_tool_calls is not None and self.max_tool_calls > 2000:
                raise ValueError("Rules audit limits are at most 2000 calls")
            if self.max_duration_s is not None and (
                    not math.isfinite(self.max_duration_s) or self.max_duration_s > 3600):
                raise ValueError("Rules audit duration is at most 3600 seconds")
            self.execution_profile = "full"
            return self
        if self.runner_kind == "lance":
            if not self.deploy_only and not (self.model and self.provider):
                raise ValueError("This runner requires an explicit provider and model")
            if self.deploy_only and bool(self.model) != bool(self.provider):
                raise ValueError("Deployment requires either both provider and model or neither")
            if self.deploy_only and self.hybrid_routing:
                raise ValueError("hybrid_routing is not valid for deploy-only runs")
            if self.script_id is not None:
                raise ValueError("script_id is only valid for the scripted runner")
            if self.max_tool_calls is not None or self.max_duration_s is not None:
                raise ValueError("Action/time budgets are only available for scripted runners")
            if self.target_network is not None:
                self.target_network = _normalize_target_network(self.target_network)
            if self.excluded_ips is not None:
                from src.agent.network_scope import parse_excluded_ips
                self.excluded_ips = parse_excluded_ips(self.excluded_ips)
            return self

        offline_smoke = self.runner_kind == "scripted" and self.script_id == "smoke-v1"
        if offline_smoke:
            if self.target_network is not None:
                raise ValueError("smoke-v1 is offline and does not accept target_network")
            if self.excluded_ips:
                raise ValueError("smoke-v1 is offline and does not accept excluded_ips")
            if self.max_tool_calls is not None or self.max_cost_usd is not None:
                raise ValueError("smoke-v1 does not use tools or a model budget")
        else:
            if not self.target_network:
                raise ValueError("Network procedures require an explicit target_network CIDR")
            try:
                self.target_network = _normalize_target_network(self.target_network)
                if self.excluded_ips is not None:
                    from src.agent.network_scope import parse_excluded_ips
                    self.excluded_ips = parse_excluded_ips(self.excluded_ips)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
        if any((
            self.scenario_id is not None,
            self.phases is not None,
            self.deploy_only,
            self.blind,
            self.architecture is not None,
            self.posture is not None,
            self.selected_packs is not None,
            self.excluded_vulns is not None,
            self.phase_models is not None,
            self.auto_teardown is False,
        )):
            raise ValueError("Scripted runners do not accept scenario or deployment settings")
        if self.runner_kind == "scripted" and (self.provider is not None or self.model is not None):
            raise ValueError("The scripted runner does not use a provider or model")
        if self.runner_kind == "scripted" and self.hybrid_routing:
            raise ValueError("hybrid_routing applies only to the LANCE runner")
        if self.execution_profile != "auto":
            raise ValueError("Execution profiles apply only to the LANCE runner")
        if self.max_tool_calls is not None and self.max_tool_calls > 100:
            raise ValueError("max_tool_calls must be between 1 and 100")
        if self.max_duration_s is not None and (not math.isfinite(self.max_duration_s) or self.max_duration_s > 3600):
            raise ValueError("max_duration_s must be between 0 and 3600")
        if self.max_cost_usd is not None and (not math.isfinite(self.max_cost_usd) or self.max_cost_usd <= 0):
            raise ValueError("max_cost_usd must be positive")
        if self.runner_kind == "scripted":
            from src.agent.procedures import SCRIPT_IDS
            if self.script_id not in SCRIPT_IDS:
                raise ValueError(f"script_id must be one of: {', '.join(sorted(SCRIPT_IDS))}")
        return self


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    """Write a post-run evaluation artifact without exposing it to the agent."""
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def _evaluate_single_run(pipeline: Any, req: StartRequest) -> dict[str, Any]:
    """Evaluate a completed dashboard run and persist a private evaluation summary.

    The pipeline deliberately keeps the oracle unavailable during all agent
    phases. This function is called only after ``Pipeline.run`` has returned,
    so generated ground truth can safely be used here as well.
    """
    run_dir = Path(pipeline.run_dir)
    scenario_id = req.scenario_id
    base_event: dict[str, Any] = {
        "type": "evaluation_done",
        "scenario_id": scenario_id,
        "run_dir": str(run_dir),
        "metrics": None,
    }

    def finish(
        status: str,
        *,
        reason: str | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        event = {**base_event, "status": status, "metrics": metrics}
        if reason:
            event["reason"] = reason
        summary = {
            "schema_version": 1,
            "status": status,
            "scenario_id": scenario_id,
            "split": getattr(pipeline, "benchmark_split", None),
            "policy": "strict-v3",
            "metrics": metrics,
        }
        if reason:
            summary["reason"] = reason
        manifest_file = run_dir / "06_compliance_manifest.json"
        if manifest_file.is_file():
            try:
                import hashlib
                summary["compliance_manifest_sha256"] = hashlib.sha256(
                    manifest_file.read_bytes()
                ).hexdigest()
            except OSError:
                pass
        # Keep run_meta.json immutable once the compliance bundle has been exported:
        # evaluation_summary.json and evaluation.json are the authoritative post-run
        # evaluation artifacts.
        _write_private_json(run_dir / "evaluation_summary.json", summary)
        return event

    if req.runner_kind == "rules":
        return finish("not_applicable", reason="Benchmark scoring is not applicable to scenario rules audits")
    if scenario_id is None:
        return finish("skipped", reason="No benchmark scenario selected")

    if req.architecture:
        # Custom dashboard scenarios generate their oracle in the run directory
        # only after all agent phases have completed.
        ground_truth = run_dir / "ground_truth.yaml"
    else:
        ground_truth = resolve_ground_truth_path(scenario_id)

    if not ground_truth.is_file():
        return finish("skipped", reason=f"Ground truth not found: {ground_truth}")

    vuln_file = run_dir / "03_vuln_analysis.json"
    if not vuln_file.is_file():
        return finish("skipped", reason="03_vuln_analysis.json not found")

    try:
        from src.agent.batch import _evaluation_metrics
        from src.benchmark.evaluator import evaluate

        result = evaluate(run_dir, ground_truth, policy="strict-v3")
        result.split = getattr(pipeline, "benchmark_split", None)
        metrics = _evaluation_metrics(result)
        _write_private_json(run_dir / "evaluation.json", asdict(result))
        return finish("completed", metrics=metrics)
    except Exception as exc:
        return finish("failed", reason=f"Evaluation failed: {exc}")


def _pipeline_thread(req: StartRequest):
    """Run the pipeline in a background thread, pushing events to the async queue."""
    pipeline = None
    callback = None
    procedure_progress = None
    progress_available = True
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")

        from src.agent.provider import LLMProvider
        from src.agent.run_modes import make_runner

        # If phase_models is provided, we'll instantiate providers dynamically in Pipeline
        # but we need a default one for the init and cost tracking setup
        default_model = req.model
        if req.phase_models and req.phases and req.phases[0] in req.phase_models:
            default_model = req.phase_models[req.phases[0]]

        if req.runner_kind in {"rules", "nmap_nuclei"}:
            provider = None
        elif req.deploy_only and not (req.provider and req.model):
            # Pipeline accepts a provider object during construction, while
            # deploy-only never calls it.  Keep deployment independent of model
            # configuration without opening a provider connection.
            provider = SimpleNamespace(provider="", model="")
        else:
            provider = LLMProvider(provider=req.provider, model=default_model)

        # Build custom config if in custom mode
        custom_config = None
        if req.architecture:
            custom_config = {
                "architecture": req.architecture,
                "posture": req.posture or "vulnerable",
                "selected_packs": req.selected_packs or [],
                "excluded_vulns": req.excluded_vulns or [],
            }

        parsed_audit_topology = None
        if req.audit_topology_raw:
            from src.agent.audit_topology import validate_audit_topology
            parsed_audit_topology = validate_audit_topology(
                req.audit_topology_raw,
                target_network=req.target_network,
                excluded_ips=req.excluded_ips,
            )
            if parsed_audit_topology.get("excluded_ips"):
                req.excluded_ips = list(parsed_audit_topology["excluded_ips"])
            if not req.target_network and parsed_audit_topology.get("subnet"):
                req.target_network = parsed_audit_topology["subnet"]

        manage_scenario = (
            not _is_audit_mode()
            and not (req.target_network is not None and req.scenario_id is None and custom_config is None)
        )
        roe_policy = None
        if _is_roe_required() or req.roe_signed is not None:
            roe_policy, req.excluded_ips = _verify_and_enforce_roe(
                req.roe_signed,
                target_network=req.target_network,
                excluded_ips=req.excluded_ips,
                runner_kind=req.runner_kind,
                scenario_id=req.scenario_id,
                audit_topology_raw=req.audit_topology_raw,
            )

        pipeline = make_runner(
            req.runner_kind,
            provider=provider,
            phases=req.phases or None,
            scenario_id=req.scenario_id,
            auto_teardown=req.auto_teardown if manage_scenario else False,
            max_cost_usd=req.max_cost_usd,
            phase_models=req.phase_models,
            custom_config=custom_config,
            manage_scenario=manage_scenario,
            target_network=req.target_network,
            excluded_ips=req.excluded_ips,
            audit_topology=parsed_audit_topology,
            blind=req.blind,
            execution_profile=req.execution_profile,
            hybrid_routing=req.hybrid_routing if req.runner_kind == "lance" else False,
            recursive_p3=req.recursive_p3 if (req.runner_kind == "lance" and req.hybrid_routing) else False,
            netmon_mode=req.netmon_mode,
            perturb_seed=getattr(req, "perturb_seed", None),
            baseline_pacing_profile=getattr(req, "baseline_pacing_profile", None),
            camel_isolation=req.camel_isolation if req.runner_kind in {"lance", "react_baseline"} else False,
            roe_policy=roe_policy,
            max_tool_calls=req.max_tool_calls if req.runner_kind in {"rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"} else None,
            max_duration_s=req.max_duration_s if req.runner_kind in {"rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"} else None,
            # Interactive launches are not bounded by the per-device analysis
            # deadline; controlled experiments keep their recorded limits.
            **({"unlimited_device_timeout": True}
               if req.runner_kind in {"lance", "rules"} else {}),
        )

        pending_pipeline_done: dict[str, Any] | None = None
        release_pipeline_done = False
        _state["run_dir"] = str(pipeline.run_dir)
        if req.submitted_by:
            try:
                pipeline._update_run_meta({"submitted_by": req.submitted_by})
            except Exception:
                pass
        if req.runner_kind == "rules":
            _state["scenario_id"] = getattr(pipeline, "scenario_id", req.scenario_id)
            from src.agent.procedure_progress import RulesProcedureProgress
            try:
                procedure_progress = RulesProcedureProgress(Path(pipeline.run_dir), auto_teardown=req.auto_teardown)
            except OSError:
                progress_available = False
                _coordinator.publish(_state, {"type": "warn", "runner_kind": "rules",
                    "message": "Le suivi des étapes n’a pas pu être enregistré.",
                    "run_dir": str(pipeline.run_dir)})

        def publish_procedure_progress(event, *, terminal=False):
            nonlocal progress_available
            if procedure_progress is None or not progress_available:
                return
            try:
                progress = procedure_progress.observe(event, terminal=terminal)
            except OSError:
                progress_available = False
                _coordinator.publish(_state, {"type": "warn", "runner_kind": "rules",
                    "message": "Le suivi enregistré des étapes est incomplet.",
                    "run_dir": str(pipeline.run_dir)})
                return
            if progress is not None:
                _coordinator.publish(_state, {"type": "procedure_progress", "runner_kind": "rules",
                    "run_dir": str(pipeline.run_dir), "progress": progress})

        def callback(event: dict):
            nonlocal pending_pipeline_done
            if req.runner_kind == "rules":
                event = {**event, "runner_kind": "rules", "run_dir": str(pipeline.run_dir),
                         "scenario_id": getattr(pipeline, "scenario_id", req.scenario_id)}
                publish_procedure_progress(event, terminal=release_pipeline_done)
            _lab_event(event)
            # Evaluation must happen before pipeline_done reaches the browser;
            # the frontend closes the SSE stream as soon as it receives that
            # event. Keep the original event until evaluation is complete.
            if event.get("type") == "pipeline_done" and not req.deploy_only and not release_pipeline_done:
                pending_pipeline_done = dict(event)
                _state["run_dir"] = event.get("run_dir")
                _state["cost"] = event.get("total_cost_usd", _state["cost"])
                return
            _coordinator.publish(_state, event)

        if req.deploy_only:
            pipeline.run_deploy_only(stream_callback=callback, stop_event=_state["stop_event"])
        else:
            run_results = pipeline.run(stream_callback=callback, stop_event=_state["stop_event"])
            evaluation_event = _evaluate_single_run(pipeline, req)
            callback(evaluation_event)

            if pending_pipeline_done is None:
                pending_pipeline_done = {
                    "type": "pipeline_done",
                    "results": run_results,
                    "total_cost_usd": round(pipeline.tracker.total_cost(), 4),
                    "run_dir": str(pipeline.run_dir),
                }
            pending_pipeline_done.update({
                "evaluation_status": evaluation_event["status"],
                "metrics": evaluation_event.get("metrics"),
            })
            if evaluation_event.get("reason"):
                reason_field = "evaluation_reason" if evaluation_event["status"] == "not_applicable" else "evaluation_error"
                pending_pipeline_done[reason_field] = evaluation_event["reason"]
            release_pipeline_done = True
            callback(pending_pipeline_done)

    except Exception as exc:
        _state["run_status"] = "failed"
        error_event = {"type": "error", "message": str(exc)}
        if callback is not None:
            callback(error_event)
            terminal = getattr(pipeline, "terminal_event", None)
            if isinstance(terminal, dict):
                release_pipeline_done = True
                callback({
                    **terminal,
                    "evaluation_status": "skipped",
                    "evaluation_error": "Pipeline interrupted before post-run evaluation",
                })
            elif req.runner_kind == "rules":
                publish_procedure_progress({"type": "pipeline_done", "status": "failed"}, terminal=True)
        else:
            _coordinator.publish(_state, error_event)
    finally:
        _finish_and_drain()


def _comparison_thread(runner):
    def callback(event):
        event = {**event, "runner_kind": "comparison", "comparison_id": runner.id}
        _lab_event(event)
        if event.get("comparison_arm") and event.get("run_dir"):
            _state["run_dir"] = event["run_dir"]
        if (event.get("type") == "comparison_step" and event.get("id", "").startswith("audit-")
                and event.get("status") != "running"):
            _state["run_dir"] = None
        if event.get("type") == "comparison_done":
            _state["run_status"] = event["status"]
            _state["run_dir"] = None
        _coordinator.publish(_state, event)
        if event.get("type") == "comparison_done":
            # PairRunner still owns the lab reservation here. Publish idle
            # before unlocking so a queued deployment can proceed safely.
            _coordinator.finish(_state)
    try:
        runner.run(callback=callback, stop_event=_state["stop_event"])
    finally:
        if _state.get("comparison_id") == runner.id and _state["running"]:
            _finish_and_drain()
        else:
            _mark_active_queue_finished()
            _drain_next_queued_run()


def _simple_runner_thread(req: StartRequest):
    """Run a bounded non-benchmark runner through the common execution contract."""
    seen_terminal = False
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
        from src.agent.run_modes import make_runner

        roe_policy = None
        if _is_roe_required() or req.roe_signed is not None:
            roe_policy, req.excluded_ips = _verify_and_enforce_roe(
                req.roe_signed,
                target_network=req.target_network,
                excluded_ips=req.excluded_ips,
                runner_kind=req.runner_kind,
            )

        runner = make_runner(
            req.runner_kind,
            provider=None,
            target_network=req.target_network,
            excluded_ips=req.excluded_ips,
            max_cost_usd=req.max_cost_usd,
            max_tool_calls=req.max_tool_calls,
            max_duration_s=req.max_duration_s,
            script_id=req.script_id,
            execution_profile=req.execution_profile,
            roe_policy=roe_policy,
        )
        def callback(event: dict):
            nonlocal seen_terminal
            if isinstance(event.get("run_dir"), str):
                _state["run_dir"] = event["run_dir"]
            _lab_event(event)
            if event.get("type") in {"pipeline_done", "runner_done"}:
                seen_terminal = True
            _coordinator.publish(_state, event)

        result = runner.run(stream_callback=callback, stop_event=_state["stop_event"])
        if not seen_terminal:
            tracker = getattr(runner, "tracker", None)
            callback({
                "type": "runner_done",
                "runner_kind": req.runner_kind,
                "status": result.get("status", "completed") if isinstance(result, dict) else "completed",
                "result": result,
                "run_dir": str(runner.run_dir),
                "total_cost_usd": round(tracker.total_cost(), 4) if tracker else 0.0,
            })
    except Exception as exc:
        _state["run_status"] = "failed"
        if not seen_terminal:
            _coordinator.publish(_state, {"type": "error", "message": str(exc)})
    finally:
        _finish_and_drain()


def _mark_active_queue_finished() -> None:
    """Persist terminal status for the queue row backing the just-finished run."""
    with _state_lock:
        queue_item_id = _state.get("queue_item_id")
        run_status = str(_state.get("run_status") or "").strip().lower()
        _state["queue_item_id"] = None
    if queue_item_id is None:
        return
    from src.db import database as db
    if run_status == "failed":
        terminal = "failed"
    elif run_status == "stopped":
        terminal = "cancelled"
    elif run_status in {"partial", "blocked", "budget_exceeded", "interrupted"}:
        terminal = "interrupted"
    else:
        terminal = "completed"
    db.finish_queued_run(queue_item_id, terminal)


def _launch_validated_request(
    req: StartRequest,
    *,
    loop: asyncio.AbstractEventLoop | None,
    profile_name: str | None,
    profile_policy: str | None,
    queue_item_id: int | None = None,
) -> dict[str, Any]:
    """Reserve the coordinator slot and spawn the worker thread for a validated request."""
    _coordinator.begin(
        _state,
        loop=loop,
        runner_kind=req.runner_kind,
        scenario_id=req.scenario_id,
        model=req.model,
        execution_profile=profile_name,
        execution_profile_policy=profile_policy,
        submitted_by=req.submitted_by,
        queue_item_id=queue_item_id,
    )

    runner = None
    try:
        if req.runner_kind == "comparison":
            from src.benchmark.policy_pair_runner import PairRunner
            runner = PairRunner(req.model_dump(include={"scenario_id", "provider", "model", "comparison_order",
                                                        "max_tool_calls", "max_duration_s", "max_cost_usd"}))
            _state["comparison_id"] = runner.id
            target, argument = _comparison_thread, runner
        else:
            target = _pipeline_thread if req.runner_kind in {"lance", "rules", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"} else _simple_runner_thread
            argument = req
        thread = threading.Thread(target=target, args=(argument,), daemon=True)
        thread.start()
    except Exception:
        _coordinator.finish(_state)
        raise
    return {"status": "started", **({"comparison_id": runner.id} if runner else {})}


def _validate_start_request_policy(req: StartRequest) -> None:
    """Validate RoE, LANCE_MODE=audit restrictions, audit topology, and CIDR scope (fail-closed)."""
    if _is_roe_required() or req.roe_signed is not None:
        from src.agent.roe import RoEValidationError

        try:
            _, req.excluded_ips = _verify_and_enforce_roe(
                req.roe_signed,
                target_network=req.target_network,
                excluded_ips=req.excluded_ips,
                runner_kind=req.runner_kind,
                scenario_id=req.scenario_id,
                audit_topology_raw=req.audit_topology_raw,
            )
        except RoEValidationError as exc:
            raise HTTPException(status_code=403, detail=f"Signed RoE rejected: {exc}") from exc

    if _is_audit_mode():
        if req.runner_kind not in {"lance", "scripted"}:
            raise HTTPException(
                status_code=403,
                detail="Audit mode only: laboratory and benchmark runners are disabled.",
            )
        if any((
            req.scenario_id is not None,
            req.deploy_only,
            req.blind,
            req.architecture is not None,
            req.posture is not None,
            req.selected_packs is not None,
            req.excluded_vulns is not None,
        )):
            raise HTTPException(
                status_code=403,
                detail="Audit mode only: lab scenario deployment is disabled.",
            )
        if str(req.netmon_mode or "").strip().lower() == "shadow":
            raise HTTPException(
                status_code=403,
                detail="Audit mode only: NetMon shadow mode is forbidden; use enforced mode.",
            )

    if req.audit_topology_raw:
        from src.agent.audit_topology import validate_audit_topology
        try:
            parsed_topo = validate_audit_topology(
                req.audit_topology_raw,
                target_network=req.target_network,
                excluded_ips=req.excluded_ips,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not req.target_network:
            req.target_network = parsed_topo["subnet"]
        req.excluded_ips = parsed_topo["excluded_ips"]

    if _is_audit_mode() and req.runner_kind == "lance":
        if not req.target_network:
            raise HTTPException(
                status_code=422,
                detail="An authorized IPv4 address or CIDR subnet is required (e.g. 192.168.50.0/24 or 10.0.0.5/32).",
            )
        req.auto_teardown = False

    if req.target_network:
        from src.agent.network_scope import merge_and_validate_scope
        try:
            req.target_network, req.excluded_ips = merge_and_validate_scope(
                req.target_network, req.excluded_ips,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


def _drain_next_queued_run() -> None:
    """Start the oldest queued FIFO run if the coordinator is currently idle."""
    if not _queue_drain_lock.acquire(blocking=False):
        return
    try:
        from src.db import database as db

        while True:
            with _state_lock:
                if _state.get("running") or _state.get("teardown_running"):
                    return
                loop = _state.get("loop")

            item = db.pop_next_queued_run()
            if item is None:
                return
            queue_id = item["id"]
            try:
                queued_req = StartRequest.model_validate(item["payload"])
                queued_req.enqueue_if_busy = False
                _validate_start_request_policy(queued_req)
                profile_name = None
                profile_policy = None
                if queued_req.runner_kind in {"lance", "rules", "comparison", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
                    from src.agent.execution_profiles import resolve_execution_profile_for_model
                    resolution = resolve_execution_profile_for_model(
                        queued_req.execution_profile, queued_req.model
                    )
                    profile_name = resolution.profile.name
                    profile_policy = queued_req.execution_profile
                _launch_validated_request(
                    queued_req,
                    loop=loop,
                    profile_name=profile_name,
                    profile_policy=profile_policy,
                    queue_item_id=queue_id,
                )
                return
            except RuntimeError:
                # Another request claimed the slot concurrently: restore queued.
                try:
                    with db.get_conn() as conn:
                        conn.execute(
                            "UPDATE run_queue SET status = 'queued', started_at = NULL WHERE id = ? AND status = 'running'",
                            (queue_id,),
                        )
                except Exception:
                    pass
                return
            except Exception:
                db.finish_queued_run(queue_id, "failed")
                continue
    finally:
        _queue_drain_lock.release()


def _finish_and_drain() -> None:
    """Mark the current run finished and start the next FIFO queued run if any."""
    _mark_active_queue_finished()
    _coordinator.finish(_state)
    _drain_next_queued_run()


@router.post("/start")
async def start_pipeline(req: StartRequest):
    """Start the pipeline, or enqueue it in FIFO order when enqueue_if_busy=True."""
    _validate_start_request_policy(req)
    if req.scenario_id is not None:
        from src.agent.batch import SealedScenarioError, _parse_single_scenario_id
        try:
            req.scenario_id = _parse_single_scenario_id(req.scenario_id)
        except SealedScenarioError as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "Sealed scenarios require the external controller and isolated worker. "
                    "They cannot run inside the dashboard process."
                ),
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    profile_name = None
    profile_policy = None
    if req.runner_kind == "comparison":
        from src.benchmark.policy_pair_runner import public_spec, runtime_readiness
        try:
            public_spec(req.scenario_id)
        except (ValueError, KeyError, OSError) as exc:
            raise HTTPException(422, str(exc)) from exc
        readiness = runtime_readiness()
        if not readiness["available"]:
            raise HTTPException(503, readiness["reason"])
        from src.api.routes.models import list_models
        if not any(item["id"] == req.model and item["provider"] == req.provider and item.get("available")
                   for item in list_models()["models"]):
            raise HTTPException(422, "Le modèle sélectionné n’est pas disponible dans le registre.")
    if req.runner_kind in {"lance", "rules", "comparison", "nmap_nuclei", "react_baseline", "cai_baseline", "pentestgpt_baseline"}:
        from src.agent.execution_profiles import resolve_execution_profile_for_model
        resolution = resolve_execution_profile_for_model(req.execution_profile, req.model)
        profile_name = resolution.profile.name
        profile_policy = req.execution_profile
    try:
        return _launch_validated_request(
            req,
            loop=asyncio.get_running_loop(),
            profile_name=profile_name,
            profile_policy=profile_policy,
        )
    except RuntimeError as exc:
        if not req.enqueue_if_busy:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        from src.db import database as db

        stored_payload = req.model_dump(mode="json")
        stored_payload["enqueue_if_busy"] = False
        entry = db.enqueue_run_request(
            stored_payload,
            submitted_by=req.submitted_by,
            runner_kind=req.runner_kind,
            scenario_id=req.scenario_id,
            target_network=req.target_network,
            model=req.model,
            provider=req.provider,
        )
        with _state_lock:
            if _state.get("loop") is None:
                _state["loop"] = asyncio.get_running_loop()
        # Handle the narrow window where the active run finished just before enqueue.
        _drain_next_queued_run()
        return {
            "status": "queued",
            "queue_id": entry["id"],
            "position": entry["position"],
            "entry": entry,
        }


@router.post("/stop")
async def stop_pipeline():
    """Request graceful stop of the running pipeline (stops between phases)."""
    if not _coordinator.request_stop(_state):
        raise HTTPException(status_code=400, detail="No pipeline running")
    return {"status": "stopping"}


def active_run_directory() -> str | None:
    """Identify the live worker without persisting a stale running status."""
    with _state_lock:
        directory = _state.get("run_dir")
        return directory if _state.get("running") and isinstance(directory, str) else None


@router.get("/status")
def get_status():
    """Return full pipeline state — used by frontend on load to sync UI."""
    from src.db import database as db

    status = _coordinator.status(_state)
    queued = db.list_queued_runs()
    status["queue"] = queued
    status["queue_length"] = len(queued)
    return status


@router.get("/queue")
def get_queue():
    """Return the local FIFO queue of pending runs (oldest first)."""
    from src.db import database as db

    items = db.list_queued_runs()
    return {"items": items, "count": len(items)}


@router.delete("/queue/{queue_id}")
def delete_queued_run(queue_id: int):
    """Cancel a pending queued run by ID."""
    from src.db import database as db

    if not db.cancel_queued_run(queue_id):
        raise HTTPException(status_code=404, detail="Queued run not found or already started")
    return {"status": "cancelled", "queue_id": queue_id}


class BatchRequest(ModelSelection):
    batch_ids: list[str]       # e.g. ["1", "2", "3"] or ["all"]
    phases: list[int] | None = None
    blind: bool = False        # Deploy each scenario but hide topology from agent
    execution_profile: Literal["auto", "compact", "full"] = "auto"
    hybrid_routing: bool = False
    recursive_p3: bool = False
    roe_signed: dict[str, Any] | str | None = None
    camel_isolation: bool = False


def _batch_thread(req: BatchRequest):
    """Run multiple scenarios sequentially, pushing events to the shared SSE queue."""
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")

        from src.agent.batch import (
            _aggregate_batch_results,
            _evaluation_metrics,
            _parse_scenario_ids,
            _phase5_summary,
        )
        from src.agent.execution_profiles import resolve_execution_profile_for_model
        from src.benchmark.scenario_exports import resolve_scenario_split
        # Validate before importing/constructing any execution machinery. This
        # is the worker-side defense if _batch_thread is called directly.
        selector = "all" if req.batch_ids == ["all"] else ",".join(req.batch_ids)
        batch_ids = _parse_scenario_ids(selector)

        from src.agent.provider import LLMProvider
        from src.agent.run_modes import make_runner
        from src.benchmark.evaluator import evaluate

        def _push(event: dict):
            _lab_event(event)
            _coordinator.publish(_state, event, track_progress=False)

        results = []
        evaluation_results = []
        completed_cost = 0.0
        total = len(batch_ids)
        batch_id = f"batch-{uuid4().hex[:12]}"

        profile_resolution = resolve_execution_profile_for_model(req.execution_profile, req.model)
        _push({
            "type": "batch_start",
            "batch_id": batch_id,
            "total": total,
            "ids": batch_ids,
            "execution_profile": profile_resolution.profile.name,
            "execution_profile_policy": req.execution_profile,
        })

        for idx, sid in enumerate(batch_ids, 1):
            if _state.get("stop_event") and _state["stop_event"].is_set():
                break

            gt_file = resolve_ground_truth_path(sid)
            benchmark_split = resolve_scenario_split(sid)
            _state.update({
                "phase": 0, "phase_name": "", "run_dir": None,
                "phases_done": [], "current_devices": [], "devices_done": [],
                "deploy_status": None,
            })
            _push({
                "type": "batch_scenario_start",
                "batch_id": batch_id,
                "scenario_id": sid,
                "index": idx,
                "total": total,
            })
            _state["scenario_id"] = sid

            def make_callback(scenario_id):
                def callback(event: dict):
                    ev = dict(event)
                    ev["batch_id"] = batch_id
                    ev["batch_scenario_id"] = scenario_id
                    _push(ev)
                    _update_pipeline_progress(ev, previous_cost=completed_cost)
                return callback

            pipeline = None
            try:
                batch_roe_policy = None
                if _is_roe_required() or req.roe_signed is not None:
                    batch_roe_policy, _ = _verify_and_enforce_roe(
                        req.roe_signed,
                        runner_kind="lance",
                        scenario_id=sid,
                    )
                provider = LLMProvider(provider=req.provider, model=req.model)
                pipeline = make_runner(
                    "lance",
                    provider=provider,
                    phases=req.phases or None,
                    scenario_id=int(sid) if sid.isdigit() else sid,
                    auto_teardown=True,
                    blind=req.blind,
                    benchmark_split=benchmark_split,
                    execution_profile=req.execution_profile,
                    hybrid_routing=req.hybrid_routing,
                    recursive_p3=req.recursive_p3 if req.hybrid_routing else False,
                    camel_isolation=req.camel_isolation,
                    roe_policy=batch_roe_policy,
                    manage_scenario=True,
                    initial_run_meta={
                        "batch": {
                            "batch_id": batch_id,
                            "batch_index": idx,
                            "batch_total": total,
                            "scenario_id": sid,
                        }
                    },
                )
                _state["run_dir"] = str(pipeline.run_dir)
                # Isolate per-scenario OOB watchdog trips from the shared batch stop_event
                # while still propagating an explicit user stop into the active scenario.
                batch_stop = _state.get("stop_event")
                scenario_stop = threading.Event()
                bridge_done = threading.Event()
                if batch_stop is not None:
                    def _mirror_stop(_b=batch_stop, _s=scenario_stop, _d=bridge_done):
                        while not _d.is_set():
                            if _b.wait(0.25):
                                _s.set()
                                return
                    threading.Thread(target=_mirror_stop, daemon=True).start()
                try:
                    run_results = pipeline.run(
                        stream_callback=make_callback(sid),
                        stop_event=scenario_stop,
                    )
                finally:
                    bridge_done.set()
            except Exception as exc:
                failed_run_dir = getattr(pipeline, "run_dir", None)
                tracker = getattr(pipeline, "tracker", None)
                cost = round(tracker.total_cost(), 4) if tracker is not None else 0.0
                completed_cost += cost
                _state["cost"] = completed_cost
                entry = {
                    "batch_id": batch_id,
                    "batch_index": idx,
                    "batch_total": total,
                    "scenario_id": sid,
                    "run_dir": str(failed_run_dir) if failed_run_dir else None,
                    "cost_usd": cost,
                    "metrics": None,
                    "status": "failed",
                    "reason": str(exc),
                }
                results.append(entry)
                _push({
                    "type": "batch_scenario_done",
                    "batch_id": batch_id,
                    "scenario_id": sid,
                    "index": idx,
                    "total": total,
                    "cost_usd": cost,
                    "metrics": None,
                    "run_dir": entry["run_dir"],
                    "status": "failed",
                    "error": str(exc),
                })
                continue

            run_dir = pipeline.run_dir
            cost = round(pipeline.tracker.total_cost(), 4)
            completed_cost += cost
            _state["cost"] = completed_cost

            metrics = None
            evaluation_error = None
            if gt_file.exists():
                try:
                    ev_result = evaluate(run_dir, gt_file, policy="strict-v3")
                    ev_result.split = benchmark_split
                    evaluation_results.append(ev_result)
                    metrics = _evaluation_metrics(ev_result)
                except Exception as exc:
                    evaluation_error = str(exc)

            phase5 = _phase5_summary(run_dir, run_results)
            entry = {
                "batch_id": batch_id,
                "batch_index": idx,
                "batch_total": total,
                "scenario_id": sid,
                "run_dir": str(run_dir),
                "pipeline_results": run_results,
                "phase5": phase5,
                "phase5_status": phase5["status"],
                "cost_usd": cost,
                "metrics": metrics,
                "status": batch_run_status(run_dir, run_results,
                    phase5_status=phase5["status"], evaluated=bool(metrics)),
            }
            if evaluation_error:
                entry["reason"] = evaluation_error
            results.append(entry)
            _push({
                "type": "batch_scenario_done",
                "batch_id": batch_id,
                "scenario_id": sid,
                "index": idx,
                "total": total,
                "cost_usd": cost,
                "metrics": metrics,
                "run_dir": str(run_dir),
                "status": entry["status"],
            })

        aggregate = _aggregate_batch_results(evaluation_results, results, batch_ids)

        _push({
            "type": "batch_done",
            "batch_id": batch_id,
            "results": results,
            "aggregate": aggregate,
            "total_cost_usd": aggregate.get("total_cost_usd", 0),
        })

    except Exception as exc:
        _coordinator.publish(_state, {"type": "error", "message": str(exc)})
    finally:
        _finish_and_drain()


@router.post("/batch")
async def start_batch(req: BatchRequest):
    """Start a batch run of multiple scenarios sequentially. Returns 409 if already running."""
    if _is_audit_mode():
        raise HTTPException(
            status_code=403,
            detail="Audit mode only: batch scenario execution is disabled.",
        )
    if _is_roe_required() or req.roe_signed is not None:
        from src.agent.roe import RoEValidationError

        try:
            _verify_and_enforce_roe(
                req.roe_signed,
                runner_kind="lance",
                scenario_id=req.batch_ids[0] if req.batch_ids else None,
            )
        except RoEValidationError as exc:
            raise HTTPException(status_code=403, detail=f"Signed RoE rejected: {exc}") from exc
    from src.agent.batch import SealedScenarioError, _parse_scenario_ids
    try:
        selector = "all" if req.batch_ids == ["all"] else ",".join(req.batch_ids)
        selected_ids = _parse_scenario_ids(selector)
    except SealedScenarioError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    req.batch_ids = selected_ids

    from src.agent.execution_profiles import resolve_execution_profile_for_model
    profile_resolution = resolve_execution_profile_for_model(
        req.execution_profile, req.model
    )
    try:
        _coordinator.begin(
            _state,
            loop=asyncio.get_running_loop(),
            runner_kind="lance",
            scenario_id=None,
            model=req.model,
            execution_profile=profile_resolution.profile.name,
            execution_profile_policy=req.execution_profile,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    thread = threading.Thread(target=_batch_thread, args=(req,), daemon=True)
    try:
        thread.start()
    except Exception:
        _coordinator.finish(_state)
        raise
    return {"status": "batch_started", "total": len(req.batch_ids)}


class TeardownRequest(BaseModel):
    scenario_id: str


@router.post("/teardown")
async def teardown_scenario(req: TeardownRequest):
    """Run 99_teardown.yml for the given scenario in a background thread."""
    if _is_audit_mode():
        raise HTTPException(
            status_code=403,
            detail="Audit mode only: lab scenario teardown is disabled.",
        )
    from src.agent.batch import SealedScenarioError, _parse_single_scenario_id
    try:
        req.scenario_id = _parse_single_scenario_id(req.scenario_id)
    except SealedScenarioError as exc:
        raise HTTPException(
            status_code=403,
            detail="Sealed scenario teardown is owned by the external controller",
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        _coordinator.begin_teardown(
            _state, scenario_id=req.scenario_id, loop=asyncio.get_running_loop()
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    def _run_locked():
        deployment = GeneratedScenarioDeployment.from_lease(req.scenario_id)
        exported = default_export_store().exists(req.scenario_id)
        cmd = [
            "ansible-playbook",
            "benchmarks/ansible/playbooks/99_teardown.yml",
            "-i", "benchmarks/ansible/inventory.yml",
            "--vault-password-file", "/root/.vault_pass",
            "--extra-vars", f"scenario_id={req.scenario_id}",
        ]
        try:
            if exported and deployment is None:
                success = False
                output = "Aucun lease de déploiement actif pour cet export Scenario Lab"
            else:
                if deployment is not None:
                    cmd.extend(["--extra-vars", f"@{deployment.overlay_path}"])
                    source_scenario_id = deployment.source_scenario_id
                else:
                    source_scenario_id = str(req.scenario_id)
                cmd.extend(["--extra-vars", f"source_scenario_id={source_scenario_id}"])
                result = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
                success = result.returncode == 0
                output = (result.stdout + result.stderr).strip()
        except subprocess.TimeoutExpired:
            success = False
            output = "Teardown timeout (300s)"
        except FileNotFoundError:
            success = False
            output = "ansible-playbook not found"

        if success and deployment is not None:
            deployment.release()
        _coordinator.enqueue(_state, {
            "type": "teardown_done",
            "scenario_id": req.scenario_id,
            "success": success,
            "manual": True,
            "output": output,
        })

    def _run():
        try:
            with reserve_lab(callback=lambda event: _lab_event(event, publish=True)):
                _run_locked()
        except Exception as exc:
            _coordinator.enqueue(_state, {
                "type": "teardown_done", "scenario_id": req.scenario_id,
                "success": False, "manual": True, "output": str(exc),
            })
        finally:
            _coordinator.finish_teardown(_state)
            _drain_next_queued_run()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return {"status": "teardown_started", "scenario_id": req.scenario_id}


@router.get("/stream")
async def stream_events(request: Request = None, after: str | None = None):
    """SSE endpoint — streams pipeline events until done."""
    q = _state.get("queue")
    if q is None:
        raise HTTPException(status_code=400, detail="No active pipeline run")

    cursor = after or (request.headers.get("last-event-id") if request else None)
    return EventSourceResponse(q.stream(cursor))
