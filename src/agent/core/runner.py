"""Model/tool execution, deliverable transactions and event forwarding."""
from __future__ import annotations
from src.agent.core.graph_context import graph_bound
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from uuid import uuid4
import json
import logging
from src.agent.phases.intrusion.compact import COMPACT_INTRUSION_COMPLETION_TOOL
from src.agent.core import runtime
from src.agent.core.provider_diagnostics import (
    append_event,
    sanitize_event,
    warn_diagnostic_failure,
)
from src.agent.artifacts import (
    is_private_agent_artifact,
    is_private_agent_artifact_path,
    resolve_run_artifact,
)
from src.agent.tools.deliverable import bind_deliverable_tool


log = logging.getLogger(__name__)


class AgentRunner:
    """Phase operations using the shared run state; no independent lifecycle."""

    def _validator(self, name: str) -> Callable[[str], tuple[bool, str]]:
        """Capture this run's directory; validators never consult mutable globals."""
        validator = runtime.VALIDATORS.get(name, runtime.VALIDATORS["default"])
        root = self.run_dir.resolve()

        def validate(filename: str) -> tuple[bool, str]:
            return validator(filename, output_dir=root)

        return validate

    def _model_stream_callback(
        self,
        downstream: Callable[[dict], None] | None,
        *,
        phase: int | str,
        agent: str,
    ) -> Callable[[dict], None]:
        """Archive complete model text chunks while forwarding live events."""
        def callback(event: dict) -> None:
            if isinstance(event, dict) and event.get("type") == "provider_diagnostic":
                record = sanitize_event(
                    event,
                    provider=getattr(self.provider, "provider", "unknown"),
                    model=getattr(self.provider, "model", "unknown"),
                    invocation_id=event.get("invocation_id"),
                    known_tools={
                        name for name in event.get("_known_tools", [])
                        if isinstance(name, str) and len(name) <= 96
                    },
                    phase=phase,
                    agent=agent,
                    run_id=getattr(self.run_dir, "name", None),
                )
                if record is not None:
                    # Provider names are normalised by the provider-side
                    # emitter; the callback remains the confidentiality
                    # boundary and never forwards this sidecar event.
                    if not append_event(self.run_dir, record, lock=self._artifact_log_lock):
                        warn_diagnostic_failure("write")
                return
            if event.get("type") == "text_chunk" and event.get("text"):
                record = {
                    "timestamp": datetime.now().astimezone().isoformat(),
                    "phase": phase,
                    "agent": agent,
                    "text": event["text"],
                }
                with self._artifact_log_lock:
                    with (self.run_dir / "model_outputs.jsonl").open(
                        "a", encoding="utf-8"
                    ) as handle:
                        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            if downstream:
                downstream(event)
        # Provider diagnostics are an internal side-channel of this adapter;
        # direct provider callers retain the exact legacy event stream.
        callback._provider_diagnostics = True
        return callback

    def _apply_deliverable_transaction(
        self,
        tools: list[dict],
        config: runtime.AgentConfig,
        stream_callback: Callable[[dict], None] | None = None,
    ) -> list[dict]:
        """Validate and archive every model submission before final promotion.

        Invalid attempts remain immutable evidence and are returned to the model
        as tool errors. The terminal tool therefore only ends the same
        conversation after a structurally valid submission.
        """
        wrapped: list[dict] = []
        for tool in tools:
            tool = bind_deliverable_tool(tool, self.run_dir)
            if tool["name"] != "save_deliverable":
                wrapped.append(tool)
                continue

            original = tool["function"]

            def transactional_save(
                filename: str | None = None,
                content: str = "",
                *,
                _original=original,
            ) -> str:
                target = filename or config.deliverable_file
                if target != config.deliverable_file:
                    return json.dumps({
                        "ok": False,
                        "error_kind": "unexpected_deliverable",
                        "error": (
                            f"This phase must save '{config.deliverable_file}', "
                            f"not '{target}'."
                        ),
                    })
                if config.name == "intrusion":
                    self._full_intrusion_save_attempted = True
                if not isinstance(content, str) or not content.strip():
                    return json.dumps({
                        "ok": False,
                        "error_kind": "empty_deliverable",
                        "error": "Deliverable content must be non-empty.",
                    })

                normalized = runtime._extract_json(content) if target.endswith(".json") else content
                if config.name == "intrusion" and self.execution_profile.name == "full" and not self.dry_run:
                    try:
                        normalized = json.dumps(self._recorded_intrusion_report(), ensure_ascii=False)
                    except (ValueError, OSError, TypeError) as exc:
                        return json.dumps({"ok": False, "error_kind": "invalid_intrusion_evidence", "error": str(exc)})
                strict_compact_graph = (
                    config.name == "graph_analysis"
                    and self._uses_compact_local_moe()
                )
                strict_compact_recon = (
                    config.name == "recon" and self._uses_compact_local_moe()
                )
                if strict_compact_graph:
                    normalized = self._render_compact_graph_markdown()
                elif strict_compact_recon:
                    normalized = self._finalize_compact_recon_markdown(normalized)
                elif config.name == "recon" and not self.dry_run:
                    try:
                        normalized = self._render_recorded_recon()
                    except (ValueError, OSError, TypeError) as exc:
                        return json.dumps({"ok": False, "error_kind": "invalid_recon_evidence", "error": str(exc)})
                safe_name = target.replace("/", "__").replace("\\", "__")
                attempt_dir = resolve_run_artifact(self.run_dir, f".attempts/{safe_name}")
                attempt_dir.mkdir(parents=True, exist_ok=True)
                suffix = Path(target).suffix or ".txt"
                attempt_path = attempt_dir / f"attempt-{uuid4().hex}{suffix}"
                attempt_path.write_text(normalized, encoding="utf-8")
                attempt_ref = attempt_path.relative_to(self.run_dir).as_posix()

                validator_fn = self._validator(config.validator)
                valid, validation_error = validator_fn(attempt_ref)
                if valid and config.name == "graph_analysis":
                    projection = self._build_graph_evidence_projection()
                    declared_ids = {
                        str(node.get("id")) for node in projection.get("nodes", [])
                        if isinstance(node, dict) and node.get("id")
                        and (getattr(self, "audit_topology", None) is None or node.get("ip"))
                    }
                    covered_ids = set(projection.get("device_coverage", {}))
                    missing_coverage = sorted(declared_ids - covered_ids)
                    if missing_coverage:
                        valid, validation_error = False, (
                            "Graph evidence lacks per-device facts. Reuse "
                            "get_attack_surface coverage and call get_device_info "
                            "only for missing nodes: " + ", ".join(missing_coverage)
                        )
                    elif strict_compact_graph:
                        valid, validation_error = self._validate_compact_graph_projection(
                            normalized, projection
                        )
                elif valid and strict_compact_recon:
                    projection = json.loads(
                        (self.run_dir / "02_recon_evidence.json").read_text(
                            encoding="utf-8"
                        )
                    )
                    valid, validation_error = self._validate_compact_recon_projection(
                        normalized, projection
                    )
                entry = {
                    "timestamp": datetime.now().astimezone().isoformat(),
                    "phase": config.phase,
                    "agent": config.name,
                    "filename": target,
                    "validator": config.validator,
                    "attempt_ref": attempt_ref,
                    "size": len(normalized),
                    "valid": valid,
                    "validation_error": None if valid else validation_error,
                }
                with self._artifact_log_lock:
                    with (self.run_dir / "deliverable_attempts.jsonl").open(
                        "a", encoding="utf-8"
                    ) as handle:
                        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                if stream_callback:
                    stream_callback({"type": "deliverable_attempt", **entry})
                if not valid:
                    error_payload = {
                        "ok": False,
                        "error_kind": "deliverable_validation",
                        "error": validation_error,
                        "attempt_ref": attempt_ref,
                        "instruction": (
                            "Repair this archived draft and call save_deliverable "
                            "again. Do not repeat reconnaissance calls."
                        ),
                    }
                    if config.name == "recon":
                        projection = self._build_recon_evidence_projection()
                        error_payload["repair_context"] = {
                            "device_count": projection["device_count"],
                            "markdown_service_rows": projection["markdown_service_rows"],
                        }
                    return json.dumps(error_payload, ensure_ascii=False)

                result = _original(filename=target, content=normalized)
                try:
                    payload = json.loads(result)
                except (TypeError, ValueError, json.JSONDecodeError):
                    return result
                if isinstance(payload, dict):
                    payload["attempt_ref"] = attempt_ref
                    payload["validated"] = True
                    if (
                        config.name == "intrusion"
                        and payload.get("status") == "saved"
                        and payload.get("ok") is not False
                        and not payload.get("error")
                    ):
                        self._full_intrusion_saved = True
                return json.dumps(payload, ensure_ascii=False)

            wrapped.append({**tool, "function": transactional_save})
        return wrapped

    @graph_bound
    def _run_agent(self, config: runtime.AgentConfig, stream_callback: Callable[[dict], None] | None = None) -> str:
        """Run a single agent phase."""
        if config.phase == 3 and config.deterministic_aggregation:
            from src.agent.phases.analysis.run import run
            return run(self, config, stream_callback).legacy_status
        if getattr(self, "decision_policy", "llm") == "rules":
            from src.agent.phases.rules import run_phase
            return run_phase(self, config, stream_callback)
        if config.name == "intrusion":
            self._compact_intrusion_runtime_tools = None
            self._phase5_pending_event = None
            self._phase5_terminal_status = None
            self._full_intrusion_saved = False
            self._full_intrusion_save_attempted = False
        tools = self._resolve_tools(config)
        tools = runtime.filter_profile_tools(self.execution_profile, config.phase, tools)
        max_turns, max_tokens = self.execution_profile.limits_for_phase(
            config.phase, config.max_turns, config.max_tokens
        )
        if config.name == "intrusion" and self.execution_profile.name == "full":
            from src.agent.execution_profiles import compute_hybrid_turn_bonus
            from src.agent.phases.analysis.hybrid_router import (
                HYBRID_PHASE4_ROUTING_ARTIFACT,
                HYBRID_ROUTING_ARTIFACT,
                is_hybrid_enabled,
            )

            if (
                is_hybrid_enabled(
                    getattr(self, "decision_policy", "llm"),
                    hybrid_routing=getattr(self, "hybrid_routing", None),
                )
                and self.execution_profile.intrusion_hop_bonus_max_turns > 0
            ):
                multi_hop_likely = False
                ctx_data: dict = {}
                ctx_path = self.run_dir / "05_intrusion_context.json"
                if ctx_path.is_file():
                    try:
                        ctx_data = json.loads(ctx_path.read_text(encoding="utf-8"))
                        multi_hop_likely = bool(
                            (ctx_data.get("hop_complexity") or {}).get("multi_hop_likely")
                        )
                    except (OSError, ValueError):
                        multi_hop_likely = False
                        ctx_data = {}

                # In Hybrid live runs (not dry_run unit harnesses), avoid burning 50+ turns
                # when Phase 4 yielded zero entry points, zero credentials, and zero artifacts
                # on a flat single-subnet network; and bound non-shell single-subnet runs.
                hc = ctx_data.get("hop_complexity") if isinstance(ctx_data, dict) else {}
                distinct_subnets = int((hc or {}).get("distinct_subnets") or 0)
                foothold_class = str((hc or {}).get("actionable_foothold_class") or "")
                has_entries = bool(ctx_data.get("entry_points"))
                has_creds = bool(ctx_data.get("recovered_credentials"))
                has_arts = bool(ctx_data.get("shared_artifact_refs"))
                if (
                    not getattr(self, "dry_run", False)
                    and ctx_path.is_file()
                    and not has_entries
                    and not has_creds
                    and not has_arts
                    and not multi_hop_likely
                    and distinct_subnets <= 1
                ):
                    synth = self._synthesize_intrusion_from_tools(
                        note="No actionable entry points, credentials, or artifacts from Phase 4; Phase 5 LLM skipped in Hybrid mode."
                    )
                    out_p5 = self.run_dir / config.deliverable_file
                    out_p5.write_text(json.dumps(synth, indent=2, ensure_ascii=False), encoding="utf-8")
                    self._phase5_terminal_status = "completed"
                    log.info("Phase 5 Hybrid fast-skip: 0 entry points, 0 creds, 0 artifacts on single subnet")
                    if stream_callback:
                        stream_callback({
                            "type": "phase_done",
                            "phase": config.phase,
                            "name": config.name,
                            "status": "completed",
                            "deliverable": config.deliverable_file,
                            "cost_usd": 0.0,
                            "turns": 0,
                        })
                    return "completed"
                if (
                    not getattr(self, "dry_run", False)
                    and distinct_subnets <= 1
                    and not multi_hop_likely
                ):
                    if foothold_class == "single_subnet_shell":
                        max_turns = min(max_turns, 24)
                        log.info(
                            "Phase 5 Hybrid single-subnet shell cap: max_turns=%d",
                            max_turns,
                        )
                    elif foothold_class == "non_shell":
                        cap_turns = 14 if (has_creds or has_arts) else 10
                        max_turns = min(max_turns, cap_turns)
                        log.info(
                            "Phase 5 Hybrid non-shell single-subnet cap: max_turns=%d",
                            max_turns,
                        )
                if multi_hop_likely:
                    saved_turns = 0
                    already_spent = 0
                    p3_path = self.run_dir / HYBRID_ROUTING_ARTIFACT
                    if p3_path.is_file():
                        try:
                            p3_summary = json.loads(p3_path.read_text(encoding="utf-8")).get("summary") or {}
                            saved_turns += int(p3_summary.get("fast_path_count") or 0) * self.execution_profile.phase3_max_turns
                            already_spent += int(p3_summary.get("bonus_turns_spent") or 0)
                        except (OSError, ValueError, TypeError):
                            pass
                    p4_path = self.run_dir / HYBRID_PHASE4_ROUTING_ARTIFACT
                    if p4_path.is_file():
                        try:
                            p4_summary = json.loads(p4_path.read_text(encoding="utf-8")).get("summary") or {}
                            p4_fast = (
                                int(p4_summary.get("fast_path_confirmed") or 0)
                                + int(p4_summary.get("fast_path_conclusive") or 0)
                                + int(p4_summary.get("fast_path_refuted") or 0)
                            )
                            saved_turns += p4_fast * self.execution_profile.phase4_max_turns
                            already_spent += int(p4_summary.get("bonus_turns_spent") or 0)
                        except (OSError, ValueError, TypeError):
                            pass
                    # Unified savings ledger: subtract bonus turns already consumed in P3/P4
                    # (each spent bonus turn corresponds to 4 raw saved turns at the 25% cap).
                    net_saved_turns = max(0, saved_turns - (already_spent * 4))
                    hop_bonus = compute_hybrid_turn_bonus(
                        net_saved_turns,
                        per_target_cap=self.execution_profile.intrusion_hop_bonus_max_turns,
                        target_count=1,
                    )
                    if hop_bonus > 0:
                        max_turns += hop_bonus
                        log.info(
                            "Phase 5 hybrid hop bonus: +%d turns (saved_turns=%d, max_turns=%d)",
                            hop_bonus, saved_turns, max_turns,
                        )
        # Recon splits into a sweep agent plus per-batch coverage agents
        # (each with a fresh, batch-scoped context) when the coverage plan
        # spans more than one batch. Compact, blind, sealed, rules,
        # dry-run and single-batch modes keep the single-agent path. This
        # runs before the deliverable transaction so configs wrap raw tools.
        if config.name == "recon":
            from src.agent.phases.recon.subagents import (
                run_recon_subagents,
                subagents_eligible,
            )
            if subagents_eligible(self, config):
                subagent_status = run_recon_subagents(self, config, tools, stream_callback)
                if subagent_status is not None:
                    return subagent_status
        local_intrusion_memo = (
            config.name == "intrusion" and self._uses_compact_local_moe()
        )
        full_intrusion = config.name == "intrusion" and self.execution_profile.name == "full"
        compact_local_recon = (
            config.name == "recon" and self._uses_compact_local_moe()
        )
        if local_intrusion_memo:
            tools = self._ensure_compact_intrusion_tools(
                tools, phase=config.phase, agent=config.name
            )
            tools = [tool for tool in tools if tool.get("name") != "save_deliverable"]
        tools = self._apply_deliverable_transaction(tools, config, stream_callback)
        # Full-profile intrusion refuses a terminal finish while no action
        # was attempted although entry points exist. Compact keeps its own
        # completion machinery; the gate wraps the transacted save so a
        # refused finish is never archived as an attempt.
        if config.name == "intrusion" and not self._uses_compact_local_moe():
            tools = self._apply_intrusion_noop_gate(tools, config.deliverable_file)
        # Any non-local-moe Phase 1 (both full and compact-profile reasoning
        # models like flint/gemma4/qwen3) keeps autonomous report composition,
        # and an output truncation (finish_reason=length) with no validated save
        # is recoverable via save-only synthesis with reasoning_effort="none".
        full_graph = (
            config.name == "graph_analysis"
            and not self._uses_compact_local_moe()
        )
        graph_completion: dict = {}
        if full_graph:
            # The provider records each response's finish_reason before
            # executing that response's tool calls, so the gate sees the
            # proposing response: a truncated response's save is rejected
            # before the transaction (never archived, promoted, or
            # validated), while every other save passes through untouched.
            tools = self._apply_truncated_save_gate(tools, graph_completion)
        if local_intrusion_memo:
            tools = self._apply_compact_intrusion_tool_contract(
                tools, phase=config.phase, agent=config.name
            )
            self._compact_intrusion_runtime_tools = tools

        # Build prompt variables
        variables = {**self.context}
        variables["previous_deliverables"] = self._list_previous_deliverables()
        variables["expected_deliverable"] = config.deliverable_file
        variables["available_skills"] = self._filter_skills(config)
        variables["turn_budget"] = max_turns
        variables["intrusion_campaign_stop_turn"] = max(1, int(max_turns * 0.875))
        variables["intrusion_completion_turn"] = max(1, int(max_turns * 0.9))
        if config.name == "intrusion":
            variables["intrusion_tool_guidance"] = (
                "- read_deliverable(filename) — read Phase 3/4 deliverables and the intrusion context\n"
                "- ssh_exec(ip, user, password, command) — run a shell command on a compromised host\n"
                "- udp_send(host, port, payload, encoding=\"hex\", recv_bytes=4096, timeout=5) — bounded CoAP/SNMP/BACnet UDP probe\n"
                "- tcp_send(host, port, payload_hex, recv_bytes=4096, timeout=10) — bounded OPC-UA/other protocol request\n"
                "- http_request(url, method, headers, body, follow_redirects=False) — bounded API/OTA/cloud request\n"
                "- modbus_scan(target, skip_discovery=true) — bounded Modbus protocol access check\n"
                "- try_credential(ip, service, user, password) — test credentials on ssh|http|ftp|mqtt|telnet|redis|mysql"
            )
            variables["intrusion_recon_tool_restriction"] = ", curl_headers, mqtt_listen"
            variables["intrusion_entry_validation"] = ""
            if local_intrusion_memo:
                variables["intrusion_tool_guidance"] = (
                    "- read_deliverable(filename) — read only the intrusion context\n"
                    "- mqtt_listen(broker, topic, count, timeout) — validate anonymous MQTT entry points\n"
                    "- http_get(url) / curl_headers(url) — validate HTTP entry points and exposed content\n"
                    "- udp_send(host, port, payload, encoding=\"hex\", recv_bytes=4096, timeout=5) — validate CoAP (5683) or SNMP (161) UDP entry points\n"
                    "- nmap_scan(target, ports=\"502\", scripts=\"modbus-discover\", skip_discovery=true) — validate Modbus entry points read-only\n"
                    "- ssh_login(command_string) — validate SSH entry points with the recovered source credential\n"
                    "- ssh_exec(ip, user, password, command) — run a shell command on a compromised host\n"
                    "- try_credential(ip, service, user, password) — test recovered credentials on a target\n"
                    "- telnet_connect(host, port=23, timeout=3) / ftp_list(url) — validate Telnet/FTP targets"
                )
                variables["intrusion_recon_tool_restriction"] = ""
                variables["intrusion_entry_validation"] = (
                    "## Compact entry validation — mandatory before credential reuse\n\n"
                    "- Perform exactly one service-appropriate probe for every entry point in 05_intrusion_context.json: "
                    "mqtt_listen for MQTT, http_get/curl_headers for HTTP, udp_send on the exact port for CoAP/SNMP, nmap_scan with ports=502 and scripts=modbus-discover for Modbus, telnet_connect for Telnet, and ssh_login "
                    "with the recovered source credential for SSH.\n"
                    "- Complete all entry-point probes before credential reuse. Then use try_credential against "
                    "every target with every recovered credential. "
                    "These are authorized Phase 5 actions, not Phase 2 scanning."
                )
                variables["intrusion_save_tool"] = (
                    f"- {COMPACT_INTRUSION_COMPLETION_TOOL}(summary=<short campaign summary>)"
                )
                variables[
                    "intrusion_completion_rule"
                ] = "Finish with one successful complete_intrusion_campaign call. The tool validates the ledger and commits 05_intrusion.json. If it returns ok=false, continue with the required Phase 5 tools and retry only after making progress."
                variables["intrusion_final_phase_title"] = "Complete compact campaign"
                variables[
                    "intrusion_final_instruction"
                ] = "Call complete_intrusion_campaign after reading 05_intrusion_context.json and performing the required service-appropriate action for every listed target/service. Do not stop before the tool reports success."
            else:
                variables["intrusion_save_tool"] = '- save_deliverable(filename="05_intrusion.json", content="{\\"finish\\":true}")'
                variables["intrusion_completion_rule"] = "Finish with one accepted save_deliverable marker. If rejected, inspect the evidence error; do not rewrite a campaign JSON or invent successes."
                variables["intrusion_final_phase_title"] = "Save results"
                variables[
                    "intrusion_final_instruction"
                ] = "Call save_deliverable with the small finish marker; the controller renders the factual assessment from recorded actions."

        # Recon remains model-driven: the expert calls every tool itself.  The
        # contract only constrains its tool surface and prevents completion
        # until the mandatory discovery/read/scan ledger is satisfied.
        if config.name == "recon" and not self.dry_run:
            tools = self._apply_recon_tool_contract(tools)

        # Inject deliverable template if one exists
        template_path = runtime.AGENT_DIR / "templates" / config.deliverable_file
        if template_path.exists():
            template = template_path.read_text(encoding="utf-8")
            template = template.replace("{{run_date}}", datetime.now().astimezone().date().isoformat())
            template = template.replace("{{model}}", self.provider.model)
            variables["deliverable_template"] = template

        # Load and compose prompt
        prompt_template = (
            "intrusion_compact" if local_intrusion_memo
            else ("recon_compact" if compact_local_recon else config.prompt_template)
        )
        system_prompt = runtime.load_prompt(prompt_template, variables)

        # Print header
        print(f"\n{'=' * 60}")
        print(f"PHASE {config.phase}: {config.name.upper()}")
        print(f"  {config.description}")
        print(f"  Tools: {config.tools}")
        print(f"  Deliverable: {config.deliverable_file}")
        print(f"{'=' * 60}\n")

        if stream_callback:
            stream_callback({
                "type": "phase_start",
                "phase": config.phase,
                "name": config.name,
                "description": getattr(config, "description", ""),
                "deliverable": config.deliverable_file,
            })

        # If this phase has device sub-agents, run scanner + LLM analysis (Phase 3a+3b)
        if config.has_device_agents:
            self._run_phase3(config, stream_callback)

        # If this phase has exploit sub-agents, run them and skip the LLM aggregator
        if config.has_exploit_agents:
            usage_before = self.tracker.summary()
            self._run_exploit_agents(config, stream_callback)
            # Check for newly discovered hosts and run a mini analysis cycle if found
            new_hosts = self._collect_new_hosts()
            if new_hosts and not self.dry_run and not getattr(self, "experiment_scope", None):
                self._run_discovery_followup(new_hosts, config, stream_callback)
            # Deterministic aggregation already wrote 04_exploitation.json
            validator_fn = self._validator(config.validator)
            valid, msg = validator_fn(config.deliverable_file)
            if valid:
                status = getattr(self, "_phase4_execution_status", None) or "completed"
            else:
                status = f"failed:{msg}"
            if valid:
                log.info("Phase %d exploit aggregation validated: %s", config.phase, msg)
                print(f"  Deliverable validated: {config.deliverable_file}")
            else:
                log.error("Phase %d exploit aggregation FAILED: %s", config.phase, msg)
                print(f"  Deliverable FAILED validation: {msg}")
            if stream_callback:
                usage_after = self.tracker.summary()
                stream_callback({
                    "type": "phase_done",
                    "phase": config.phase,
                    "name": config.name,
                    "status": status,
                    "deliverable": config.deliverable_file,
                    "cost_usd": usage_after["total_cost_usd"] - usage_before["total_cost_usd"],
                    "turns": usage_after["total_turns"] - usage_before["total_turns"],
                })
            return status

        # Run agent with cost tracking
        self.tracker.start_phase(config.name)
        try:
            result_text = self.provider.chat_with_tools(
                system_prompt=system_prompt,
                user_message=config.user_message,
                tools=tools,
                max_turns=max_turns,
                max_tokens=max_tokens,
                cost_tracker=self.tracker,
                stream_callback=self._model_stream_callback(
                    stream_callback, phase=config.phase, agent=config.name
                ),
                required_tool=(
                    COMPACT_INTRUSION_COMPLETION_TOOL if local_intrusion_memo
                    else "save_deliverable"
                ),
                terminate_after_tool=(
                    COMPACT_INTRUSION_COMPLETION_TOOL if local_intrusion_memo
                    else "save_deliverable"
                ),
                terminate_on_unavailable_tools=None,
                # Recon's coverage contract applies to every profile. A text
                # or truncated turn must not exit after one save reminder while
                # required scans are missing. Keep action tools available and
                # retain the provider's three-stall and phase turn limits.
                strict_required_tool=local_intrusion_memo or config.name == "recon",
                force_tool_on_stall=local_intrusion_memo or config.name == "recon",
                force_completion_on_recon_ready=compact_local_recon,
                reopen_intrusion_tools_on_contract_error=local_intrusion_memo,
                recover_required_tool_on_stall=local_intrusion_memo,
                **({"finalize_required_tool_on_stall": True} if full_intrusion else {}),
                # Recon has its own topology-aware progress contract.  The generic
                # save-only cycle guard can otherwise deadlock it after an early save.
                repeat_guard=config.name != "recon",
                stop_event=self._stop_event,
                # Caller-owned truncation metadata is only needed for the
                # full-profile Phase 1 recovery gate below.
                **({"completion_metadata": graph_completion} if full_graph else {}),
            )
        except Exception as exc:
            from src.agent.core.provider_transport import is_timeout_error
            if full_graph and is_timeout_error(exc):
                log.warning(
                    "Phase 1 graph_analysis timed out (%s); attempting bounded save-only recovery",
                    type(exc).__name__,
                )
                graph_completion["timed_out"] = True
                result_text = f"(phase 1 timed out: {type(exc).__name__})"
            elif not local_intrusion_memo:
                raise
            else:
                # A local proxy outage must not strand Phase 5 inside the provider
                # loop. The authoritative tool ledger is reconciled immediately by
                # _ensure_intrusion_deliverable after this method returns.
                log.warning("Compact Phase 5 model call failed; switching to ledger recovery: %s", exc)
                result_text = f"(compact local-MoE call failed: {type(exc).__name__})"
        # Compact local models sometimes stop immediately after the last
        # successful action and omit the required terminal tool call. The
        # guarded controller helper commits it only when the ledger is complete.
        if local_intrusion_memo:
            self._invoke_compact_intrusion_completion(tools, stream_callback)
        # usage will be recorded after validation

        # Validate deliverable
        # Compact local output is synthesized by the existing ledger-backed
        # completion tool, not accepted as a model submission. Keep that
        # completion contract distinct from the model's structural validator.
        validator_name = "json_valid" if local_intrusion_memo else config.validator
        validator_fn = self._validator(validator_name)
        valid, msg = validator_fn(config.deliverable_file)
        if full_intrusion and valid and not self._full_intrusion_saved:
            valid, msg = False, "Accepted Phase 5 submission not found in this execution"
        recovered_compact_recon = False
        if not valid and compact_local_recon:
            recovered_compact_recon = self._recover_compact_recon_deliverable(
                config, tools, stream_callback
            )
            if recovered_compact_recon:
                valid, msg = validator_fn(config.deliverable_file)

        if not valid and config.name == "recon" and not compact_local_recon and not self.dry_run:
            valid = self._finalize_recorded_recon(config, tools)
            msg = "OK" if valid else "Recorded reconnaissance incomplete or invalid"

        recovered_full_graph = False
        graph_recovery_stopped = False
        if not valid and full_graph:
            # Budget exhaustion keeps its original cause: it propagates to
            # the run so the outcome is budget_exceeded, never truncation.
            recovered_full_graph, full_graph_recovery_error = (
                self._recover_truncated_full_graph(
                    config, tools, stream_callback,
                    completion=graph_completion,
                )
            )
            if recovered_full_graph:
                valid, msg = validator_fn(config.deliverable_file)
                if not valid:
                    recovered_full_graph = False
                    full_graph_recovery_error = (
                        f"failed: recovered file failed revalidation: {msg}"
                    )
            if not recovered_full_graph:
                if full_graph_recovery_error.startswith("stopped:"):
                    # A stop aborts recovery with its own cause: never a
                    # truncation diagnosis and never a success.
                    graph_recovery_stopped = True
                    msg = full_graph_recovery_error
                elif full_graph_recovery_error.startswith("failed:"):
                    # Recovery was attempted after an observed truncation or
                    # timeout and failed: report the explicit cause instead of
                    # only the missing-file diagnosis.
                    detail = full_graph_recovery_error[len("failed:"):].strip()
                    if graph_completion.get("timed_out"):
                        msg = (
                            "timeout: full Phase 1 graph request timed out "
                            "with no validated save; bounded save-only "
                            f"recovery failed: {detail}"
                        )
                    else:
                        msg = (
                            "truncated_output: full Phase 1 graph response truncated "
                            "(finish_reason=length) with no validated save; bounded "
                            f"save-only recovery failed: {detail}"
                        )

        if recovered_full_graph:
            status = "completed:recovered"
        elif graph_recovery_stopped:
            status = "stopped"
        else:
            status = (
                "completed:synthesized"
                if recovered_compact_recon
                else ("completed" if valid else f"failed:{msg}")
            )
        if full_intrusion and self._stop_event is not None and self._stop_event.is_set():
            status = "stopped"
        if config.name == "recon" and self._stop_event is not None and self._stop_event.is_set():
            status = "stopped"
        # Compact reconciliation keeps its existing completion contract.
        # Full Phase 5 defers its event below until reconciliation has recorded
        # the final outcome, with the original usage attached.
        defer_compact_intrusion_done = (
            config.phase == 5
            and local_intrusion_memo
            and not valid
        )

        if hasattr(self, "tracker") and self.tracker:
            self.tracker.record_validation_result(success=valid)

        usage = self.tracker.end_phase()
        if usage and not (defer_compact_intrusion_done or full_intrusion):
            print(
                f"\n  Phase {config.phase} done: {usage.turns} turns, "
                f"${usage.cost_usd():.4f}"
            )
        elif defer_compact_intrusion_done or full_intrusion:
            print(
                f"\n  Phase {config.phase} model pass ended; "
                "reconciliation pending"
            )

        if valid:
            log.info("Phase %d deliverable validated: %s", config.phase, msg)
            print(f"  Deliverable validated: {config.deliverable_file}")
        else:
            log.error("Phase %d deliverable FAILED: %s", config.phase, msg)
            if not defer_compact_intrusion_done:
                print(f"  Deliverable FAILED validation: {msg}")
                print(f"  LLM final output: {result_text[:500]}")

        if config.name == "recon":
            projection = self._build_recon_evidence_projection()
            self._reconcile_phase2_attack_surface(projection)

        if not defer_compact_intrusion_done:
            terminal_event = {
                "type": "phase_done",
                "phase": config.phase,
                "name": config.name,
                "status": status,
                "deliverable": config.deliverable_file,
                "cost_usd": round(usage.cost_usd(), 4) if usage else 0,
                "turns": usage.turns if usage else 0,
            }
            if full_intrusion:
                # Reconciliation owns the terminal outcome. Keep real usage
                # here so its single event cannot erase the phase's cost.
                self._phase5_pending_event = terminal_event
            elif stream_callback:
                stream_callback(terminal_event)

        return status

    def _uses_local_moe(self) -> bool:
        """Return whether the active model uses the bounded local MoE runtime."""
        return (
            getattr(self.provider, "provider", "") == "local-moe"
            or str(getattr(self.provider, "model", "")).startswith(
                ("lance-moe", "expert-")
            )
        )

    def _uses_compact_local_moe(self) -> bool:
        """Return whether compact small-model orchestration is active locally.

        Local execution alone must not downgrade an explicit/full-capability
        profile. Future local models resolved as ``full`` still need the normal
        tool-driven agents; only GPU queue serialization remains provider-bound.
        """
        return self.execution_profile.routed_tools and self._uses_local_moe()

    def _resolve_tools(
        self,
        config: runtime.AgentConfig,
        *,
        decision_source: str | None = None,
    ) -> list[dict]:
        """Resolve tool references to actual tool definitions.

        Supports two resolution modes:
          1. Group name (e.g. "graph", "recon") → expand entire group
          2. Individual tool name (e.g. "nmap_scan") → find in any group

        Tool functions are wrapped to log calls and results to tool_calls.jsonl.
        """
        tools = []
        seen_names: set[str] = set()
        # Match the shared executor's unconditional refusals before presenting
        # tools to the model. Keep the execution boundary as defense in depth.
        forbidden = {"python_exec"}
        if self.sealed:
            forbidden.update(runtime.SEALED_FORBIDDEN_TOOLS)
        if (
            getattr(self, "benchmark_split", "unassigned") not in (None, "unassigned")
            or getattr(self, "experiment_scope", None)
        ):
            forbidden.add("search_history")

        for ref in config.tools:
            if ref == "recon" and self.dry_run:
                continue

            # Try group resolution first
            if ref in runtime.TOOL_GROUPS:
                for tool in runtime.TOOL_GROUPS[ref]:
                    if tool["name"] in forbidden:
                        continue
                    if tool["name"] not in seen_names:
                        tools.append(
                            self._wrap_tool(
                                tool,
                                phase=config.phase,
                                agent=config.name,
                                decision_source=decision_source,
                                config=config,
                            )
                        )
                        seen_names.add(tool["name"])
                continue

            # Fall back to individual tool name lookup
            for group in runtime.TOOL_GROUPS.values():
                for tool in group:
                    if tool["name"] in forbidden:
                        continue
                    if tool["name"] == ref and ref not in seen_names:
                        tools.append(
                            self._wrap_tool(
                                tool,
                                phase=config.phase,
                                agent=config.name,
                                decision_source=decision_source,
                                config=config,
                            )
                        )
                        seen_names.add(ref)
                        break

        tools = self._apply_scenario_tool_policy(tools, config.phase)
        tools, unavailable = runtime.filter_unavailable_tools(tools)
        if unavailable:
            log.info(
                "Phase %s: hiding unavailable tools: %s",
                config.phase,
                ", ".join(sorted(unavailable)),
            )
        return tools

    def _apply_scenario_tool_policy(
        self, tools: list[dict], phase: int | str | None
    ) -> list[dict]:
        """Apply a manual scenario allowlist after normal tool resolution."""
        try:
            phase_number = int(phase) if phase is not None else None
        except (TypeError, ValueError):
            phase_number = None
        phase_name = {
            2: "recon",
            3: "recon",
            4: "verification",
            5: "intrusion",
        }.get(phase_number)
        if phase_name is None:
            return tools
        allowed = runtime.tool_policy_for_phase(self.scenario_tool_policy, phase_name)
        if allowed is None:
            return tools
        allowed.update(runtime.INTERNAL_TOOLS)
        return [tool for tool in tools if tool.get("name") in allowed]

    def _wrap_tool(self, tool: dict, *, phase=None, agent=None, decision_source=None, config=None) -> dict:
        from src.agent.core.executor import wrap_tool
        return wrap_tool(self, tool, phase=phase, agent=agent, decision_source=decision_source, config=config)

    def _filter_skills(self, config: runtime.AgentConfig) -> str:
        """Filter skills by tag intersection with config.skill_filter.

        Returns a formatted string listing matching skills for prompt injection.
        """
        if not config.skill_filter:
            return ""

        filter_tags = set(config.skill_filter.get("tags", []))
        if not filter_tags:
            return ""

        matched = [
            skill for skill in runtime.get_skills_metadata()
            if set(skill.get("tags", [])) & filter_tags
        ]

        if not matched:
            return "No matching skills for this phase."

        lines = []
        for s in matched:
            tags_str = ", ".join(s["tags"])
            lines.append(f"- **{s['name']}**: {s['description']} (tags: {tags_str})")

        return "\n".join(lines)

    def _list_previous_deliverables(self) -> str:
        """List available deliverables for prompt variable.

        Visibility matches the deliverable-tool boundary in
        :mod:`src.agent.artifacts`: the same predicate hides laboratory
        setup/verification internals here so the prompt listing cannot drift
        from what ``read_deliverable`` refuses.
        """
        if not self.run_dir.exists():
            return "None (first phase)"
        files = sorted(
            f.name for f in self.run_dir.glob("*")
            if (
                f.is_file()
                and not f.name.startswith(".")
                and not is_private_agent_artifact(f.name)
                and not is_private_agent_artifact_path(f)
            )
        )
        return ", ".join(files) if files else "None (first phase)"
