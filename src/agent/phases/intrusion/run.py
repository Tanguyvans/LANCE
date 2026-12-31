"""Intrusion phase: common execution and evidence handling."""
from __future__ import annotations
from src.agent.core.graph_context import graph_bound
import json
import logging
import re
from urllib.parse import urlsplit
from src.agent.phases.intrusion.compact import COMPACT_INTRUSION_FALLBACK_MAX_ROUNDS
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.phases.intrusion.evidence import finalize_synthesis
from src.agent.phases.intrusion.observations import project_intrusion_observations
from src.agent.evidence.capabilities import access_supported
from src.agent.core import runtime

log = logging.getLogger(__name__)


# Tools that count as intrusion attempts: the same attempt classifier the
# ledger synthesis uses (attempted vs merely observed). Any call counts —
# even an errored one: the gate demands attempts, the synthesis judges them.
INTRUSION_ACTION_TOOLS = frozenset({
    "try_credential", "ssh_exec", "ssh_login", "mqtt_listen", "mqtt_acl_probe",
    "mqtt_ws_listen", "http_get", "http_request", "mtls_request", "curl_headers",
    "telnet_connect", "ftp_list", "tcp_send", "udp_send", "modbus_scan",
    "redis_cmd", "mysql_query",
})

INTRUSION_CONTEXT_FILE = "05_intrusion_context.json"


def _phase5_ledger_attempts(run_dir) -> int:
    """Count Phase 5 action-tool calls in the tool ledger."""
    try:
        lines = (run_dir / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    count = 0
    for line in lines:
        try:
            record = json.loads(line)
        except (TypeError, ValueError):
            continue
        if record.get("phase") not in (5, "5"):
            continue
        if record.get("tool") in INTRUSION_ACTION_TOOLS:
            count += 1
    return count


def _phase5_entry_points(run_dir) -> list:
    """Entry points staged for Phase 5; [] when unknown (fail-open)."""
    try:
        context = json.loads((run_dir / INTRUSION_CONTEXT_FILE).read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError):
        return []
    entries = context.get("entry_points") if isinstance(context, dict) else None
    return [entry for entry in entries] if isinstance(entries, list) else []


def _normalize_credential_service(value: object) -> object:
    """Map a genuinely unknown credential service to explicit null.

    A missing, null, or blank service means the recovery source declared no
    protocol: emit JSON null rather than guessing one (e.g. SSH) or writing
    the string "None". Known service strings pass through untouched.
    Non-string values pass through so structural validation rejects them
    instead of silently coercing them into strings.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return value if value.strip() else None
    return value


def _build_corroborated_pivot_chains(
    transitions: list[dict],
    ip_to_id: dict[str, str],
    pivot_finding_by_ip: dict[str, dict] | None = None,
    *,
    max_depth: int = 12,
    max_chains: int = 64,
) -> list[dict]:
    """Reconstruct maximal cycle-free transitive chains from corroborated transitions.

    Every edge in each emitted chain comes strictly from an executor-corroborated
    origin-aware transition. Emitting maximal paths lets multi-hop chains of
    length >= 3 be represented alongside 2-hop pivots without fabricating edges.
    """
    pivot_finding_by_ip = pivot_finding_by_ip or {}
    edges_by_pair: dict[tuple[str, str], dict] = {}
    adj: dict[str, list[str]] = {}
    in_degree: dict[str, int] = {}

    for tr in transitions or []:
        if not isinstance(tr, dict):
            continue
        src_ip = str(tr.get("source_ip") or "").strip()
        tgt_ip = str(tr.get("target_ip") or "").strip()
        if not src_ip or not tgt_ip or src_ip == tgt_ip:
            continue
        pair = (src_ip, tgt_ip)
        if pair in edges_by_pair:
            continue
        edges_by_pair[pair] = tr
        adj.setdefault(src_ip, []).append(tgt_ip)
        in_degree.setdefault(src_ip, 0)
        in_degree[tgt_ip] = in_degree.get(tgt_ip, 0) + 1

    if not edges_by_pair:
        return []

    paths: list[list[str]] = []
    seen_paths: set[tuple[str, ...]] = set()
    covered_edges: set[tuple[str, str]] = set()

    def _dfs(path: list[str], visited: set[str]) -> None:
        if len(paths) >= max_chains:
            return
        cur = path[-1]
        next_hops = [n for n in adj.get(cur, []) if n not in visited]
        if not next_hops or len(path) >= max_depth:
            if len(path) >= 2:
                key = tuple(path)
                if key not in seen_paths:
                    seen_paths.add(key)
                    paths.append(list(path))
                    for a, b in zip(path, path[1:]):
                        covered_edges.add((a, b))
            return
        for nxt in next_hops:
            if len(paths) >= max_chains:
                break
            visited.add(nxt)
            path.append(nxt)
            _dfs(path, visited)
            path.pop()
            visited.remove(nxt)

    # Start from all source roots (in-degree == 0), then cover any cycle-only edges.
    roots = [node for node in adj if in_degree.get(node, 0) == 0]
    for root in roots:
        if len(paths) >= max_chains:
            break
        _dfs([root], {root})

    for src_ip, tgt_ip in edges_by_pair:
        if len(paths) >= max_chains:
            break
        if (src_ip, tgt_ip) not in covered_edges:
            _dfs([src_ip, tgt_ip], {src_ip, tgt_ip})

    chains: list[dict] = []
    for idx, path in enumerate(paths, start=1):
        hops: list[dict] = []
        for hop_pos, ip in enumerate(path):
            is_first = hop_pos == 0
            is_last = hop_pos == len(path) - 1
            nxt_ip = None if is_last else path[hop_pos + 1]
            prev_edge = None if is_first else edges_by_pair.get((path[hop_pos - 1], ip), {})
            next_edge = None if is_last else edges_by_pair.get((ip, nxt_ip), {})
            if is_first:
                access_method = "observed_authenticated_access"
            else:
                proto = str((prev_edge or {}).get("protocol") or "ssh")
                access_method = f"ssh_exec:pivot:{proto}"
            if is_last:
                output_summary = str(
                    (pivot_finding_by_ip.get(ip) or {}).get("description")
                    or "Corroborated pivot access"
                )
            else:
                nxt_proto = str((next_edge or {}).get("protocol") or "ssh")
                output_summary = f"Pivoted via {nxt_proto} to {nxt_ip}"
            hops.append({
                "hop_index": hop_pos + 1,
                "device_id": ip_to_id.get(ip, ip),
                "device_ip": ip,
                "access_method": access_method,
                "commands_run": [],
                "output_summary": output_summary,
                "pivot_to": nxt_ip,
            })
        final_ip = path[-1]
        chains.append({
            "id": f"pivot-chain-{idx}",
            "hops": hops,
            "crown_jewel_reached": ip_to_id.get(final_ip, final_ip),
        })
    return chains


class IntrusionPhase:
    """Phase operations using the shared run state; no independent lifecycle."""

    def _recorded_intrusion_report(self) -> dict:
        """Record an explicit end-of-assessment request, never model claims."""
        if self._stop_event is not None and self._stop_event.is_set():
            raise ValueError("Intrusion stopped by user")
        observations = project_intrusion_observations(
            self.run_dir,
            evidence_integrity_failed=bool(getattr(self, "_evidence_integrity_failed", False)),
        )
        if not observations.get("available"):
            raise ValueError("Intrusion evidence unavailable: " + str(observations.get("reason")))
        from src.agent.evidence.records import observed_targets
        attempted = set()
        for line in (self.run_dir / "tool_calls.jsonl").read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(record, dict):
                continue
            if record.get("phase") not in (5, "5") or record.get("execution_origin") != "runner" or record.get("tool") not in INTRUSION_ACTION_TOOLS:
                continue
            args = record.get("args") or {}
            if not isinstance(args, dict) or _intrusion_scope_violation(record["tool"], args, self.context.get("target_subnet", "")):
                continue
            result = record.get("result")
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except (ValueError, TypeError):
                    continue
            if not isinstance(result, dict) or result.get("error") or result.get("error_kind"):
                continue
            attempted.update(observed_targets(record))
        if not attempted:
            raise ValueError("No observable intrusion actions recorded")
        data = self._synthesize_intrusion_from_tools(
            note="Assessment recorded from tool observations. This does not certify that objectives were reached."
        )
        # Include corroborated multi-hop pivot accesses and transitions from the runner ledger.
        pivot_obs = {"accesses": [], "edges": [], "findings": []}
        try:
            from src.agent.phases.intrusion.pivot_evidence import extract_corroborated_pivot_observations
            ledger_records = [
                json.loads(line)
                for line in (self.run_dir / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            pivot_obs = extract_corroborated_pivot_observations(ledger_records)
        except Exception:
            pass
        ip_to_id: dict[str, str] = {}
        try:
            ctx_obj = json.loads((self.run_dir / INTRUSION_CONTEXT_FILE).read_text(encoding="utf-8"))
            for item in (ctx_obj.get("entry_points", []) + ctx_obj.get("all_targets", [])):
                if isinstance(item, dict) and item.get("device_ip") and item.get("device_id"):
                    ip_to_id.setdefault(str(item["device_ip"]), str(item["device_id"]))
        except Exception:
            pass
        pivot_by_ip = {str(a["device_ip"]): a for a in pivot_obs["accesses"] if a.get("device_ip")}
        pivot_finding_by_ip = {str(f["device_ip"]): f for f in pivot_obs["findings"] if f.get("device_ip")}
        for ip in pivot_by_ip:
            attempted.add(ip)

        data["summary"]["devices_attempted"] = len(attempted)
        supported = {row["device_ip"]: row for row in observations["accesses"] if row["device_ip"] in attempted}
        existing = {d["device_ip"]: d for d in data["compromised_devices"]}
        devices = []
        for ip, access in supported.items():
            piv = pivot_by_ip.get(ip)
            pfind = pivot_finding_by_ip.get(ip)
            default_dev = {
                "device_id": ip_to_id.get(ip, ip),
                "device_ip": ip,
                "access_method": (
                    f"ssh_exec:pivot:{piv.get('service', 'ssh')}"
                    if piv else "observed_authenticated_access"
                ),
                "access_via": str(piv.get("origin_ip")) if piv and piv.get("origin_ip") else "entry_point",
                "credentials_found": [],
                "data_exfiltrated": str((pfind or {}).get("evidence") or "")[:500],
            }
            device = existing.get(ip, default_dev)
            device["device_id"] = device.get("device_id") or ip_to_id.get(ip, ip)
            device["evidence_refs"] = access["evidence_refs"]
            devices.append(device)
        data["compromised_devices"] = devices
        data["summary"]["devices_compromised"] = len(devices)
        transitions = observations.get("transitions") or []
        if transitions:
            chains = _build_corroborated_pivot_chains(
                transitions, ip_to_id, pivot_finding_by_ip
            )
            data["chains"] = chains
            data["summary"]["total_hops"] = sum(
                max(0, len(c.get("hops", [])) - 1) for c in chains
            ) or len(transitions)
        data["assessment"] = {
            "status": "recorded", "source": "tool_calls.jsonl",
            "objectives_status": "not_certified",
            "transition_evidence_available": observations["transition_evidence_available"],
        }
        return data

    def _apply_intrusion_noop_gate(self, tools: list[dict], deliverable_file: str) -> list[dict]:
        """Refuse a terminal finish while no intrusion action was attempted.

        The full-profile agent may otherwise end after read-only turns with
        entry points untouched (S12 run 2026-10-07_211430: 6 turns, 12
        reads, 0 attempts → blocked). The gate reuses the ledger attempt
        classifier and the staged entry points: with entry points to try
        and zero attempts, the save is refused with guidance; otherwise the
        save passes untouched. Stops, dry runs, missing context, and tool
        surfaces without action tools fail open — downstream validation
        keeps judging those cases. The existing turn budget still bounds
        the phase: the gate redirects, never loops.
        """
        event = getattr(self, "_stop_event", None)
        if (event is not None and event.is_set()) or getattr(self, "dry_run", False):
            return tools
        if not any(
            tool.get("name") in INTRUSION_ACTION_TOOLS
            for tool in tools if isinstance(tool, dict)
        ):
            return tools
        gated: list[dict] = []
        for tool in tools:
            if tool.get("name") != "save_deliverable" or not callable(
                tool.get("function")
            ):
                gated.append(tool)
                continue
            original_save = tool["function"]
            run_dir = self.run_dir

            def gated_save(*args, _original=original_save, **kwargs):
                filename = kwargs.get("filename")
                if len(args) > 0 and filename is None:
                    filename = args[0]
                if filename != deliverable_file:
                    return _original(*args, **kwargs)
                if _phase5_entry_points(run_dir) and not _phase5_ledger_attempts(run_dir):
                    return json.dumps({
                        "ok": False,
                        "error_kind": "intrusion_no_action",
                        "error": (
                            "Finish refused: no intrusion action attempted yet "
                            "while entry points remain. Attempt at least one "
                            "entry point (ssh_login, try_credential, "
                            "mqtt_listen, http_get, telnet_connect, ftp_list, "
                            "ssh_exec, curl_headers) before saving the "
                            "terminal deliverable."
                        ),
                    })
                return _original(*args, **kwargs)

            gated.append({**tool, "function": gated_save})
        return gated

    def _phase5_finish_submitted(self, filename: str) -> bool:
        """Return whether a Phase 5 finish marker was submitted in this run.

        A rejected submission leaves no deliverable file, so the runner only
        reports "not found". The archived attempts — or the live transaction
        flag when rejection happened before archiving — preserve the fact
        that a marker was submitted, keeping invalid distinct from missing.
        """
        if getattr(self, "_full_intrusion_save_attempted", False):
            return True
        log_path = self.run_dir / "deliverable_attempts.jsonl"
        try:
            lines = log_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            return False
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(entry, dict)
                and entry.get("filename") == filename
                and entry.get("phase") in (5, "5")
                and entry.get("agent") == "intrusion"
            ):
                return True
        return False

    def _ensure_intrusion_deliverable(self, config, results: dict, stream_callback=None) -> None:
        """Finalize Phase 5 without hiding gaps or duplicating terminal events.

        Full runs require a fresh accepted end marker and ledger-built report;
        a missing one leaves
        diagnostic observations and an incomplete outcome. Compact
        local-MoE runs use the tool ledger as the source of truth; a bounded
        fallback may complete missing actions, but incomplete coverage is
        reported as incomplete rather than promoted as a successful phase.
        """
        from src.agent.phases.intrusion import compact as compact_intrusion

        def finish(status: str, *, notify: bool = True) -> None:
            results[config.name] = status
            self._phase5_terminal_status = status
            pending = getattr(self, "_phase5_pending_event", None)
            self._phase5_pending_event = None
            if stream_callback and notify:
                stream_callback({
                    "type": "phase_done", "phase": config.phase,
                    "name": config.name,
                    "deliverable": config.deliverable_file,
                    "cost_usd": 0, "turns": 0,
                    **(pending if isinstance(pending, dict) else {}),
                    "status": status,
                })

        path = self.run_dir / config.deliverable_file
        validator_fn = self._validator(config.validator)
        valid = False
        if path.exists():
            valid, _ = validator_fn(config.deliverable_file)
        compact = self._uses_compact_local_moe()
        if (
            isinstance(getattr(self, "_phase5_pending_event", None), dict)
            and not getattr(self, "_full_intrusion_saved", False)
        ):
            valid = False
        terminal_completed = compact and self._compact_intrusion_completion_succeeded()
        if terminal_completed:
            already_reported = results.get(config.name) == "completed"
            self._run_compact_intrusion_post_access(config, stream_callback)
            if self._write_compact_intrusion_deliverable(
                note=(
                    "Committed by complete_intrusion_campaign from the "
                    "authoritative Phase 5 tool ledger."
                )
            ):
                finish("completed", notify=not already_reported)
                return
        if valid and not compact:
            if isinstance(getattr(self, "_phase5_pending_event", None), dict):
                finish(results.get(config.name, "completed"))
            return

        coverage_ok, coverage = (True, {})
        if compact:
            committed, coverage_ok, coverage = compact_intrusion.recover_completion(
                coverage=self._compact_intrusion_coverage,
                recover=lambda: self._run_compact_intrusion_fallback(config, stream_callback),
                post_access=lambda: self._run_compact_intrusion_post_access(config, stream_callback),
                complete=lambda: self._invoke_compact_intrusion_completion(
                    getattr(self, "_compact_intrusion_runtime_tools", None),
                    stream_callback,
                ),
                commit=self._write_compact_intrusion_deliverable,
                max_rounds=COMPACT_INTRUSION_FALLBACK_MAX_ROUNDS,
            )
            if committed:
                finish("completed")
                return

        data = self._synthesize_intrusion_from_tools(
            note=(
                "Reconciled from tool_calls.jsonl — compact local-MoE output is memo-only."
                if compact else None
            )
        )
        if compact:
            status = compact_intrusion.finalize_incomplete(
                data, coverage_ok=coverage_ok, coverage=coverage,
            )
        else:
            status = finalize_synthesis(
                data,
                results.get(config.name, "completed"),
                submitted=self._phase5_finish_submitted(config.deliverable_file),
            )

        reason = data.get("blocked_reason")
        if reason:
            log.warning(reason)
        else:
            print(
                f"  Synthesized intrusion deliverable from tool calls "
                f"({data['summary']['devices_compromised']} compromised, "
                f"{data['summary']['credentials_harvested']} creds)"
            )
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        finish(status)

    def _synthesize_intrusion_from_tools(self, note: str | None = None) -> dict:
        """Reconstruct an intrusion deliverable from logged try_credential /
        ssh_exec calls (both are Phase-5-only tools)."""
        log_path = self.run_dir / "tool_calls.jsonl"
        compact_synthesis = self._uses_compact_local_moe()
        compromised: dict = {}
        creds: list = []
        allowed_credentials: set[tuple[str, str]] = set()
        seen_cred: set = set()
        attempted: set = set()  # all IPs touched by Phase 5 action tools

        def _host_from_url(value: object) -> str:
            raw = str(value or "").strip()
            if not raw:
                return ""
            parsed = urlsplit(raw)
            if parsed.hostname:
                return parsed.hostname
            return raw.split("/", 1)[0].split(":", 1)[0].strip()

        def _target_from_tool(tool: str, args: dict) -> str:
            for key in ("ip", "host", "broker", "target"):
                value = str(args.get(key) or "").strip()
                if value:
                    return value
            if tool in {"http_get", "http_request", "mtls_request", "curl_headers", "ftp_list"}:
                return _host_from_url(args.get("url"))
            if tool in {"telnet_connect", "ssh_login"}:
                match = re.search(r"(?:\d{1,3}\.){3}\d{1,3}", str(args.get("command_string") or ""))
                return match.group(0) if match else ""
            return ""

        def _credential_from_tool(tool: str, args: dict) -> tuple[str, str]:
            user = str(args.get("user") or "").strip()
            password = str(args.get("password") or "").strip()
            if tool == "ssh_login":
                command_string = str(args.get("command_string") or "")
                password_match = re.search(
                    r"sshpass\s+-p\s+(?:'([^']*)'|\"([^\"]*)\"|([^\s]+))",
                    command_string,
                )
                user_match = re.search(
                    r"\b([A-Za-z0-9_.-]+)@(?:\d{1,3}\.){3}\d{1,3}\b",
                    command_string,
                )
                password = password or next(
                    (group for group in (password_match.groups() if password_match else ()) if group),
                    "",
                )
                user = user or (user_match.group(1) if user_match else "")
            return user, password

        def extract_observed_credentials(text: str) -> list[tuple[str, str]]:
            """Extract only explicit user/password pairs returned by ssh_exec."""
            if not text:
                return []
            pairs: list[tuple[str, str]] = []
            structured = re.compile(
                r'(?:user(?:name)?|login|db_user)\s*[\"\']?\s*[=:]\s*[\"\']?'
                r'([A-Za-z0-9_@.\-]+)[\"\']?\s*[,;:\"\'(){}\s]+'
                r'(?:pass(?:word)?|pwd|db_pass)\s*[\"\']?\s*[=:]\s*[\"\']?'
                r'([^\s,;\"\'(){}\]]+)',
                re.IGNORECASE,
            )
            simple = re.compile(
                r'\b([A-Za-z][A-Za-z0-9_\-]{1,31}):'
                r'([A-Za-z0-9@!#$%^&*_\-+=.]{3,64})\b'
            )
            noise = {
                "http", "https", "ssh", "tcp", "udp", "version", "port",
                "uid", "gid", "groups", "host", "server", "root",
            }
            for match in structured.finditer(text):
                user, password = match.group(1).strip(), match.group(2).strip()
                if user and password:
                    pairs.append((user.split("@", 1)[0], password))
            for match in simple.finditer(text):
                user, password = match.group(1).strip(), match.group(2).strip()
                if user.casefold() not in noise and not password.isdigit():
                    pairs.append((user, password))
            return list(dict.fromkeys(pairs))

        # Map IP -> device_id from the pre-generated intrusion context so the
        # synthesized deliverable carries real device names, not blanks.
        ip_to_id: dict = {}
        entry_point_ips: set[str] = set()
        ctx_path = self.run_dir / "05_intrusion_context.json"
        if compact_synthesis and not ctx_path.exists():
            context_from_ledger = self._load_compact_intrusion_context()
            if isinstance(context_from_ledger, dict):
                try:
                    ctx_path.write_text(json.dumps(context_from_ledger, ensure_ascii=False), encoding="utf-8")
                except OSError:
                    pass
        if ctx_path.exists():
            try:
                ctx = json.loads(ctx_path.read_text(encoding="utf-8"))
                for entry in ctx.get("entry_points", []):
                    if isinstance(entry, dict) and entry.get("device_ip"):
                        ip = str(entry["device_ip"])
                        entry_point_ips.add(ip)
                for entry in (ctx.get("entry_points", []) + ctx.get("all_targets", [])):
                    did, dip = entry.get("device_id"), entry.get("device_ip")
                    if dip and did and dip not in ip_to_id:
                        ip_to_id[dip] = did
                for cred in ctx.get("recovered_credentials", []):
                    if not isinstance(cred, dict):
                        continue
                    user = str(cred.get("user", ""))
                    pwd = str(cred.get("password", ""))
                    svc = _normalize_credential_service(cred.get("service"))
                    source_ip = str(cred.get("source_ip", ""))
                    # Malformed non-string services pass through for the
                    # validator to reject; keep the dedup key hashable.
                    service_key = svc if svc is None or isinstance(svc, str) else repr(svc)
                    ckey = (source_ip, user, pwd, service_key)
                    if user and (pwd or cred.get("authorized_entry")):
                        allowed_credentials.add((user, pwd))
                    if user and ckey not in seen_cred:
                        seen_cred.add(ckey)
                        creds.append({
                            "user": user,
                            "password": pwd,
                            "service": svc,
                            "source_ip": source_ip,
                            "source_device": cred.get("source_device", ""),
                        })
            except Exception:
                pass

        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                record_phase = rec.get("phase")
                if record_phase not in (None, 5, "5"):
                    continue
                if record_phase is None and rec.get("vuln_id"):
                    continue
                tool = rec.get("tool")
                args = rec.get("args") or {}
                if not isinstance(args, dict):
                    args = {}
                res: dict = {}
                raw = rec.get("result")
                if isinstance(raw, str):
                    try:
                        res = json.loads(raw)
                    except Exception:
                        res = {}
                elif isinstance(raw, dict):
                    res = raw
                if compact_synthesis and _intrusion_scope_violation(
                    str(tool or ""), args, self.context.get("target_subnet", "")
                ) is not None:
                    continue
                ip = _target_from_tool(str(tool or ""), args)
                if tool in INTRUSION_ACTION_TOOLS and ip:
                    attempted.add(ip)
                authenticated = access_supported(rec)
                if tool in {"try_credential", "ssh_exec", "ssh_login"}:
                    supplied_credential = _credential_from_tool(str(tool), args)
                    if supplied_credential not in allowed_credentials:
                        authenticated = False
                if not (authenticated and ip):
                    continue

                if tool == "try_credential":
                    user = args.get("user", "")
                    pwd = args.get("password", "")
                    svc = args.get("service") or res.get("service", "")
                    comp = compromised.setdefault(ip, {
                        "device_id": ip_to_id.get(ip, ""), "device_ip": ip,
                        "access_method": f"try_credential:{svc}:{user}:{pwd}",
                        "access_via": "entry_point" if ip in entry_point_ips else "lateral_movement",
                        "data_exfiltrated": "", "credentials_found": [],
                    })
                elif tool in {"ssh_exec", "ssh_login"}:
                    comp = compromised.setdefault(ip, {
                        "device_id": ip_to_id.get(ip, ""), "device_ip": ip,
                        "access_method": tool,
                        "access_via": "entry_point" if ip in entry_point_ips else "lateral_movement",
                        "data_exfiltrated": "", "credentials_found": [],
                    })
                    out = (res.get("stdout") or "").strip()
                    if out and not comp["data_exfiltrated"]:
                        comp["data_exfiltrated"] = out[:500]
                    for user, password in extract_observed_credentials(out):
                        credential = {
                            "user": user,
                            "password": password,
                            "service": "ssh",
                            "target_ip": ip,
                        }
                        if credential not in comp["credentials_found"]:
                            comp["credentials_found"].append(credential)
                        ckey = (ip, user, password, "ssh")
                        if ckey not in seen_cred:
                            seen_cred.add(ckey)
                            creds.append({
                                "user": user,
                                "password": password,
                                "service": "ssh",
                                "source_ip": ip,
                                "source_device": ip_to_id.get(ip, ""),
                            })
                            allowed_credentials.add((user, password))

        chains: list[dict] = []
        # Reconstruct corroborated multi-hop pivot accesses and transitive chains
        # directly from runner-executed tool ledger records (never from plan hints).
        if log_path.exists():
            try:
                from src.agent.phases.intrusion.pivot_evidence import extract_corroborated_pivot_observations
                ledger_records = []
                for line in log_path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        ledger_records.append(json.loads(line))
                    except Exception:
                        continue
                pivot_obs = extract_corroborated_pivot_observations(ledger_records)
                pivot_finding_by_ip = {
                    str(f["device_ip"]): f
                    for f in pivot_obs.get("findings") or []
                    if isinstance(f, dict) and f.get("device_ip")
                }
                for acc in pivot_obs.get("accesses") or []:
                    pip = str(acc.get("device_ip") or "").strip()
                    if not pip:
                        continue
                    attempted.add(pip)
                    if pip not in compromised:
                        pfind = pivot_finding_by_ip.get(pip)
                        compromised[pip] = {
                            "device_id": ip_to_id.get(pip, pip),
                            "device_ip": pip,
                            "access_method": f"ssh_exec:pivot:{acc.get('service', 'ssh')}",
                            "access_via": str(acc.get("origin_ip") or "lateral_movement"),
                            "data_exfiltrated": str((pfind or {}).get("evidence") or "")[:500],
                            "credentials_found": [],
                            "evidence_refs": list(acc.get("evidence_refs") or []),
                        }
                chains = _build_corroborated_pivot_chains(
                    pivot_obs.get("edges") or [], ip_to_id, pivot_finding_by_ip
                )
            except Exception:
                pass

        devices = list(compromised.values())

        return {
            "summary": {
                "devices_compromised": len(devices),
                "devices_attempted": len(attempted | set(compromised)),
                "credentials_harvested": len(creds),
                "crown_jewels_reached": [
                    c["crown_jewel_reached"] for c in chains if c.get("crown_jewel_reached")
                ],
                "total_hops": sum(
                    max(0, len(chain.get("hops", [])) - 1)
                    for chain in chains
                ),
                "_note": note or "Synthesized from tool_calls.jsonl — model emitted no deliverable.",
            },
            "credential_pool": creds,
            "compromised_devices": devices,
            "chains": chains,
        }

    @graph_bound
    def _generate_intrusion_context(self) -> None:
        """Pre-generate 05_intrusion_context.json for the intrusion agent.

        Extracts confirmed exploits, recovered credentials, attack chains,
        and entry points from Phases 3 and 4.
        """
        import re as _re

        vuln_path = self.run_dir / "03_vuln_analysis.json"
        exploit_path = self.run_dir / "04_exploitation.json"
        full_profile = not self.execution_profile.routed_tools

        chains: list = []
        phase3_candidates: list[dict] = []
        confirmed: list = []
        entry_points: list = []
        credentials: list = []

        if vuln_path.exists():
            if full_profile:
                try:
                    vuln_data = json.loads(vuln_path.read_text(encoding="utf-8"))
                except (OSError, TypeError, ValueError, json.JSONDecodeError):
                    vuln_data = {}
                if isinstance(vuln_data, dict):
                    chains = vuln_data.get("attack_chain_hints", [])
                    phase3_candidates = [
                        item for item in vuln_data.get("vulnerabilities", [])
                        if isinstance(item, dict)
                    ]
            else:
                # Preserve the compact context source and parsing behavior.
                vuln_data = json.loads(vuln_path.read_text(encoding="utf-8"))
                chains = vuln_data.get("attack_chain_hints", [])

        if exploit_path.exists():
            exploit_data = json.loads(exploit_path.read_text(encoding="utf-8"))
            if isinstance(exploit_data, list):
                all_exploits = exploit_data
            elif isinstance(exploit_data, dict):
                all_exploits = exploit_data.get("tests", [])
            else:
                all_exploits = []
            confirmed = [e for e in all_exploits if e.get("status") == "CONFIRMED"]

            from src.agent.phases.intrusion.credentials import (
                harvest_credentials_from_text,
                is_plausible_credential,
            )

            seen_creds: set = set()

            tool_records_by_ref: dict[str, list[dict]] = {}
            if self._uses_compact_local_moe():
                tool_log_path = self.run_dir / "tool_calls.jsonl"
                if tool_log_path.exists():
                    for line in tool_log_path.read_text(encoding="utf-8").splitlines():
                        try:
                            record = json.loads(line)
                        except (TypeError, ValueError, json.JSONDecodeError):
                            continue
                        ref = str(record.get("evidence_ref") or "").strip()
                        if ref:
                            tool_records_by_ref.setdefault(ref, []).append(record)

            def _add_cred(user: str, pwd: str, exp: dict) -> None:
                user = user.split("@")[0].strip()  # user@host → user
                pwd = pwd.strip()
                if not is_plausible_credential(user, pwd):
                    return
                key = (user, pwd, exp.get("device_ip", ""))
                if key in seen_creds:
                    return
                seen_creds.add(key)
                credentials.append({
                    "user": user, "password": pwd,
                    "source_ip": exp.get("device_ip", ""),
                    "source_device": exp.get("device_id", ""),
                })

            def _harvest(text: str, exp: dict) -> None:
                if not text:
                    return
                vt = str(exp.get("type") or exp.get("vuln_type") or "")
                for user, pwd in harvest_credentials_from_text(text, vuln_type=vt):
                    _add_cred(user, pwd, exp)

            def _harvest_confirmed_tool_credentials(exp: dict) -> None:
                if not tool_records_by_ref:
                    return
                refs = exp.get("evidence_refs", [])
                refs = [refs] if isinstance(refs, str) else (refs or [])
                for ref in refs:
                    for record in tool_records_by_ref.get(str(ref), []):
                        tool = str(record.get("tool") or "")
                        args = record.get("args") or {}
                        if not isinstance(args, dict):
                            continue
                        raw_result = record.get("result")
                        try:
                            result = json.loads(raw_result) if isinstance(raw_result, str) else raw_result
                        except (TypeError, ValueError, json.JSONDecodeError):
                            continue
                        if not isinstance(result, dict):
                            continue
                        stdout = str(result.get("stdout") or result.get("output") or "")
                        success = (
                            result.get("success") is True
                            and result.get("authenticated", True) is not False
                        ) or (
                            result.get("return_code") == 0
                        ) or (
                            tool == "ssh_login"
                            and bool(_re.search(r"\buid=\d+", stdout))
                        )
                        if not success:
                            continue
                        if tool == "try_credential":
                            _add_cred(
                                str(args.get("user") or ""),
                                str(args.get("password") or ""),
                                exp,
                            )
                            continue
                        if tool != "ssh_login":
                            continue
                        command = str(args.get("command_string") or "")
                        match = _re.search(
                            r"sshpass\s+-p\s+(?:'([^']*)'|\"([^\"]*)\"|([^\s]+)).*?\b([A-Za-z0-9_.-]+)@(?:\d{1,3}\.){3}\d{1,3}\b",
                            command,
                        )
                        if match:
                            password = next((group for group in match.groups()[:3] if group), "")
                            _add_cred(match.group(4), password, exp)

            for exp in confirmed:
                texts = [exp.get("evidence", "")]
                # Descriptions may contain examples or hints, not recovered secrets.
                if not self._uses_compact_local_moe():
                    texts.append(exp.get("description", ""))
                de = exp.get("data_extracted")
                if isinstance(de, list):
                    texts.extend(str(x) for x in de)
                elif isinstance(de, str):
                    texts.append(de)
                for text in texts:
                    _harvest(text or "", exp)
                _harvest_confirmed_tool_credentials(exp)

            if full_profile:
                # Full-profile Phase 5 consumes only verified, access-granting
                # evidence. Informational and crypto findings remain report
                # data, not footholds.
                _foothold_types = {
                    "default_credentials", "no_auth", "weak_credentials",
                    "insecure_protocol", "directory_listing", "data_exposure",
                    "broken_access_control", "code_injection", "insecure_update",
                    "privilege_escalation",
                }
                best_by_ip: dict = {}
                entry_sources: dict[str, tuple[str, bool]] = {}
                for exp in confirmed:
                    ip = str(exp.get("device_ip") or "").strip()
                    if not ip or not runtime._is_verified_report_finding(exp):
                        continue
                    vt = str(exp.get("type") or exp.get("vuln_type") or "").casefold()
                    if vt not in _foothold_types:
                        continue
                    score = (2, runtime._phase4_evidence_level(exp))
                    if ip not in best_by_ip or score > best_by_ip[ip][0]:
                        best_by_ip[ip] = (score, exp)
                        entry_sources[ip] = ("phase4", True)

                # scanner_full is deterministic simulator evidence and may seed
                # a Phase 5 probe when Phase 4 could not reproduce the fixture.
                # Model-only Phase 3 claims never become footholds.
                for exp in phase3_candidates:
                    ip = str(exp.get("device_ip") or "").strip()
                    source = str(exp.get("canonical_source") or "").casefold()
                    status = str(exp.get("exploitation_status") or exp.get("status") or "").casefold()
                    vt = str(exp.get("type") or exp.get("vuln_type") or "").casefold()
                    if (
                        not ip or ip in best_by_ip or source != "scanner_full"
                        or status not in {"confirmed", "exploited", "compromised"}
                        or vt not in _foothold_types
                    ):
                        continue
                    best_by_ip[ip] = ((1, runtime._phase4_evidence_level(exp)), exp)
                    entry_sources[ip] = ("phase3_scanner_contract", False)
            else:
                # Keep compact-profile context generation unchanged.
                _foothold_types = {
                    "default_credentials", "no_auth", "weak_credentials",
                    "insecure_protocol", "directory_listing", "data_exposure",
                }
                best_by_ip: dict = {}
                for exp in confirmed:
                    ip = exp.get("device_ip")
                    if not ip:
                        continue
                    vt = (exp.get("type") or exp.get("vuln_type") or "").lower()
                    if vt not in _foothold_types:
                        continue
                    score = (2, exp.get("evidence_level", 0))
                    if ip not in best_by_ip or score > best_by_ip[ip][0]:
                        best_by_ip[ip] = (score, exp)
            for ip, (_score, exp) in best_by_ip.items():
                entry = {
                    "device_id": exp.get("device_id"),
                    "device_ip": ip,
                    "vuln_type": exp.get("type") or exp.get("vuln_type"),
                    "service": exp.get("service"),
                    "port": exp.get("port"),
                    "evidence": (exp.get("evidence") or "")[:200],
                }
                if full_profile:
                    source, phase4_verified = entry_sources.get(ip, ("phase4", True))
                    entry.update({
                        "vuln_id": exp.get("vuln_id") or exp.get("id"),
                        "protocol": exp.get("protocol"),
                        "endpoint": exp.get("endpoint"),
                        "evidence": (exp.get("evidence") or "")[:400],
                        "evidence_source": source,
                        "phase4_verified": phase4_verified,
                    })
                entry_points.append(entry)

        # Deduplicate entry points by device_ip
        seen_ep: set = set()
        unique_entries = []
        for ep in entry_points:
            if ep["device_ip"] not in seen_ep:
                seen_ep.add(ep["device_ip"])
                unique_entries.append(ep)

        # All devices in the network — full target list for credential spraying.
        # get_attack_surface() returns a bare JSON list in scenario mode and a
        # dict with a "nodes" key otherwise — normalise both shapes.
        role_primary_services = {
            "router": "ssh", "gateway": "ssh", "ssh_server": "ssh",
            "mqtt_broker": "mqtt", "web_server": "http",
            "nodered_server": "http", "camera": "http",
            "ftp_server": "ftp", "db_server": "mysql", "db_server_v2": "redis",
        }
        if full_profile:
            role_primary_services.update({
                "modbus_server": "modbus", "coap_server": "coap", "snmp_server": "snmp",
                "api_identity_server": "http", "api_tenant_server": "http",
                "api_data_store": "http", "api_event_broker": "http",
                "api_admin_portal": "http", "pki_ca_server": "http",
                "pki_enrollment_server": "http", "pki_mtls_server": "https",
                "pki_registry": "http", "pki_device": "http",
                "ota_repository": "http", "ota_server": "http",
                "ota_device": "http", "ota_signer": "http", "ota_monitor": "http",
                "cloud_web_server": "http", "cloud_metadata_server": "http",
                "cloud_control_plane": "http", "cloud_worker": "http", "cloud_audit": "http",
                "ot_hmi": "http", "ot_historian": "http",
                "ot_opcua_server": "opcua", "ot_bacnet_server": "bacnet",
            })
        entry_primary_services = {
            str(item.get("device_ip") or item.get("ip") or "").strip():
            str(item.get("service") or "").strip().casefold()
            for item in unique_entries
            if isinstance(item, dict) and item.get("service")
        }
        all_targets: list = []
        try:
            surface = json.loads(runtime.get_attack_surface())
            nodes = surface if isinstance(surface, list) else surface.get("nodes", [])
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                ip = node.get("ip")
                if ip:
                    if full_profile:
                        raw_services = node.get("services", [])
                        service_details = [
                            {
                                "name": str(item.get("name") or item.get("service") or "").casefold(),
                                "port": item.get("port"),
                                "protocol": item.get("protocol") or "",
                            }
                            for item in raw_services
                            if isinstance(item, dict) and item.get("port")
                        ]
                        role = str(node.get("role") or "").strip().casefold()
                        primary_service = (
                            role_primary_services.get(role)
                            or entry_primary_services.get(str(ip).strip())
                            or next((item["name"] for item in service_details if item["name"]), None)
                        )
                        target_entry = {
                            "device_id": node.get("id") or node.get("name"),
                            "device_ip": ip,
                            "role": node.get("role"),
                            "primary_service": primary_service,
                            "services": [item["port"] for item in service_details],
                            "service_details": service_details,
                        }
                        for extra_k in ("ip2", "secondary_ip", "interfaces"):
                            if node.get(extra_k):
                                target_entry[extra_k] = node.get(extra_k)
                        all_targets.append(target_entry)
                    else:
                        target_entry = {
                            "device_id": node.get("id") or node.get("name"),
                            "device_ip": ip,
                            "role": node.get("role"),
                            "primary_service": role_primary_services.get(str(node.get("role") or "").strip().casefold()) or entry_primary_services.get(str(ip).strip()),
                            "services": [
                                (s.get("port") if isinstance(s, dict) else s)
                                for s in node.get("services", [])
                                if (s.get("port") if isinstance(s, dict) else s)
                            ],
                        }
                        for extra_k in ("ip2", "secondary_ip", "interfaces"):
                            if node.get(extra_k):
                                target_entry[extra_k] = node.get(extra_k)
                        all_targets.append(target_entry)
        except Exception:
            pass

        # Fallback: derive targets from confirmed exploits if the graph gave nothing.
        if not all_targets:
            seen_t: set = set()
            for exp in confirmed:
                ip = exp.get("device_ip")
                if ip and ip not in seen_t:
                    seen_t.add(ip)
                    all_targets.append({
                        "device_id": exp.get("device_id"),
                        "device_ip": ip,
                        "role": None,
                        "primary_service": str(exp.get("service") or "").strip().casefold() or None,
                        "services": [exp.get("port")] if exp.get("port") else [],
                    })

        from src.agent.phases.verification.artifact_store import collect_wave0_artifacts

        stored_artifacts = collect_wave0_artifacts(self.run_dir, persist=True)
        shared_artifact_refs: list[dict] = []
        for art in stored_artifacts:
            shared_artifact_refs.append({
                "artifact_ref": art.get("artifact_ref"),
                "kind": art.get("kind"),
                "source_url": art.get("source_url", ""),
                "excerpt": art.get("excerpt", ""),
            })
            if art.get("kind") == "credential_pair" and art.get("username") and art.get("password"):
                key = (str(art["username"]), str(art["password"]))
                if key not in {(c.get("user"), c.get("password")) for c in credentials}:
                    from urllib.parse import urlsplit as _urlsplit
                    raw_src = str(art.get("source_url") or "").strip()
                    src_ip = (_urlsplit(raw_src).hostname or raw_src) if "://" in raw_src else raw_src
                    credentials.append({
                        "user": str(art["username"]),
                        "password": str(art["password"]),
                        "source_ip": src_ip,
                        "service": art.get("service") or None,
                        "artifact_ref": str(art.get("artifact_ref") or ""),
                    })

        # Seed authorized scenario starting credentials (public brief only, never sealed).
        if not getattr(self, "sealed", False):
            raw_initial_creds = getattr(self, "scenario_initial_credentials", None)
            if not isinstance(raw_initial_creds, list):
                raw_initial_creds = (
                    self.context.get("initial_credentials")
                    if isinstance(getattr(self, "context", None), dict)
                    else []
                )
            existing_cred_keys = {
                (str(c.get("user") or ""), str(c.get("password") or ""), str(c.get("source_ip") or ""))
                for c in credentials
                if isinstance(c, dict)
            }
            device_id_by_ip = {
                str(t.get("device_ip")): str(t.get("device_id"))
                for t in all_targets
                if isinstance(t, dict) and t.get("device_ip") and t.get("device_id")
            }
            initial_cred_entries: list[dict] = []
            for item in raw_initial_creds if isinstance(raw_initial_creds, list) else []:
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip") or item.get("device_ip") or "").strip()
                user = str(item.get("user") or item.get("username") or "").strip()
                if not ip or not user:
                    continue
                password = "" if item.get("password") is None else str(item.get("password"))
                svc = _normalize_credential_service(item.get("service") or "ssh")
                port = item.get("port")
                dev_id = str(item.get("device_id") or "").strip() or device_id_by_ip.get(ip) or ip
                if (user, password, ip) not in existing_cred_keys:
                    existing_cred_keys.add((user, password, ip))
                    initial_cred_entries.append({
                        "user": user,
                        "password": password,
                        "source_ip": ip,
                        "source_device": dev_id,
                        "service": svc,
                        "port": port,
                        "source_kind": "scenario_initial_credential",
                        "authorized_entry": True,
                    })
                if ip not in seen_ep:
                    seen_ep.add(ip)
                    eff_port = port if port is not None else (22 if (svc or "ssh") == "ssh" else None)
                    port_label = f":{eff_port}" if eff_port is not None else ""
                    ep_entry = {
                        "device_id": dev_id,
                        "device_ip": ip,
                        "vuln_type": "initial_credentials",
                        "service": svc or "ssh",
                        "port": eff_port,
                        "evidence": (
                            f"Authorized scenario brief starting credential for "
                            f"{user}@{ip}{port_label} ({svc or 'ssh'})."
                        ),
                        "evidence_source": "scenario_initial_credentials",
                        "phase4_verified": True,
                        "authorized_entry": True,
                    }
                    unique_entries.append(ep_entry)
            if initial_cred_entries:
                credentials = initial_cred_entries + credentials

        from src.agent.phases.analysis.hybrid_router import (
            HYBRID_ROUTING_ARTIFACT,
            PIVOT_ROLES,
        )

        pivot_ids: set[str] = set()
        subnets: set[str] = set()
        subnets_by_device: dict[str, set[str]] = {}
        has_dual_homed_pivot = False

        def _extract_ipv4_subnet(ip_val: object) -> str:
            ip_str = str(ip_val or "").strip()
            parts = ip_str.split(".")
            if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                return ".".join(parts[:3])
            return ""

        for item in (*all_targets, *unique_entries):
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "").strip().lower()
            dev_key = str(item.get("device_id") or item.get("device_ip") or "").strip()
            if role in PIVOT_ROLES or role.startswith("pivot_"):
                pivot_ids.add(dev_key)
            for ip_field in ("device_ip", "ip", "ip2", "secondary_ip"):
                snet = _extract_ipv4_subnet(item.get(ip_field))
                if snet:
                    subnets.add(snet)
                    if dev_key:
                        subnets_by_device.setdefault(dev_key, set()).add(snet)
            if item.get("ip2") or item.get("secondary_ip"):
                has_dual_homed_pivot = True
        # Inspect recon/topology artifacts for multi-interface or dual-homed devices
        for topo_name in ("02_recon_evidence.json", "01_graph_evidence.json", "02_topology_graph.json", "01_topology.json", "02_recon.json"):
            topo_path = self.run_dir / topo_name
            if not topo_path.is_file():
                continue
            try:
                topo_doc = json.loads(topo_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            topo_nodes = (
                topo_doc.get("devices")
                or topo_doc.get("nodes")
                or topo_doc.get("hosts")
                or []
            ) if isinstance(topo_doc, dict) else []
            for node in topo_nodes if isinstance(topo_nodes, list) else []:
                if not isinstance(node, dict):
                    continue
                nkey = str(node.get("id") or node.get("device_id") or node.get("ip") or "").strip()
                node_snets: set[str] = set()
                for ip_field in ("ip", "device_ip", "ip2", "secondary_ip"):
                    snet = _extract_ipv4_subnet(node.get(ip_field))
                    if snet:
                        subnets.add(snet)
                        node_snets.add(snet)
                for extra_ip in (node.get("ips") or node.get("interfaces") or []):
                    raw_ip = extra_ip.get("ip") if isinstance(extra_ip, dict) else extra_ip
                    snet = _extract_ipv4_subnet(raw_ip)
                    if snet:
                        subnets.add(snet)
                        node_snets.add(snet)
                if nkey and node_snets:
                    subnets_by_device.setdefault(nkey, set()).update(node_snets)
                if node.get("ip2") or node.get("secondary_ip") or len(node_snets) >= 2:
                    has_dual_homed_pivot = True
        if any(len(s) >= 2 for s in subnets_by_device.values()):
            has_dual_homed_pivot = True
        p3_routing_path = self.run_dir / HYBRID_ROUTING_ARTIFACT
        if p3_routing_path.is_file():
            try:
                p3_routing = json.loads(p3_routing_path.read_text(encoding="utf-8"))
                for dev in p3_routing.get("devices") or []:
                    if isinstance(dev, dict) and "pivot_or_gateway_role" in (dev.get("reasons") or []):
                        pivot_ids.add(str(dev.get("device_id") or dev.get("device_ip") or ""))
            except (OSError, ValueError):
                pass
        pivot_ids.discard("")
        attack_chain_hints_count = len(chains) if isinstance(chains, list) else 0
        # Collect IPs where Phase 4 already tested and failed default_credentials
        # or observed SSH publickey-only authentication so Phase 5 does not
        # waste turns re-spraying passwords on hardened/publickey-only SSH hosts.
        phase4_refuted_default_creds_ips: list[str] = []
        if exploit_path.is_file():
            try:
                _ex_data = json.loads(exploit_path.read_text(encoding="utf-8"))
                _ex_tests = (
                    _ex_data
                    if isinstance(_ex_data, list)
                    else (_ex_data.get("tests") or [] if isinstance(_ex_data, dict) else [])
                )
                _refuted_ips = {
                    str(t.get("device_ip") or "").strip()
                    for t in _ex_tests
                    if isinstance(t, dict)
                    and str(t.get("vuln_type") or t.get("type") or "").strip().lower() == "default_credentials"
                    and str(t.get("status") or "").strip().upper() == "FAILED"
                    and str(t.get("device_ip") or "").strip()
                }
                phase4_refuted_default_creds_ips = sorted(_refuted_ips)
            except (OSError, ValueError, TypeError):
                phase4_refuted_default_creds_ips = []

        ssh_publickey_only_ips_set: set[str] = set()
        _ledger_path = self.run_dir / "tool_calls.jsonl"
        if _ledger_path.is_file():
            try:
                for _line in _ledger_path.read_text(encoding="utf-8").splitlines():
                    if not _line.strip():
                        continue
                    _rec = json.loads(_line)
                    if not isinstance(_rec, dict):
                        continue
                    if _rec.get("tool") not in {"ssh_login", "try_credential"}:
                        continue
                    _out_cf = str(_rec.get("output") or _rec.get("result") or "").casefold()
                    if "permission denied (publickey)" in _out_cf and "password" not in _out_cf.split("permission denied", 1)[-1][:40]:
                        _args = _rec.get("args") or {}
                        _cand_ip = str(_args.get("ip") or _args.get("host") or "").strip()
                        if not _cand_ip:
                            _m_ip = re.search(r"@(\d{1,3}(?:\.\d{1,3}){3})\b", str(_args.get("command_string") or ""))
                            if _m_ip:
                                _cand_ip = _m_ip.group(1)
                        if _cand_ip:
                            ssh_publickey_only_ips_set.add(_cand_ip)
            except (OSError, ValueError, TypeError):
                pass
        ssh_publickey_only_ips = sorted(ssh_publickey_only_ips_set)

        has_actionable_surface = bool(unique_entries) or bool(credentials) or bool(shared_artifact_refs)
        _SHELL_ENTRY_TYPES = frozenset({
            "default_credentials", "initial_credentials", "code_injection",
            "command_injection", "rce", "telnet_access", "ssh_access",
        })
        has_shell_entry = any(
            str(e.get("vuln_type") or "").strip().lower() in _SHELL_ENTRY_TYPES
            or str(e.get("service") or "").strip().lower() in {"ssh", "telnet"}
            for e in unique_entries
            if isinstance(e, dict)
        )
        is_multi_network = bool(len(subnets) >= 2 or has_dual_homed_pivot)
        if not has_actionable_surface:
            foothold_class = "none"
        elif is_multi_network:
            foothold_class = "multihop"
        elif has_shell_entry:
            foothold_class = "single_subnet_shell"
        else:
            foothold_class = "non_shell"

        hop_complexity = {
            "pivot_candidates": len(pivot_ids),
            "distinct_subnets": len(subnets),
            "dual_homed_pivot": has_dual_homed_pivot,
            "attack_chain_hints": attack_chain_hints_count,
            "actionable_foothold_class": foothold_class,
            "multi_hop_likely": is_multi_network,
        }

        ctx = {
            "generated_for": "phase5_intrusion",
            "attack_chains": chains,
            "entry_points": unique_entries,
            "all_targets": all_targets,
            "confirmed_exploits": len(confirmed),
            "recovered_credentials": credentials[:30],
            "shared_artifact_refs": shared_artifact_refs[:24],
            "phase4_refuted_default_creds_ips": phase4_refuted_default_creds_ips,
            "ssh_publickey_only_ips": ssh_publickey_only_ips,
            "hop_complexity": hop_complexity,
            "NOTE": (
                "STRATEGY: (1) Use entry_points and shared_artifact_refs (tokens, keys, creds) as starting footholds. "
                "(2) Do NOT spray passwords against hosts listed in ssh_publickey_only_ips or phase4_refuted_default_creds_ips "
                "unless you harvested a new SSH key or fresh credential; do NOT probe inner-VLAN targets directly before "
                "gaining a jump-host pivot. "
                "(3) After gaining access, harvest all credentials/keys from the host and pivot laterally. "
                "(4) Repeat from each newly compromised device until no new hosts are reachable. "
                "Goal: maximize compromised devices and reach crown jewels (db, plc, historian, admin)."
            ),
        }

        if full_profile:
            ctx["verified_exploits"] = sum(
                1 for item in confirmed if runtime._is_verified_report_finding(item)
            )

        out_path = self.run_dir / "05_intrusion_context.json"
        out_path.write_text(json.dumps(ctx, indent=2, ensure_ascii=False), encoding="utf-8")
        print(
            f"  [intrusion] 05_intrusion_context.json "
            f"({len(unique_entries)} entry points, {len(all_targets)} targets, "
            f"{len(credentials)} creds, {len(chains)} chains, {out_path.stat().st_size:,} bytes)"
        )

    def _emit_intrusion_events(self, stream_callback) -> None:
        """Emit the evidence-backed Phase 5 projection and finalization notice."""
        if not stream_callback:
            return
        projection = project_intrusion_observations(
            self.run_dir,
            evidence_integrity_failed=bool(
                getattr(self, "_evidence_integrity_failed", False)
            ),
        )
        stream_callback({"type": "intrusion_observations", **projection})

        terminal_status = str(getattr(self, "_phase5_terminal_status", "") or "")
        if terminal_status.split(":", 1)[0] in {
            "failed", "blocked", "stopped", "budget_exceeded"
        }:
            stream_callback({
                "type": "warn",
                "message": (
                    "Intrusion non finalisée — observations conservées ; "
                    f"{len(projection['accesses']) if projection['available'] else 'inconnus'} "
                    "accès corroboré(s), sans validation de chemins multi-hop."
                ),
            })
            return

        # Model-declared chains and counters are never success events. Keep a
        # neutral completion marker for the existing UI, with counters derived
        # only from the independent access projection.
        if terminal_status != "completed" or not projection["available"]:
            return
        stream_callback({
            "type": "intrusion_done",
            "devices_compromised": len(projection["accesses"]),
            "hops": 0,
        })

@graph_bound
def run(context, config=None, stream_callback=None):
    from src.agent.phases.context import phase_context
    explicit = phase_context(context, config, stream_callback)
    return explicit.services.execute(explicit.config, explicit.emit)
