"""Recon phase: common execution and evidence handling."""
from __future__ import annotations
from src.agent.core.graph_context import graph_bound
from collections.abc import Callable
import ipaddress
import json
import os
import re
import subprocess
import logging
from src.agent.core import runtime
from src.agent.core.executor import RunStopped, check_execution_limits
from src.agent.phases.intrusion.scope import _intrusion_scope_violation


log = logging.getLogger(__name__)


def expand_port_spec(spec: str) -> set[int]:
    """Expand common nmap comma/range syntax into a coverage set."""
    result: set[int] = set()
    for token in str(spec).replace(" ", ",").split(","):
        token = token.strip()
        if not token:
            continue
        token = re.sub(r"^[TtUu]:", "", token)
        if token == "-":
            result.update(range(1, 65536))
            continue
        try:
            if "-" in token:
                start, end = (int(part) for part in token.split("-", 1))
                if 1 <= start <= end <= 65535:
                    result.update(range(start, end + 1))
            else:
                port = int(token)
                if 1 <= port <= 65535:
                    result.add(port)
        except ValueError:
            continue
    return result


class ReconPhase:
    """Phase operations using the shared run state; no independent lifecycle."""

    @graph_bound
    def _build_recon_evidence_projection(self) -> dict:
        """Project raw Recon tool evidence into a compact, lossless-sidecar ledger."""
        devices: dict[str, dict] = {}
        source_issues = []
        log_path = self.run_dir / "tool_calls.jsonl"
        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                try:
                    entry = json.loads(line)
                except (TypeError, ValueError, json.JSONDecodeError):
                    source_issues.append("Malformed ledger record")
                    continue
                if not isinstance(entry, dict):
                    source_issues.append("Non-object ledger record")
                    continue
                if entry.get("phase") not in (None, 2, "2"):
                    continue
                tool = entry.get("tool", "")
                args = entry.get("args", {}) or {}
                if not isinstance(args, dict):
                    source_issues.append("Invalid tool arguments")
                    continue
                raw_result = entry.get("result", "")
                try:
                    payload = json.loads(raw_result) if isinstance(raw_result, str) else raw_result
                except (TypeError, ValueError, json.JSONDecodeError):
                    payload = {}
                    if tool in {"arp_scan", "nmap_scan", "nmap_discovery"}:
                        source_issues.append("Invalid scan result")
                stdout = str(payload.get("stdout", "")) if isinstance(payload, dict) else ""
                if tool in {"arp_scan", "nmap_scan", "nmap_discovery"} and not isinstance(payload, dict):
                    source_issues.append("Non-object scan result")
                    continue

                if tool == "arp_scan" and isinstance(payload, dict):
                    hosts = payload.get("hosts", [])
                    if not isinstance(hosts, list):
                        source_issues.append("Invalid discovery host list")
                        continue
                    for host in hosts:
                        if not isinstance(host, dict):
                            source_issues.append("Invalid discovery host")
                            continue
                        ip = str(host.get("ip", "")).strip()
                        if not ip:
                            continue
                        row = devices.setdefault(ip, {
                            "ip": ip, "device": "", "sources": [],
                            "open_ports": [], "services": [], "failures": [],
                        })
                        row["mac"] = host.get("mac", "")
                        row["vendor"] = host.get("vendor", "")
                        row["sources"].append("arp_scan")

                discovered_ips = []
                if tool == "nmap_discovery":
                    discovered_ips = re.findall(
                        r"Nmap scan report for (?:[^\n(]+ \()?((?:\d{1,3}\.){3}\d{1,3})",
                        stdout,
                    )
                for ip in discovered_ips:
                    row = devices.setdefault(ip, {
                        "ip": ip, "device": "", "sources": [],
                        "open_ports": [], "services": [], "failures": [],
                    })
                    row["sources"].append("nmap_discovery")

                if tool == "nmap_scan":
                    target = str(args.get("target", "")).strip()
                    if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", target):
                        continue
                    row = devices.setdefault(target, {
                        "ip": target, "device": "", "sources": [],
                        "open_ports": [], "services": [], "failures": [],
                    })
                    row["sources"].append("nmap_scan")
                    for match in re.finditer(
                        r"(?m)^(\d+)/(tcp|udp)[ \t]+open[ \t]+(\S+)"
                        r"(?:[ \t]+(.*))?$",
                        stdout,
                    ):
                        port = int(match.group(1))
                        protocol = match.group(2)
                        service = match.group(3)
                        version = (match.group(4) or "").strip()
                        if port not in row["open_ports"]:
                            row["open_ports"].append(port)
                        observation = {
                            "port": port, "protocol": protocol,
                            "service": service, "version": version,
                        }
                        if observation not in row["services"]:
                            row["services"].append(observation)
                    if isinstance(payload, dict) and payload.get("return_code") not in (None, 0):
                        row["failures"].append(str(payload.get("stderr") or "scan failed"))

        try:
            from src.agent.core.graph_context import current_graph_context
            nodes = (current_graph_context().scenario_topology or {}).get("nodes", [])
            names = {str(node.get("ip")): node.get("id", "") for node in nodes}
        except Exception:
            names = {}
        for ip, row in devices.items():
            row["device"] = names.get(ip, row.get("device", ""))
            row["sources"] = sorted(set(row["sources"]))
            row["open_ports"] = sorted(set(row["open_ports"]))

        for ip in list(devices):
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                source_issues.append("Invalid observed IP")
                del devices[ip]
        rows = sorted(devices.values(), key=lambda item: ipaddress.ip_address(item["ip"]))
        def _ports_label(row: dict) -> str:
            if row["open_ports"]:
                return ",".join(str(port) for port in row["open_ports"])
            sources = set(row.get("sources", []))
            if "nmap_scan" in sources:
                if sources.intersection({"arp_scan", "nmap_discovery"}):
                    return "no open ports observed"
                return "unreachable"
            if sources.intersection({"arp_scan", "nmap_discovery"}):
                return "not service-scanned"
            return "unreachable"

        markdown_rows = [
            "| {device} | {ip} | {ports} | {services} |".format(
                device=row.get("device") or "undocumented",
                ip=row["ip"],
                ports=_ports_label(row),
                services=", ".join(
                    f"{service['service']}:{service['port']}"
                    + (f" {service['version']}" if service["version"] else "")
                    for service in row["services"]
                ) or "none observed",
            )
            for row in rows
        ]
        from .profiler import classify_host_profile, profile_devices

        for row in rows:
            row["host_profile"] = classify_host_profile(row)
        host_profiles = profile_devices(rows)
        if isinstance(getattr(self, "context", None), dict):
            self.context["host_profiles"] = host_profiles

        projection = {
            "schema_version": "1",
            "source_issues": source_issues,
            "source": "tool_calls.jsonl",
            "device_count": len(rows),
            "devices": rows,
            "host_profiles": host_profiles,
            "markdown_service_rows": markdown_rows,
            "note": (
                "Deterministic evidence projection; raw outputs remain in tool_calls.jsonl. "
                "Unobserved services are not proven absent."
            ),
        }
        (self.run_dir / "02_recon_evidence.json").write_text(
            json.dumps(projection, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return projection

    def _render_recorded_recon(self) -> str:
        from .rendering import render_recon
        progress = getattr(self, "_recon_progress", lambda: {})()
        return render_recon(self._build_recon_evidence_projection(), progress)

    def _finalize_recorded_recon(self, config, tools) -> bool:
        """One local save through the existing coverage and transaction guards."""
        if self._stop_event is not None and self._stop_event.is_set():
            return False
        if not getattr(self, "_recon_progress", lambda: {})().get("ready_to_save"):
            return False
        save = next((t["function"] for t in tools if t["name"] == "save_deliverable"), None)
        if save is None:
            return False
        try:
            result = json.loads(save(filename=config.deliverable_file, content="Recorded reconnaissance observations."))
        except (ValueError, OSError, TypeError):
            return False
        return isinstance(result, dict) and not result.get("error") and self._validator(config.validator)(config.deliverable_file)[0]

    @graph_bound
    def _reconcile_phase2_attack_surface(self, projection: dict | None = None) -> dict:
        """Promote Phase 2 service observations into the Phase 3 scenario graph.

        Public benchmark topologies can contain deliberately novel roles. The
        graph loader must not guess their services from the role name, but the
        deterministic Phase 2 ledger already contains observed IP/port facts.
        Merge those facts into the declared role services: Nmap labels can be
        incomplete or uncertain, while the topology remains the coverage floor.
        """
        if self.scenario_id is None or self.target_network is not None:
            return {"status": "not_applicable"}

        if projection is None:
            projection_path = self.run_dir / "02_recon_evidence.json"
            try:
                projection = json.loads(projection_path.read_text(encoding="utf-8"))
            except (OSError, TypeError, ValueError, json.JSONDecodeError):
                return {"status": "missing_projection"}
        if not isinstance(projection, dict):
            return {"status": "invalid_projection"}

        from src.agent.core.graph_context import current_graph_context

        topology = current_graph_context().scenario_topology or {}
        nodes = topology.get("nodes", [])
        if not isinstance(nodes, list):
            return {"status": "missing_topology"}

        observed_by_ip = {
            str(row.get("ip")): row
            for row in projection.get("devices", [])
            if isinstance(row, dict) and str(row.get("ip", "")).strip()
        }
        reconciled: list[str] = []
        unresolved: list[str] = []

        for node in nodes:
            if not isinstance(node, dict):
                continue
            node_id = str(node.get("id", ""))
            ip = str(node.get("ip", ""))
            row = observed_by_ip.get(ip)
            observed_services = list(node.get("services") or [])
            if row:
                observed_services.extend(row.get("services") or [])
            normalized_services: list[dict] = []
            seen_services: dict[tuple[int, str, str], dict] = {}
            for service in observed_services:
                if not isinstance(service, dict):
                    continue
                try:
                    port = int(service.get("port"))
                except (TypeError, ValueError):
                    continue
                raw_original = str(
                    service.get("service") or service.get("name") or "unknown"
                ).strip().casefold()
                protocol = str(service.get("protocol") or "tcp").casefold()
                version = str(service.get("version") or "")
                # Under transparent NetMon NAT redirect, Nmap probes to closed monitored
                # OT/IoMT ports receive SYN-ACK from the proxy then immediate close when
                # upstream refuses, reporting phantom "tcpwrapped" with empty version.
                if (
                    os.environ.get("LANCE_NETMON_ENABLED") == "1"
                    and protocol == "tcp"
                    and port in {104, 502, 1502, 1883, 2575, 4242, 4840, 5020, 8042, 11112}
                    and raw_original == "tcpwrapped"
                    and not version.strip()
                ):
                    continue
                service_uncertain = (
                    bool(service.get("service_uncertain"))
                    or raw_original.endswith("?")
                    or raw_original in {"unknown", "tcpwrapped"}
                )
                raw_name = raw_original.rstrip("?").strip()
                name = runtime.SERVICE_ALIASES.get(raw_name, raw_name)
                key = (port, protocol, name)
                if key in seen_services:
                    # Declared services are the coverage floor, but must not
                    # discard a version or uncertainty marker observed on the same endpoint.
                    if version.strip():
                        seen_services[key]["version"] = version
                    if service_uncertain:
                        seen_services[key]["service_uncertain"] = True
                    if raw_original and not seen_services[key].get("service_raw"):
                        seen_services[key]["service_raw"] = raw_original
                    continue
                normalized = {
                    "name": name,
                    "service_raw": raw_original,
                    "service_uncertain": service_uncertain,
                    "port": port,
                    "protocol": protocol,
                    "version": version,
                    "source": "phase2_recon",
                }
                seen_services[key] = normalized
                normalized_services.append(normalized)

            if normalized_services:
                normalized_services.sort(
                    key=lambda item: (item["port"], item["protocol"], item["name"])
                )
                node["services"] = normalized_services
                reconciled.append(node_id)
            elif not node.get("services"):
                unresolved.append(node_id)

        result = {
            "status": "reconciled",
            "declared_nodes": len([node for node in nodes if isinstance(node, dict)]),
            "observed_nodes": len(observed_by_ip),
            "reconciled_nodes": sorted(reconciled),
            "unresolved_nodes": sorted(unresolved),
        }
        log.info(
            "Phase 2 surface reconciliation: %d nodes updated, %d unresolved",
            len(reconciled), len(unresolved),
        )
        return result

    def _discover_attack_surface(
        self,
        target_network: str,
        stream_callback: Callable[[dict], None] | None = None,
    ) -> list[dict]:
        """Discovery/blind mode: nmap-scan the target network to build the
        Phase 3 device surface.

        In blind mode there is no pre-defined topology, so Phase 3 would
        otherwise have zero devices. This actively scans the network and
        excludes the pipeline host's own IPs so the master VM never scans
        itself (avoids polluting the surface with infrastructure hosts).
        """
        tcp_port_services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http",
            443: "https", 1880: "http", 1883: "mqtt", 2575: "hl7", 3000: "http",
            3306: "mysql", 4242: "dicom", 502: "modbus", 4840: "opcua",
            5000: "http", 5432: "postgresql", 6379: "redis", 8000: "http",
            8042: "http", 8080: "http", 8081: "http", 8443: "https",
            8888: "http", 9000: "http", 9001: "mqtt", 9200: "http",
        }
        udp_port_services = {161: "snmp", 5683: "coap", 47808: "bacnet"}
        tcp_ports = ",".join(str(p) for p in sorted(tcp_port_services))
        udp_ports = ",".join(str(p) for p in sorted(udp_port_services))
        print(f"\n{'=' * 60}")
        print(f"PHASE 3a: DISCOVERY SCAN ({target_network})")
        print(f"{'=' * 60}\n")

        # Own IPs — the master VM must never appear as a target.
        local_ips = runtime.local_interface_ips()
        from src.agent.network_scope import is_ip_excluded, nmap_exclude_args

        excluded_ips = getattr(self, "excluded_ips", None) or []
        exclude_args = nmap_exclude_args(excluded_ips)

        tcp_cmd = ["nmap", "-Pn", "-sT", *exclude_args, "-p", tcp_ports, "--open", "-T4", "-oG", "-", *target_network.split()]
        udp_cmd = ["nmap", "-Pn", "-sU", *exclude_args, "-p", udp_ports, "--open", "-T4", "-oG", "-", *target_network.split()]
        try:
            tcp_proc = subprocess.run(tcp_cmd, capture_output=True, text=True, timeout=600)
            raw_sections = [("tcp", tcp_proc.stdout)]
            try:
                udp_proc = subprocess.run(udp_cmd, capture_output=True, text=True, timeout=600)
                if udp_proc.returncode == 0:
                    raw_sections.append(("udp", udp_proc.stdout))
                else:
                    log.warning("UDP discovery unavailable: %s", udp_proc.stderr.strip()[:300])
            except (OSError, subprocess.SubprocessError) as exc:
                log.warning("UDP discovery unavailable: %s", exc)
        except (OSError, subprocess.SubprocessError) as e:
            log.error("Discovery nmap failed: %s", e)
            return []

        try:
            scans_dir = self.run_dir / "03_scans"
            scans_dir.mkdir(parents=True, exist_ok=True)
            discovery_log = "\n".join(
                f"### {protocol.upper()} DISCOVERY\n{output}"
                for protocol, output in raw_sections
            )
            (scans_dir / "_discovery.txt").write_text(discovery_log, encoding="utf-8")
        except OSError:
            pass

        discovered: dict[str, dict] = {}
        for _scan_protocol, raw in raw_sections:
            for line in raw.splitlines():
                # Greppable line: "Host: <ip> (<name>)\tPorts: 22/open/tcp//ssh///, ..."
                if not line.startswith("Host:") or "Ports:" not in line:
                    continue
                ip = line.split()[1]
                if ip in local_ips or is_ip_excluded(ip, excluded_ips):
                    continue
                host = discovered.setdefault(ip, {"id": ip, "ip": ip, "type": "host", "services": []})
                existing = {(item["port"], item.get("protocol", "tcp")) for item in host["services"]}
                for entry in line.split("Ports:", 1)[1].split(","):
                    parts = entry.strip().split("/")
                    if len(parts) < 3 or parts[1] != "open":
                        continue
                    try:
                        port = int(parts[0])
                    except ValueError:
                        continue
                    protocol = parts[2] or "tcp"
                    key = (port, protocol)
                    if key in existing:
                        continue
                    names = udp_port_services if protocol == "udp" else tcp_port_services
                    host["services"].append({
                        "name": names.get(port, "unknown"),
                        "port": port,
                        "protocol": protocol,
                    })
                    existing.add(key)
        surface = [host for host in discovered.values() if host["services"]]
        if surface:
            from .profiler import profile_devices

            profiles = profile_devices(surface)
            for host in surface:
                profile = profiles.get(host["ip"])
                if profile:
                    host["device_profile"] = profile
            if isinstance(getattr(self, "context", None), dict):
                existing_profiles = self.context.get("host_profiles")
                if isinstance(existing_profiles, dict):
                    existing_profiles.update(profiles)
                else:
                    self.context["host_profiles"] = profiles

        print(f"  Discovered {len(surface)} host(s) with open ports on {target_network}")
        if not surface:
            log.warning("Discovery scan of %s found no hosts with open ports", target_network)
        if stream_callback:
            ips = ", ".join(h["ip"] for h in surface) or "none"
            stream_callback({
                "type": "tool_result",
                "name": "discovery_scan",
                "result": f"Discovered {len(surface)} host(s): {ips}",
            })
        return surface

    @staticmethod
    def _recon_scan_plan(nodes: list) -> list[dict]:
        """Return the minimum per-device port coverage required from Recon."""
        plan = []
        for node in nodes:
            ip = node.get("ip", "")
            if not ip:
                continue
            role = node.get("role") or node.get("type") or "unknown"
            plan.append({
                "target": ip,
                "ports": runtime.DEVICE_DEFAULT_PORTS.get(role, runtime.DEFAULT_PORTS),
                "skip_discovery": True,
                "device_id": node.get("id", ip),
                "role": role,
            })
        return sorted(plan, key=lambda item: ipaddress.ip_address(item["target"]))

    @classmethod
    def _build_nmap_groups(cls, nodes: list) -> str:
        """Return the minimum per-device port coverage table shown to Recon."""
        plan = cls._recon_scan_plan(nodes)
        if not plan:
            return ""

        lines = ["Minimum nmap coverage ledger — satisfy every row in any order:"]
        lines.append("")
        lines.append("| Row | Device | Role | target | minimum ports | recommended skip_discovery |")
        lines.append("|-----|--------|------|--------|---------------|----------------------------|")
        for call_n, item in enumerate(plan, 1):
            lines.append(
                f"| {call_n} | `{item['device_id']}` | `{item['role']}` | "
                f"`{item['target']}` | `{item['ports']}` | `true` |"
            )
        lines.append("")
        lines.append(
            f"Total: {len(plan)} devices requiring minimum port coverage. "
            "A wider scan or several complementary scans also satisfy a row."
        )
        return "\n".join(lines)

    @graph_bound
    def _apply_recon_tool_contract(
        self, tools: list[dict], nodes: list | None = None,
        require_baseline: bool = True,
    ) -> list[dict]:
        """Enforce Recon invariants without prescribing the model's strategy.

        All models receive the same non-mutating reconnaissance surface and may
        choose call order, repeat observations, split port ranges, widen scans,
        and use specialized probes.  The contract enforces only universal
        invariants: network scope, a discovery/read baseline, minimum per-device
        port coverage, and a non-empty validated deliverable at completion.

        ``nodes`` scopes the coverage ledger to a batch (sub-agent recon);
        ``None`` keeps the full topology ledger (single-agent recon).
        ``require_baseline`` is False for coverage batches: the discovery
        trio is a run-level requirement satisfied once by the sweep agent
        and rechecked globally at merge time.
        """
        supporting_names = {
            tool["name"]
            for group in (runtime.GRAPH_TOOLS, runtime.DELIVERABLE_TOOLS, runtime.SKILL_TOOLS)
            for tool in group
        } - {"search_history"}
        allowed_names = runtime.RECON_READ_ONLY_TOOL_NAMES | supporting_names
        selected = [tool for tool in tools if tool["name"] in allowed_names]

        from src.agent.core.graph_context import current_graph_context
        topology = current_graph_context().scenario_topology

        if nodes is None:
            nodes = (topology or {}).get("nodes", [])
        plan = self._recon_scan_plan(nodes)
        expected_scans: dict[str, dict] = {
            item["target"]: item for item in plan
        }
        covered_ports: dict[str, set[int]] = {}
        failed_ports: dict[str, set[int]] = {}
        completed_calls: set[str] = set()
        scan_cache: dict[str, str] = {}
        scan_failure_counts: dict[str, int] = {}
        discovery_failure_counts: dict[str, int] = {}
        strict_compact_completion = self._uses_compact_local_moe()
        target_subnets = [
            value for value in str(self.context.get("target_subnet", "")).split()
            if value
        ]
        # The master VM's own interface IPs sit inside the benchmark subnet but
        # are never audit targets. Exclude them from scope so the model is not
        # steered into wasting scans on the harness itself — mirrors the blind
        # discovery scanner's own-IP skip (local_interface_ips) above.
        own_interface_ips = set(runtime.local_interface_ips())
        from src.agent.network_scope import is_ip_excluded, to_excluded_networks

        excluded_ips = getattr(self, "excluded_ips", None) or []
        excluded_nets = to_excluded_networks(excluded_ips)

        def _in_scope(target: str, *, allow_nmap_cidr: bool = False) -> bool:
            try:
                candidate = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return False
            if not any(
                candidate.subnet_of(ipaddress.ip_network(cidr, strict=False))
                for cidr in target_subnets
            ):
                return False
            if candidate.num_addresses == 1 and str(candidate.network_address) in own_interface_ips:
                return False
            for excl in excluded_nets:
                if candidate.version == excl.version and candidate.overlaps(excl):
                    if candidate.subnet_of(excl) or not allow_nmap_cidr:
                        return False
            return True

        def _out_of_scope_argument(kwargs: dict, tool_name: str = "") -> str | None:
            """Return the first explicit IPv4/CIDR outside the declared scope."""
            target_fields = {"target", "host", "ip", "broker", "url"}
            allow_nmap_cidr = tool_name in {"nmap_discovery", "nmap_scan", "modbus_scan"}
            for field, value in kwargs.items():
                if field not in target_fields or value is None:
                    continue
                for match in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?", str(value)):
                    if not _in_scope(match, allow_nmap_cidr=(allow_nmap_cidr and field == "target")):
                        return match
            return None

        def _ports(spec: str) -> set[int]:
            return expand_port_spec(spec)

        def _succeeded(result: str) -> bool:
            if str(result).startswith("Error"):
                return False
            try:
                payload = json.loads(result)
            except (TypeError, ValueError, json.JSONDecodeError):
                return True
            if not isinstance(payload, dict):
                return True
            return not (
                payload.get("ok") is False
                or bool(payload.get("error"))
                or payload.get("status") == "ERROR"
                or payload.get("return_code") not in (None, 0)
            )

        def _discover_targets(result: str) -> None:
            """In blind mode, discovery results become the mandatory scan ledger."""
            if plan or getattr(self, "target_network", None) is None:
                return
            discovered: set[str] = set()
            try:
                payload = json.loads(result)
            except (TypeError, ValueError, json.JSONDecodeError):
                payload = {}
            for host in payload.get("hosts", []) if isinstance(payload, dict) else []:
                if isinstance(host, dict) and host.get("ip"):
                    discovered.add(str(host["ip"]))
            stdout = payload.get("stdout", "") if isinstance(payload, dict) else str(result)
            discovered.update(re.findall(
                r"Nmap scan report for (?:[^\s(]+ \()?((?:\d{1,3}\.){3}\d{1,3})\)?",
                stdout,
            ))
            for target in sorted(discovered):
                if not _in_scope(target):
                    continue
                expected_scans.setdefault(target, {
                    "target": target,
                    "ports": runtime.DEFAULT_PORTS,
                    "skip_discovery": True,
                    "device_id": target,
                    "role": "discovered",
                })

        def _missing_requirements() -> list[dict]:
            missing: list[dict] = []
            if require_baseline and "arp_scan" not in completed_calls:
                missing.append({"requirement": "local_discovery", "tool": "arp_scan"})
            for subnet in target_subnets:
                marker = f"nmap_discovery:{subnet}"
                if require_baseline and marker not in completed_calls:
                    missing.append({
                        "requirement": "subnet_discovery",
                        "target": subnet,
                        "tool": "nmap_discovery",
                    })
            if require_baseline and "read_phase1" not in completed_calls:
                missing.append({
                    "requirement": "phase1_context",
                    "filename": "01_graph_analysis.md",
                    "tool": "read_deliverable",
                })
            for target, item in expected_scans.items():
                required = _ports(item["ports"])
                absent = sorted(required - covered_ports.get(target, set()))
                if absent:
                    missing.append({
                        "requirement": "minimum_port_coverage",
                        "target": target,
                        "missing_ports": absent,
                        "suggested_tool": "nmap_scan",
                    })
            return missing

        def _progress() -> dict:
            """Return the authoritative Recon ledger after every tool result."""
            missing = _missing_requirements()
            targets = []
            for target, item in expected_scans.items():
                required = _ports(item["ports"])
                covered = covered_ports.get(target, set())
                targets.append({
                    "target": target,
                    "device_id": item.get("device_id", target),
                    "role": item.get("role", "unknown"),
                    "required_ports": sorted(required),
                    "covered_ports": sorted(required & covered),
                    "failed_ports": sorted(required & failed_ports.get(target, set())),
                    "missing_ports": sorted(required - covered),
                })
            return {
                "schema_version": "1",
                "completed": {
                    "local_discovery": "arp_scan" in completed_calls,
                    "subnet_discovery": all(
                        f"nmap_discovery:{subnet}" in completed_calls
                        for subnet in target_subnets
                    ),
                    "phase1_context": "read_phase1" in completed_calls,
                },
                "targets": targets,
                "missing_requirements": missing,
                "next_requirement": missing[0] if missing else None,
                "ready_to_save": not missing,
            }

        def _with_progress(
            result: str,
            *,
            cache_hit: bool = False,
            cache_reason: str = "",
        ) -> str:
            """Attach machine-readable progress without discarding tool evidence."""
            try:
                payload = json.loads(result)
            except (TypeError, ValueError, json.JSONDecodeError):
                payload = {"ok": True, "result": str(result)}
            if not isinstance(payload, dict):
                payload = {"ok": True, "result": payload}
            else:
                payload = dict(payload)
            payload["recon_progress"] = _progress()
            if cache_hit:
                payload["recon_cache"] = {
                    "hit": True,
                    "reason": cache_reason or "equivalent successful scan already executed",
                }
            return json.dumps(payload, ensure_ascii=False, default=str)

        # Caller-owned live contract, never inferred from model text or old files.
        self._recon_progress = _progress

        def _scan_signature(kwargs: dict) -> str:
            """Canonicalize an nmap request so argument ordering cannot evade cache."""
            normalized = dict(kwargs)
            normalized["target"] = str(kwargs.get("target", "")).strip()
            normalized["ports"] = sorted(_ports(str(kwargs.get("ports", ""))))
            scripts = kwargs.get("scripts")
            if scripts is not None:
                normalized["scripts"] = sorted({
                    value.strip() for value in str(scripts).split(",") if value.strip()
                })
            for key in ("skip_discovery", "udp_scan", "service_detection"):
                if key in normalized:
                    normalized[key] = bool(normalized[key])
            return json.dumps(normalized, sort_keys=True, ensure_ascii=False, default=str)

        def _error(kind: str, message: str, **extra) -> str:
            return _with_progress(json.dumps({
                "ok": False, "error_kind": kind, "error": message, **extra,
            }))

        def _guard(name: str, original_fn):
            def guarded(**kwargs):
                outside = _out_of_scope_argument(kwargs, tool_name=name)
                if outside is not None:
                    return _error(
                        "invalid_recon_target",
                        f"Out-of-scope Recon target: {outside}",
                        allowed_subnets=target_subnets,
                    )
                if (
                    strict_compact_completion
                    and name != "save_deliverable"
                    and not _missing_requirements()
                ):
                    return _error(
                        "recon_completion_required",
                        "Compact local Recon evidence is complete; only "
                        "save_deliverable is allowed now.",
                        allowed_tool="save_deliverable",
                    )

                if name == "arp_scan":
                    if kwargs:
                        return _error("invalid_recon_args", "arp_scan must be called without arguments")
                    result = original_fn(**kwargs)
                    if _succeeded(result):
                        completed_calls.add("arp_scan")
                    _discover_targets(result)
                    return _with_progress(result)

                if name == "nmap_discovery":
                    target = str(kwargs.get("target", ""))
                    result = original_fn(target=target)
                    matched_subnets = list(dict.fromkeys(
                        tok for tok in target.replace(",", " ").split()
                        if tok in target_subnets
                    ))
                    if _succeeded(result):
                        for subnet in matched_subnets:
                            completed_calls.add(f"nmap_discovery:{subnet}")
                    else:
                        for subnet in matched_subnets:
                            attempts = discovery_failure_counts.get(subnet, 0) + 1
                            discovery_failure_counts[subnet] = attempts
                            if attempts >= 2:
                                # Two failed/timed-out discovery probes on an
                                # isolated VLAN subnet are conclusive enough to
                                # record it as unreachable without deadlocking Phase 2.
                                completed_calls.add(f"nmap_discovery:{subnet}")
                    _discover_targets(result)
                    return _with_progress(result)

                if name == "read_deliverable":
                    if (
                        strict_compact_completion
                        and kwargs.get("filename") == "01_graph_analysis.md"
                        and "read_phase1" in completed_calls
                    ):
                        return _with_progress(json.dumps({
                            "filename": "01_graph_analysis.md",
                            "already_loaded": True,
                            "content": (
                                "Phase 1 context was already loaded successfully. "
                                "Reuse the earlier tool result and finish 02_recon.md."
                            ),
                        }))
                    result = original_fn(**kwargs)
                    if (
                        kwargs.get("filename") == "01_graph_analysis.md"
                        and _succeeded(result)
                    ):
                        completed_calls.add("read_phase1")
                    return _with_progress(result)

                if name == "nmap_scan":
                    target = str(kwargs.get("target", ""))
                    signature = _scan_signature(kwargs)
                    if signature in scan_cache:
                        return _with_progress(
                            scan_cache[signature],
                            cache_hit=True,
                            cache_reason=(
                                "strictly equivalent target/ports/scripts/protocol "
                                "scan already completed"
                            ),
                        )
                    result = original_fn(**kwargs)
                    succeeded = _succeeded(result)
                    requested_ports = _ports(str(kwargs.get("ports", "")))
                    if succeeded and target in expected_scans:
                        covered_ports.setdefault(target, set()).update(requested_ports)
                    if succeeded:
                        scan_cache[signature] = result
                    elif target in expected_scans:
                        attempts = scan_failure_counts.get(signature, 0) + 1
                        scan_failure_counts[signature] = attempts
                        if attempts >= 2:
                            # Two identical failed probes are conclusive enough for
                            # Recon completion: preserve them as failed evidence
                            # instead of retrying forever or claiming an open port.
                            covered_ports.setdefault(target, set()).update(requested_ports)
                            failed_ports.setdefault(target, set()).update(requested_ports)
                    return _with_progress(result)

                if name == "save_deliverable":
                    if self._stop_event is not None and self._stop_event.is_set():
                        return _error("stopped", "Reconnaissance stopped by user")
                    missing = _missing_requirements()
                    if missing:
                        return _error(
                            "recon_contract_incomplete",
                            "Recon cannot finish until all minimum evidence requirements are satisfied; strategy and call order remain free",
                            missing_requirements=missing,
                        )
                    return _with_progress(original_fn(**kwargs))

                return _with_progress(original_fn(**kwargs))

            return guarded

        wrapped = [
            {**tool, "function": _guard(tool["name"], tool["function"])}
            for tool in selected
        ]
        return wrapped

    @staticmethod
    def _infer_role_from_ports(ports: list) -> str:
        """Infer a device role from open ports so the analyze_device prompt gets meaningful guidance."""
        port_set = set(int(p) for p in ports if str(p).isdigit())
        if 1883 in port_set or 8883 in port_set:
            return "mqtt_broker"
        if 1880 in port_set:
            return "nodered_server"
        if 502 in port_set or 44818 in port_set or 102 in port_set:
            return "modbus_server"
        if 5683 in port_set:
            return "coap_server"
        if 554 in port_set or 8554 in port_set:
            return "camera_server"
        if 21 in port_set:
            return "ftp_server"
        if 6379 in port_set:
            return "db_server_v2"
        if 3306 in port_set:
            return "db_server"
        if 161 in port_set:
            return "snmp_server"
        if 8080 in port_set or 8443 in port_set or 80 in port_set or 443 in port_set:
            return "web_server"
        return "unknown"

    @staticmethod
    def _service_for_discovered_port(port: object) -> tuple[str, str]:
        """Return the scanner alias and transport for a discovered port."""
        try:
            number = int(port)
        except (TypeError, ValueError):
            return "unknown", "tcp"
        service = {
            21: "ftp", 22: "ssh", 23: "telnet", 80: "http", 443: "https",
            1880: "http", 2575: "hl7", 3000: "http", 4242: "dicom", 5000: "http",
            8000: "http", 8042: "http", 8080: "http", 8081: "http", 8443: "https",
            8888: "http", 9000: "http", 9200: "http",
            161: "snmp", 389: "ldap", 502: "modbus", 102: "modbus",
            3306: "mysql", 44818: "modbus", 4840: "opcua", 5683: "coap",
            47808: "bacnet", 6379: "redis", 1883: "mqtt", 8883: "mqtt", 9001: "mqtt",
        }.get(number, "unknown")
        protocol = "udp" if number in {161, 5683, 47808} else "tcp"
        return service, protocol

    def _run_discovery_followup(
        self,
        new_hosts: list[dict],
        config: runtime.AgentConfig,
        stream_callback: Callable[[dict], None] | None = None,
    ) -> None:
        """Mini Phase 2.5/3.5: scan and analyze hosts discovered during Phase 4 exploitation.

        For each newly discovered host:
        1. Run the deterministic scanner (nmap + service fingerprinting).
        2. Run a Phase 3b LLM micro-agent to analyse the scan results.
        3. Re-aggregate all device findings so the new vulns appear in 03_vuln_analysis.json
           before Phase 5 report generation.
        """
        if getattr(self, "dry_run", False):
            return

        def check_limits():
            check_execution_limits(self)
            if self._stop_event is not None and self._stop_event.is_set():
                raise RunStopped("Discovery followup stopped")

        check_limits()

        print(f"\n{'=' * 60}")
        print(f"PHASE 2.5/3.5: DISCOVERY FOLLOWUP ({len(new_hosts)} new host(s))")
        print(f"{'=' * 60}\n")

        if stream_callback:
            stream_callback({"type": "phase_start", "phase": "2.5", "label": "Discovery followup"})

        skill_tools = [t for t in runtime.SKILL_TOOLS if t["name"] == "cve_search"]
        available_recon_tools, _ = runtime.filter_unavailable_tools(runtime.RECON_TOOLS)
        recon_limited = [t for t in available_recon_tools if t["name"] == "http_get"]
        analysis_candidates = self._apply_scenario_tool_policy(
            recon_limited + skill_tools + runtime.DELIVERABLE_TOOLS, 3
        )
        scanner_tools = [
            self._wrap_tool(
                tool, phase=3, agent="followup_scanner", decision_source="rules",
                config=runtime.AGENTS["vuln_analysis"],
            )
            for tool in self._apply_scenario_tool_policy(available_recon_tools, 3)
        ]
        analyzed = 0

        for host in new_hosts:
            check_limits()
            if not isinstance(host, dict) or not isinstance(host.get("ip"), str):
                continue
            try:
                ip = str(ipaddress.ip_address(host["ip"].strip()))
            except ValueError:
                log.warning("Ignoring malformed discovered host: %r", host.get("ip"))
                continue
            refusal = _intrusion_scope_violation(
                "nmap_scan", {"target": ip}, self.context.get("target_subnet", ""),
            )
            if refusal:
                log.warning("Ignoring discovered host %s: %s", ip, refusal["error"])
                continue
            raw_ports = host.get("open_ports", [])
            ports = []
            for raw in raw_ports if isinstance(raw_ports, list) else []:
                if isinstance(raw, bool) or not isinstance(raw, (str, int)):
                    continue
                try:
                    port = int(raw)
                except ValueError:
                    continue
                if 0 < port <= 65535 and port not in ports:
                    ports.append(port)
            device_id = f"discovered-{ip.replace('.', '-')}"
            inferred_role = self._infer_role_from_ports(ports)
            device = {
                "id": device_id,
                "ip": ip,
                "type": inferred_role,
                "role": inferred_role,
                "services": [
                    {
                        "name": self._service_for_discovered_port(p)[0],
                        "port": p,
                        "protocol": self._service_for_discovered_port(p)[1],
                    }
                    for p in ports
                ],
            }
            print(f"  [+] Followup scan: {device_id} ({ip})")

            # 1. Targeted nmap scan
            scanner_kwargs = {
                "compact": self._uses_compact_local_moe(), "tools": scanner_tools,
                "stop_event": self._stop_event,
            }
            recon_policy = runtime.tool_policy_for_phase(
                self.scenario_tool_policy, "recon"
            )
            if recon_policy is not None:
                scanner_kwargs["allowed_tool_names"] = recon_policy
            mini_scan = runtime.run_scanner(
                self.run_dir, [device], stream_callback, **scanner_kwargs
            )
            check_limits()
            scan_data = mini_scan.get(device_id, {})

            deliverable_file = f"03_device_{device_id}.json"
            from src.agent.phases.analysis.hybrid_router import is_hybrid_enabled
            if (
                is_hybrid_enabled(
                    getattr(self, "decision_policy", "llm"),
                    hybrid_routing=bool(getattr(self, "hybrid_routing", False)),
                )
                and not scan_data.get("scan_results")
                and not scan_data.get("findings")
            ):
                empty_payload = {
                    "device_id": device_id,
                    "device_ip": ip,
                    "vulnerabilities": [],
                }
                (self.run_dir / deliverable_file).write_text(
                    json.dumps(empty_payload, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
                print(f"  [+] Followup skipped (no reachable services): {device_id}")
                continue

            # Prepare scan results for prompt
            scan_for_prompt: dict = {}
            for svc_key, entries in scan_data.get("scan_results", {}).items():
                scan_for_prompt[svc_key] = []
                for entry in entries:
                    result = entry.get("result", "")
                    if isinstance(result, str) and len(result) > 2000:
                        result = result[:2000] + "\n[truncated]"
                    scan_for_prompt[svc_key].append({
                        "tool": entry["tool"],
                        "kwargs": entry.get("kwargs", {}),
                        "result": result,
                    })

            variables = {**self.context}
            variables["device_id"] = device_id
            variables["device_ip"] = ip
            variables["device_type"] = inferred_role
            variables["device_role"] = inferred_role
            variables["device_services"] = ", ".join(str(p) for p in ports)
            variables["device_os"] = "unknown"
            variables["expected_deliverable"] = deliverable_file
            variables["scan_results"] = json.dumps(scan_for_prompt, indent=2, ensure_ascii=False)
            variables["trivial_findings"] = json.dumps(
                scan_data.get("findings", []), indent=2, ensure_ascii=False
            )
            variables["network_neighbors_upstream"] = host.get("discovered_via", "unknown (pivot discovery)")
            variables["network_neighbors_downstream"] = "unknown — newly discovered host"
            variables["network_role"] = "PIVOT"

            system_prompt = runtime.load_prompt("analyze_device", variables)
            phase_name = f"followup_{device_id}"
            followup_config = runtime.AgentConfig(
                name=phase_name,
                phase=3,
                prompt_template="analyze_device",
                deliverable_file=deliverable_file,
                tools=[],
                validator="json_device_vulns",
                skill_filter=runtime.AGENTS["vuln_analysis"].skill_filter,
            )
            analysis_tools = [
                self._wrap_tool(t, phase=3, agent=phase_name, config=followup_config)
                for t in analysis_candidates
            ]
            followup_tools = self._apply_deliverable_transaction(
                analysis_tools, followup_config, stream_callback
            )
            self.tracker.start_phase(phase_name)
            try:
                self.provider.chat_with_tools(
                    system_prompt=system_prompt,
                    user_message=(
                        f"Analyze vulnerabilities for newly discovered host {ip}. "
                        f"MANDATORY: call save_deliverable('{deliverable_file}', json_content) before finishing."
                    ),
                    tools=followup_tools,
                    max_turns=config.max_turns,
                    max_tokens=config.max_tokens,
                    cost_tracker=self.tracker,
                    stream_callback=self._model_stream_callback(
                        stream_callback, phase="3.5", agent=phase_name
                    ),
                    required_tool="save_deliverable",
                    terminate_after_tool="save_deliverable",
                    stop_event=self._stop_event,
                )
            finally:
                self.tracker.end_phase()
            check_limits()
            analyzed += 1
            print(f"  [+] Followup done: {device_id}")

        if not analyzed:
            return
        # 3. Re-aggregate all device findings (including newly discovered ones)
        print("  [+] Re-aggregating device vulns with new findings...")
        self._aggregate_device_vulns(config, stream_callback)
        # 4. Rebuild 04_exploitation.json to reflect new Phase 3 findings
        print("  [+] Re-aggregating exploit results with new findings...")
        self._aggregate_exploit_results()

    def _infer_topology_links(self, stream_callback) -> None:
        """Build an honest discovered topology graph after Phase 2.

        Runs after Phase 2 when target_network is set (discovery/audit mode).
        Combines:
          - Structured Phase 2 evidence (`02_recon_evidence.json`: IP, MAC, vendor, open services),
          - Declared grey-box topology (`audit_topology`), if provided by the operator,
          - Traceroute intermediate hops (multi-VLAN / routed paths),
          - Local L2 broadcast segment + passive default gateway (`ip route`, zero extra probes),
          - Shared-MAC multi-IP alias detection (`same MAC`).
        Saves `02_topology_graph.json` (and `02_topology_edges.json` for compatibility) and emits
        a `topology_graph` SSE event consumed by the Cytoscape frontend.
        """
        import re as _re
        import subprocess as _sub

        log.info("Discovery mode: building observed topology graph via recon evidence + traceroute")

        from src.agent.audit_topology import build_discovered_topology_graph, detect_default_gateway
        from src.agent.core.graph_context import current_graph_context
        from src.agent.network_scope import is_ip_excluded

        try:
            target_net = ipaddress.ip_network(self.target_network, strict=False) if self.target_network else None
        except ValueError:
            target_net = None

        if target_net is None:
            log.warning("Invalid or missing target_network — skipping topology inference")
            return

        excluded_ips = getattr(self, "excluded_ips", None) or []

        def _in_target_net(candidate: str) -> bool:
            try:
                addr = ipaddress.ip_address(candidate)
            except ValueError:
                return False
            if addr not in target_net:
                return False
            if target_net.prefixlen <= 30 and addr in (target_net.network_address, target_net.broadcast_address):
                return False
            if is_ip_excluded(candidate, excluded_ips):
                return False
            return True

        # Prefer structured Phase 2 evidence (has MAC, vendor, open ports & versions)
        evidence_devices: list[dict] = []
        evidence_path = self.run_dir / "02_recon_evidence.json"
        if evidence_path.exists():
            try:
                evidence_data = json.loads(evidence_path.read_text(encoding="utf-8"))
                if isinstance(evidence_data, dict) and isinstance(evidence_data.get("devices"), list):
                    evidence_devices = [
                        d for d in evidence_data["devices"]
                        if isinstance(d, dict) and _in_target_net(str(d.get("ip") or ""))
                    ]
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                log.warning("Failed reading 02_recon_evidence.json: %s", exc)

        # Fallback / supplement with IPs mentioned in 02_recon.md
        seen_ips = {str(d.get("ip")) for d in evidence_devices if d.get("ip")}
        recon_path = self.run_dir / "02_recon.md"
        if recon_path.exists():
            recon_text = recon_path.read_text(encoding="utf-8")
            for candidate in _re.findall(r"\b(\d+\.\d+\.\d+\.\d+)\b", recon_text):
                if candidate not in seen_ips and _in_target_net(candidate):
                    seen_ips.add(candidate)
                    evidence_devices.append({"ip": candidate})

        host_ips = [str(d["ip"]) for d in evidence_devices if d.get("ip")]
        declared_topology = getattr(current_graph_context(), "audit_topology", None)

        if not host_ips and not declared_topology:
            log.warning("No in-scope discovered hosts found — skipping topology inference")
            return

        log.info("Running traceroute on %d hosts: %s", len(host_ips), host_ips[:10])

        host_hops: dict[str, list[str]] = {}

        def _traceroute(target: str, max_hops: int = 8) -> list[str]:
            import platform
            cmd = (["traceroute", "-n", "-m", str(max_hops), target]
                   if platform.system() == "Darwin"
                   else ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target])
            try:
                r = _sub.run(cmd, capture_output=True, text=True, timeout=max_hops * 3 + 5)
                hops = []
                for line in r.stdout.splitlines():
                    m = _re.match(r"^\s*\d+\s+([\d.]+)", line)
                    if m and m.group(1) != target:
                        hops.append(m.group(1))
                return hops
            except Exception as exc:
                log.debug("traceroute to %s failed: %s", target, exc)
                return []

        for ip in host_ips:
            host_hops[ip] = _traceroute(ip, max_hops=8)

        default_gw = detect_default_gateway()
        graph = build_discovered_topology_graph(
            target_network=str(target_net),
            devices=evidence_devices,
            host_hops=host_hops,
            default_gateway=default_gw,
            excluded_ips=excluded_ips,
            declared_topology=declared_topology,
        )

        # Save full Cytoscape-ready topology graph for History & refresh persistence
        graph_path = self.run_dir / "02_topology_graph.json"
        graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

        # Keep 02_topology_edges.json for backward compatibility
        edges_path = self.run_dir / "02_topology_edges.json"
        edges_data = [
            {
                "source": e["source"],
                "target": e["target"],
                "protocol": e.get("protocol", "ethernet"),
                "origin": e.get("origin", "observed_l2"),
            }
            for e in graph.get("edges", [])
        ]
        edges_path.write_text(json.dumps({"edges": edges_data, "host_hops": host_hops}, indent=2), encoding="utf-8")

        if stream_callback:
            stream_callback({
                "type": "topology_graph",
                "topology": graph,
            })

        log.info(
            "Topology graph built: %d nodes, %d edges, saved to %s",
            len(graph.get("nodes", [])),
            len(graph.get("edges", [])),
            graph_path,
        )


@graph_bound
def run(context, config=None, stream_callback=None):
    from src.agent.phases.context import phase_context
    explicit = phase_context(context, config, stream_callback)
    return explicit.services.execute(explicit.config, explicit.emit)
