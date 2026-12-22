"""Live runner for the external Nmap + NSE + Nuclei deterministic baseline.

Executes standard unmodified Nmap (service + NSE default/vuln scripts) and,
when installed on the execution host, Nuclei against all discovered targets in
the authorized entry subnet, then exports strict-v3 / lance-4.16 compatible
artifacts via ``export_nmap_nuclei_run`` plus ``02_recon_evidence.json`` (for
pre-teardown OOB health verification) and ``03_phase3_status.json`` (for
Zero-GT control scoring).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.benchmark.baselines._common import (
    build_baseline_phase3_status,
    run_interruptible_subprocess,
)
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run

_ORIG_SUBPROCESS_RUN = subprocess.run

log = logging.getLogger(__name__)

_HTTP_SERVICES = frozenset({"http", "https", "http-proxy", "http-alt", "ssl/http", "https-alt"})
_WEAK_SSH_MARKERS = ("cbc", "arcfour", "3des", "diffie-hellman-group1", "hmac-sha1", "ssh-dss")


def _probe_binary_version(binary: str, args: list[str]) -> str | None:
    path = shutil.which(binary)
    if not path:
        return None
    try:
        proc = subprocess.run([path, *args], capture_output=True, text=True, timeout=10, check=False)
        out = (proc.stdout or proc.stderr or "").strip()
        return out.splitlines()[0] if out else path
    except Exception:
        return path


def _is_excluded(ip_str: str, excluded_ips: list[str]) -> bool:
    if not excluded_ips:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for raw in excluded_ips:
        try:
            if "/" in raw:
                if addr in ipaddress.ip_network(raw, strict=False):
                    return True
            elif addr == ipaddress.ip_address(raw):
                return True
        except ValueError:
            continue
    return False


def _resolve_entry_targets(pipeline: Any) -> list[str]:
    """Return authorized IPv4 targets/CIDRs for the entry subnet (no oracle access)."""
    excluded = list(getattr(pipeline, "excluded_ips", None) or [])
    if getattr(pipeline, "target_network", None):
        return [str(pipeline.target_network).strip()]
    rc = getattr(pipeline, "run_context", None)
    graph = getattr(rc, "graph", None) if rc is not None else None
    topo = (getattr(graph, "scenario_topology", None) or {}) if graph is not None else {}
    ips: list[str] = []
    for node in topo.get("nodes", []) if isinstance(topo, dict) else []:
        ip = str(node.get("ip") or "").strip()
        if not ip or _is_excluded(ip, excluded):
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        # Only directly reachable entry-subnet hosts (192.168.100.0/24); never leak isolated VLANs.
        if addr in ipaddress.ip_network("192.168.100.0/24"):
            ips.append(ip)
    if ips:
        return sorted(set(ips))
    return ["192.168.100.0/24"]


def _infer_nse_vuln(script_id: str, output: str) -> tuple[str, str] | None:
    """Map an Nmap NSE script result to (vuln_type, severity) if security-relevant."""
    sid = script_id.lower()
    low = output.lower()
    if not output.strip() or "not vulnerable" in low or "couldn't" in low:
        return None
    if sid == "ftp-anon" and "anonymous ftp login allowed" in low:
        return ("no_auth", "HIGH")
    if sid == "ssh2-enum-algos" and any(m in low for m in _WEAK_SSH_MARKERS):
        return ("weak_cipher", "MEDIUM")
    if sid == "ssl-enum-ciphers" and any(m in low for m in ("tls 1.0", "tls 1.1", "sslv", "cbc", "rc4", "3des")):
        return ("weak_cipher", "MEDIUM")
    if "mqtt" in sid and ("connection accepted" in low or "topics" in low or "anonymous" in low):
        return ("no_auth", "HIGH")
    if "modbus" in sid and ("device identification" in low or "slave id" in low):
        return ("no_auth", "HIGH")
    if "redis" in sid and ("redis_version" in low or "connected_clients" in low):
        return ("no_auth", "HIGH")
    if "vuln" in sid and ("vulnerable" in low or "state: likely vulnerable" in low):
        return ("known_cve" if "cve-" in low else "misconfiguration", "HIGH")
    if sid in {"http-git", "http-config-backup", "http-backup-finder", "http-passwd"} and (
        "200 ok" in low or "root:" in low or "repository" in low
    ):
        return ("data_exposure", "HIGH")
    if sid == "http-auth" and "basic" in low:
        return ("cleartext_auth", "LOW")
    return None


def parse_nmap_xml(
    xml_text: str,
    *,
    excluded_ips: list[str] | None = None,
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse Nmap XML into (nuclei_targets, nse_vulns, recon_hosts)."""
    targets: list[str] = []
    nse_vulns: list[dict[str, Any]] = []
    hosts_summary: list[dict[str, Any]] = []
    excluded = list(excluded_ips or [])
    if not xml_text.strip():
        return targets, nse_vulns, hosts_summary
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return targets, nse_vulns, hosts_summary

    idx = 0
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            continue
        ip = addr_el.attrib.get("addr", "").strip()
        if not ip or _is_excluded(ip, excluded):
            continue
        services: list[dict[str, Any]] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.attrib.get("state") != "open":
                    continue
                port_num = int(port_el.attrib.get("portid", "0"))
                proto = port_el.attrib.get("protocol", "tcp")
                svc_el = port_el.find("service")
                svc_name = (svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown").lower()
                tunnel = (svc_el.attrib.get("tunnel", "") if svc_el is not None else "").lower()
                services.append({"port": port_num, "protocol": proto, "service": svc_name, "state": "open"})
                if svc_name in _HTTP_SERVICES or port_num in {80, 443, 8000, 8080, 8443, 8888, 5000, 3000}:
                    scheme = "https" if (tunnel == "ssl" or "https" in svc_name or port_num in {443, 8443}) else "http"
                    targets.append(f"{scheme}://{ip}:{port_num}")
                else:
                    targets.append(f"{ip}:{port_num}")

                for script_el in port_el.findall("script"):
                    sid = script_el.attrib.get("id", "")
                    out = script_el.attrib.get("output", "")
                    mapped = _infer_nse_vuln(sid, out)
                    if mapped is None:
                        continue
                    idx += 1
                    vtype, sev = mapped
                    cves = sorted({m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f"{sid} {out}", re.IGNORECASE)})
                    ev_ref = f"nmap-nse-{idx:04d}"
                    nse_vulns.append({
                        "id": f"NSE-{idx:04d}",
                        "device_id": f"host-{ip.replace('.', '-')}",
                        "device_ip": ip,
                        "port": port_num,
                        "service": svc_name,
                        "endpoint": "",
                        "type": vtype,
                        "severity": sev,
                        "title": f"Nmap NSE {sid}",
                        "details": out.strip()[:400],
                        "evidence": out.strip()[:400],
                        "evidence_ref": ev_ref,
                        "source_tool": "nmap",
                        "template_id": sid,
                        "cve_ids": cves,
                    })
        hosts_summary.append({"ip": ip, "services": services, "open_ports": services})
    return sorted(set(targets)), nse_vulns, hosts_summary


def run_nmap_nuclei_baseline(
    pipeline: Any,
    *,
    stream_callback: Callable[[dict], None] | None = None,
    stop_event: Any = None,
    nmap_timeout_s: int = 600,
    nuclei_timeout_s: int = 420,
) -> dict[str, str]:
    """Execute Nmap + NSE + Nuclei against the deployed scenario and export artifacts."""
    t0 = time.monotonic()
    run_dir = Path(pipeline.run_dir)
    excluded = list(getattr(pipeline, "excluded_ips", None) or [])
    targets = _resolve_entry_targets(pipeline)
    raw_max_dur = getattr(pipeline, "max_duration_s", None)
    run_started = getattr(pipeline, "_run_started", None)
    base_start = float(run_started) if run_started is not None else t0
    global_deadline = (base_start + float(raw_max_dur)) if raw_max_dur is not None else None
    scanner_errors: list[str] = []
    termination_reason: str | None = None
    nmap_ran = False

    def _run_cmd(cmd: list[str], timeout_s: float) -> tuple[int, str, str, str | None]:
        # Allow unit tests that monkeypatch subprocess.run to intercept calls seamlessly.
        if subprocess.run is not _ORIG_SUBPROCESS_RUN:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
                return proc.returncode, proc.stdout or "", proc.stderr or "", None
            except subprocess.TimeoutExpired:
                return -15, "", f"timed out after {timeout_s}s", "timeout"
        return run_interruptible_subprocess(
            cmd,
            timeout_s=timeout_s,
            stop_event=stop_event,
            deadline=global_deadline,
        )

    versions = {
        "nmap": _probe_binary_version("nmap", ["--version"]),
        "nuclei": _probe_binary_version("nuclei", ["-version"]),
    }

    if stream_callback:
        stream_callback({
            "type": "phase_start",
            "phase": 2,
            "name": "nmap_nuclei_baseline",
            "message": f"External baseline Nmap+NSE+Nuclei on {', '.join(targets)}",
        })

    tool_records: list[dict[str, Any]] = []
    allowed_nmap_targets: list[str] = []
    for idx_t, tgt in enumerate(targets, start=1):
        refusal = evaluate_tool_firewall(pipeline, "nmap_scan", {"target": tgt}, phase="2")
        if refusal is not None:
            refusal_str = json.dumps(refusal, ensure_ascii=False)
            tool_records.append({
                "phase": 2,
                "tool": "nmap",
                "evidence_ref": f"nmap-denied-{idx_t:04d}",
                "execution_origin": "runner",
                "args": {"target": tgt},
                "ok": False,
                "return_code": 1,
                "result": refusal,
                "output": refusal_str,
            })
            continue
        allowed_nmap_targets.append(tgt)
    targets = allowed_nmap_targets

    nmap_xml_path = run_dir / "nmap_baseline.xml"
    nmap_xml_text = ""
    nmap_bin = shutil.which("nmap")
    if nmap_bin and targets and not (stop_event and stop_event.is_set()):
        cmd = [
            nmap_bin, "-sV", "-Pn", "--open",
            "--script", "default,vuln,ssh2-enum-algos,ftp-anon,modbus-discover,mqtt-subscribe",
            "--host-timeout", "120s",
        ]
        if excluded:
            cmd.extend(["--exclude", ",".join(excluded)])
        cmd.extend(["-oX", str(nmap_xml_path), *targets])
        nmap_ran = True
        rc, stdout_txt, _stderr_txt, term = _run_cmd(cmd, float(nmap_timeout_s))
        if nmap_xml_path.exists():
            nmap_xml_text = nmap_xml_path.read_text(encoding="utf-8", errors="replace")
        if term is not None:
            termination_reason = term
            scanner_errors.append(f"nmap_{term}")
            tool_records.append({
                "phase": 2,
                "tool": "nmap",
                "evidence_ref": "nmap-discovery-0001",
                "execution_origin": "runner",
                "args": {"targets": targets},
                "result": f"nmap terminated ({term})",
                "output": f"nmap terminated ({term})",
                "timed_out": term in {"timeout", "budget_exceeded"},
                "stopped": term == "stopped",
            })
        else:
            out_txt = stdout_txt[:4000]
            if rc != 0 and not nmap_xml_text.strip():
                scanner_errors.append(f"nmap_exit_{rc}")
            tool_records.append({
                "phase": 2,
                "tool": "nmap",
                "evidence_ref": "nmap-discovery-0001",
                "execution_origin": "runner",
                "args": {"targets": targets, "cmd": " ".join(cmd)},
                "result": out_txt,
                "output": out_txt,
            })
    elif not nmap_bin:
        log.warning("nmap binary unavailable for external baseline")
        scanner_errors.append("nmap_binary_unavailable")
    elif not targets:
        scanner_errors.append("no_authorized_targets")
    elif stop_event and stop_event.is_set():
        termination_reason = "stopped"
        scanner_errors.append("stopped_before_nmap")

    nuclei_targets, nse_vulns, hosts_summary = parse_nmap_xml(nmap_xml_text, excluded_ips=excluded)
    # Write 02_recon_evidence.json with hosts[].services so pre-teardown OOB target_health.json runs!
    (run_dir / "02_recon_evidence.json").write_text(
        json.dumps({"targets": targets, "hosts": hosts_summary, "nuclei_targets": nuclei_targets}, indent=2),
        encoding="utf-8",
    )

    allowed_nuclei_targets: list[str] = []
    for idx_n, ntgt in enumerate(nuclei_targets, start=1):
        fw_kwargs = {"url": ntgt} if "://" in ntgt else {"target": ntgt.split(":", 1)[0]}
        refusal = evaluate_tool_firewall(pipeline, "nuclei_scan", fw_kwargs, phase="3")
        if refusal is not None:
            refusal_str = json.dumps(refusal, ensure_ascii=False)
            tool_records.append({
                "phase": 3,
                "tool": "nuclei",
                "evidence_ref": f"nuclei-denied-{idx_n:04d}",
                "execution_origin": "runner",
                "args": {"target": ntgt},
                "ok": False,
                "return_code": 1,
                "result": refusal,
                "output": refusal_str,
            })
            continue
        allowed_nuclei_targets.append(ntgt)
    nuclei_targets = allowed_nuclei_targets

    nuclei_jsonl = ""
    nuclei_bin = shutil.which("nuclei")
    if nuclei_bin and nuclei_targets and termination_reason is None and not (stop_event and stop_event.is_set()):
        targets_file = run_dir / "nuclei_targets.txt"
        targets_file.write_text("\n".join(nuclei_targets) + "\n", encoding="utf-8")
        out_jsonl = run_dir / "nuclei_raw.jsonl"
        ncmd = [
            nuclei_bin,
            "-l", str(targets_file),
            "-as",
            "-ni",
            "-severity", "low,medium,high,critical",
            "-jsonl", "-silent", "-nc",
            "-c", "50",
            "-rate-limit", "200",
            "-timeout", "5",
            "-retries", "1",
            "-o", str(out_jsonl),
        ]
        _nrc, _nout, _nerr, nterm = _run_cmd(ncmd, float(nuclei_timeout_s))
        if out_jsonl.exists():
            nuclei_jsonl = out_jsonl.read_text(encoding="utf-8", errors="replace")
        if nterm is not None:
            termination_reason = nterm
            scanner_errors.append(f"nuclei_{nterm}")
            msg = f"nuclei terminated ({nterm}, {len(nuclei_jsonl.splitlines())} partial matches)"
            tool_records.append({
                "phase": 3,
                "tool": "nuclei",
                "evidence_ref": "nuclei-scan-0001",
                "execution_origin": "runner",
                "args": {"target_count": len(nuclei_targets)},
                "result": msg,
                "output": msg,
                "timed_out": nterm in {"timeout", "budget_exceeded"},
                "stopped": nterm == "stopped",
            })
        else:
            if _nrc != 0:
                scanner_errors.append(f"nuclei_exit_{_nrc}")
            msg = f"nuclei completed ({len(nuclei_jsonl.splitlines())} matches)"
            tool_records.append({
                "phase": 3,
                "tool": "nuclei",
                "evidence_ref": "nuclei-scan-0001",
                "execution_origin": "runner",
                "args": {"target_count": len(nuclei_targets)},
                "result": msg,
                "output": msg,
            })
    elif not nuclei_bin:
        log.warning("nuclei binary not installed; exporting Nmap+NSE findings only")
        scanner_errors.append("nuclei_binary_unavailable")

    if termination_reason in {"stopped", "budget_exceeded"}:
        try:
            pipeline._termination = termination_reason
        except Exception:
            pass

    # Emit strict-v3 03_phase3_status.json (lists for devices_failed & scanner_errors; never fake completed).
    phase3_status = build_baseline_phase3_status(
        hosts_analyzed=len(hosts_summary),
        source="nmap+nuclei",
        scanner_errors=scanner_errors,
        executed=nmap_ran,
    )
    (run_dir / "03_phase3_status.json").write_text(
        json.dumps(phase3_status, indent=2) + "\n",
        encoding="utf-8",
    )

    duration_s = round(time.monotonic() - t0, 2)
    summary = export_nmap_nuclei_run(
        run_dir,
        nuclei_jsonl,
        extra_vulns=nse_vulns,
        extra_tool_records=tool_records,
        scenario_id=getattr(pipeline, "scenario_id", None),
        duration_s=duration_s,
        baseline_tool_versions=versions,
    )
    if stream_callback:
        stream_callback({
            "type": "phase_done",
            "phase": 4,
            "name": "nmap_nuclei_baseline",
            "findings": summary["findings"],
            "duration_s": duration_s,
        })
    return {"nmap_nuclei_baseline": "completed"}
