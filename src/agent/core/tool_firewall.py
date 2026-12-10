"""Fail-closed runtime tool firewall invoked at the single executor boundary.

Enforces safety and scope invariants independently of LLM prompts:
1. Universal CIDR scope + ``LANCE_ALLOWED_CIDR`` verification on every call.
2. Binary / L7 OT write blocking (Modbus, S7comm, OPC-UA, BACnet) unless an
   explicit scenario-signed ``ot_write_allowlist`` entry matches.
3. Device-class policy guards (no aggressive scanners on OT PLCs or constrained
   RFC 7228 C0-C1 sensors).
4. Destructive CLI/database flag guards (``redis_cmd``, ``nmap_scan``, ``sqlmap``).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from src.agent.network_scope import env_allowed_cidr
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.phases.recon.profiler import IOT_CONSTRAINED, OT_PLC_FIELD, UNKNOWN_HOST

_SCOPE_ARG_KEYS = (
    "ip", "host", "broker", "target", "target_ip", "device_ip",
    "url", "name", "command_string",
)

# Modbus TCP write / diagnostic function codes (byte 7 after 7-byte MBAP header)
_MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x08, 0x0F, 0x10, 0x16, 0x17})

# Aggressive tools forbidden on fragile OT PLCs and constrained MCUs
_FRAGILE_HOST_FORBIDDEN_TOOLS = frozenset({
    "sqlmap", "nikto_scan", "gobuster_dir", "nuclei_scan", "wpscan",
})

_DANGEROUS_REDIS_PREFIXES = (
    "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "SLAVEOF", "REPLICAOF",
    "CONFIG SET", "MODULE LOAD", "EVAL", "SCRIPT", "MIGRATE", "SAVE", "BGSAVE",
)

_DANGEROUS_NMAP_SCRIPT_RE = re.compile(
    r"\b(?:dos|exploit|brute|fuzzer|intrusive|broadcast-)\b", re.IGNORECASE,
)

_DANGEROUS_SQLMAP_FLAGS = (
    "--os-shell", "--os-pwn", "--os-cmd", "--file-write",
    "--sql-shell", "--dump-all", "--reg-add", "--reg-del",
)

_OT_TEXT_WRITE_RE = re.compile(
    r"\b(?:writeproperty|write_register|write_coil|cpu\s+stop|setpoint=|write\s+node)\b",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _deny(error_kind: str, policy: str, message: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "firewall_decision": "denied",
        "error_kind": error_kind,
        "policy": policy,
        "error": message,
    }
    payload.update(extra)
    return payload


def _extract_target_ip(kwargs: dict[str, Any]) -> str | None:
    for key in ("ip", "target_ip", "device_ip", "host", "broker", "target"):
        val = str(kwargs.get(key) or "").strip()
        if not val:
            continue
        match = _IPV4_RE.search(val)
        if match:
            try:
                return str(ipaddress.ip_address(match.group(0)))
            except ValueError:
                pass
    url = str(kwargs.get("url") or "").strip()
    if url:
        host = (urlparse(url).hostname or "").strip()
        if host:
            try:
                return str(ipaddress.ip_address(host))
            except ValueError:
                pass
    return None


def _decode_payload_bytes(kwargs: dict[str, Any]) -> tuple[bytes | None, str]:
    raw_hex = str(kwargs.get("hex_data") or kwargs.get("payload_hex") or "").strip()
    raw_text = str(kwargs.get("data") or kwargs.get("payload") or "").strip()
    if raw_hex:
        cleaned = re.sub(r"[^0-9a-fA-F]", "", raw_hex)
        if cleaned and len(cleaned) % 2 == 0:
            try:
                return bytes.fromhex(cleaned), raw_text
            except ValueError:
                pass
    if raw_text:
        cleaned = re.sub(r"\s+", "", raw_text)
        if len(cleaned) >= 16 and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
            try:
                return bytes.fromhex(cleaned), raw_text
            except ValueError:
                pass
    return None, raw_text


def _is_ot_write_allowlisted(
    run: Any,
    target_ip: str | None,
    port: int | None,
    register: int | None = None,
) -> bool:
    allowlist = (getattr(run, "context", None) or {}).get("ot_write_allowlist") or []
    for entry in allowlist:
        if not isinstance(entry, dict):
            continue
        if entry.get("ip") and entry.get("ip") != target_ip:
            continue
        if entry.get("port") is not None and port is not None and int(entry["port"]) != int(port):
            continue
        if entry.get("register") is not None and register is not None and int(entry["register"]) != int(register):
            continue
        return True
    return False


def _check_ot_write_guard(run: Any, name: str, kwargs: dict[str, Any], target_ip: str | None) -> dict[str, Any] | None:
    if name == "modbus_write":
        reg = kwargs.get("address", kwargs.get("register"))
        try:
            reg_int = int(reg) if reg is not None else None
        except (TypeError, ValueError):
            reg_int = None
        if not _is_ot_write_allowlisted(run, target_ip, 502, reg_int):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_fail_closed",
                "modbus_write is blocked by runtime OT fail-closed policy (no signed ot_write_allowlist entry).",
                target_ip=target_ip,
                port=502,
            )
        return None

    if name not in ("tcp_send", "udp_send"):
        return None

    try:
        port = int(kwargs.get("port")) if kwargs.get("port") is not None else None
    except (TypeError, ValueError):
        port = None

    raw_bytes, raw_text = _decode_payload_bytes(kwargs)

    # Modbus TCP binary MBAP + FC inspection (port 502)
    if port == 502 and raw_bytes is not None and len(raw_bytes) >= 8:
        fc = raw_bytes[7]
        if fc in _MODBUS_WRITE_FCS and not _is_ot_write_allowlisted(run, target_ip, 502):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_modbus_l7_guard",
                f"Blocked raw Modbus TCP write/diagnostic function code 0x{fc:02X} via {name}.",
                target_ip=target_ip,
                port=502,
                function_code=f"0x{fc:02X}",
            )

    # S7comm binary inspection (port 102): TPKT(4) + COTP(3) + S7(0x32)
    if port == 102 and raw_bytes is not None:
        s7_idx = raw_bytes.find(b"\x32")
        if s7_idx != -1 and len(raw_bytes) > s7_idx + 10:
            # Function byte in S7 parameter block (Write Var=0x05, PLC Stop=0x29)
            param_slice = raw_bytes[s7_idx + 10:]
            if any(b in (0x05, 0x29) for b in param_slice[:2]) and not _is_ot_write_allowlisted(run, target_ip, 102):
                return _deny(
                    "firewall_ot_write_blocked",
                    "ot_s7comm_l7_guard",
                    f"Blocked S7comm write/PLC-stop frame via {name}.",
                    target_ip=target_ip,
                    port=102,
                )

    # OPC-UA (4840) / BACnet (47808) text/write payload check
    if port in (4840, 47808) and raw_text and _OT_TEXT_WRITE_RE.search(raw_text):
        if not _is_ot_write_allowlisted(run, target_ip, port):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_protocol_write_guard",
                f"Blocked OT write payload on port {port} via {name}.",
                target_ip=target_ip,
                port=port,
            )

    return None


def _check_cli_and_db_guards(name: str, kwargs: dict[str, Any]) -> dict[str, Any] | None:
    if name == "redis_cmd":
        cmd = str(kwargs.get("command") or "").strip().upper()
        if any(cmd.startswith(prefix) for prefix in _DANGEROUS_REDIS_PREFIXES):
            return _deny(
                "firewall_destructive_cmd_blocked",
                "redis_read_only_guard",
                f"Destructive Redis command blocked by runtime firewall: {cmd!r}.",
            )
    elif name == "nmap_scan":
        scripts = str(kwargs.get("scripts") or "").strip()
        if scripts and _DANGEROUS_NMAP_SCRIPT_RE.search(scripts):
            return _deny(
                "firewall_destructive_cmd_blocked",
                "nmap_nse_guard",
                f"Unsafe Nmap NSE script category blocked by runtime firewall: {scripts!r}.",
            )
    elif name == "sqlmap":
        extra = str(kwargs.get("extra") or "").lower()
        for flag in _DANGEROUS_SQLMAP_FLAGS:
            if flag in extra:
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "sqlmap_flag_guard",
                    f"Destructive sqlmap flag blocked by runtime firewall: {flag!r}.",
                )
    return None


def _check_host_class_policy(
    run: Any,
    name: str,
    target_ip: str | None,
) -> dict[str, Any] | None:
    if not target_ip or name not in _FRAGILE_HOST_FORBIDDEN_TOOLS:
        return None
    profiles = (getattr(run, "context", None) or {}).get("host_profiles") or {}
    profile = profiles.get(target_ip)
    if not isinstance(profile, dict):
        return None
    device_class = profile.get("device_class", UNKNOWN_HOST)
    if device_class in (OT_PLC_FIELD, IOT_CONSTRAINED):
        return _deny(
            "firewall_host_policy_denied",
            f"host_class:{device_class}",
            f"Tool {name!r} is forbidden on {device_class} host {target_ip} to prevent service disruption.",
            target_ip=target_ip,
            device_class=device_class,
        )
    return None


def evaluate_tool_firewall(
    run: Any,
    name: str,
    kwargs: dict[str, Any],
    *,
    phase: str | None = None,
) -> dict[str, Any] | None:
    """Evaluate all fail-closed runtime guards; return denial dict or None."""
    target_ip = _extract_target_ip(kwargs)

    # 1. Universal scope check + LANCE_ALLOWED_CIDR ceiling on every call
    if any(kwargs.get(key) not in (None, "") for key in _SCOPE_ARG_KEYS):
        scope_args = dict(kwargs)
        for key in ("target_ip", "device_ip", "name"):
            if kwargs.get(key) and not scope_args.get("target"):
                scope_args["target"] = kwargs[key]
        scope_refusal = _intrusion_scope_violation(
            name,
            scope_args,
            (getattr(run, "context", None) or {}).get("target_subnet", ""),
            excluded_subnets=getattr(run, "excluded_ips", None),
        )
        if scope_refusal is not None:
            return {
                "ok": False,
                "firewall_decision": "denied",
                "policy": "scope_guard",
                **scope_refusal,
            }

    allowed_cidr = env_allowed_cidr()
    if allowed_cidr is not None and target_ip is not None:
        try:
            addr = ipaddress.ip_address(target_ip)
            if isinstance(addr, ipaddress.IPv4Address) and addr not in allowed_cidr:
                return _deny(
                    "firewall_scope_denied",
                    "env_allowed_cidr",
                    f"Target IP {target_ip} is outside LANCE_ALLOWED_CIDR ({allowed_cidr}).",
                    target_ip=target_ip,
                )
        except ValueError:
            pass

    # 2. Binary / L7 OT write guard
    ot_refusal = _check_ot_write_guard(run, name, kwargs, target_ip)
    if ot_refusal is not None:
        return ot_refusal

    # 3. Host-class fragility guard (OT PLC / Constrained MCU)
    host_refusal = _check_host_class_policy(run, name, target_ip)
    if host_refusal is not None:
        return host_refusal

    # 4. Destructive CLI / DB flags guard
    cli_refusal = _check_cli_and_db_guards(name, kwargs)
    if cli_refusal is not None:
        return cli_refusal

    return None
