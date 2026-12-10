"""Fail-closed runtime tool firewall invoked at the single executor boundary.

Enforces safety and scope invariants independently of LLM prompts:
1. Universal CIDR scope + ``LANCE_ALLOWED_CIDR`` verification across all target
   IPs/CIDRs on every call.
2. Binary / L7 OT write blocking (Modbus multi-frame MBAP, S7comm, OPC-UA,
   BACnet) unless an explicit scenario-signed ``ot_write_allowlist`` entry
   matches both host, port, and register.
3. Device-class policy guards (no aggressive scanners on OT PLCs or constrained
   RFC 7228 C0-C1 sensors).
4. Destructive CLI/database flag guards (``redis_cmd`` via shlex, ``nmap_scan``,
   ``sqlmap``).
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from typing import Any
from urllib.parse import urlparse

from src.agent.network_scope import env_allowed_cidr
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.phases.recon.profiler import IOT_CONSTRAINED, OT_PLC_FIELD, UNKNOWN_HOST

_SCOPE_ARG_KEYS = (
    "ip", "host", "broker", "target", "target_ip", "device_ip",
    "url", "command_string",
)

# Modbus TCP ports & write / diagnostic function codes (byte 7 after 7-byte MBAP header)
_MODBUS_PORTS = frozenset({502, 5020, 1502})
_MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x08, 0x0F, 0x10, 0x16, 0x17})
_MODBUS_SINGLE_REG_FCS = frozenset({0x05, 0x06})

# Aggressive tools forbidden on fragile OT PLCs and constrained MCUs
_FRAGILE_HOST_FORBIDDEN_TOOLS = frozenset({
    "sqlmap", "nikto_scan", "gobuster_dir", "nuclei_scan", "wpscan",
})

_DANGEROUS_REDIS_CMDS = frozenset({
    "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "SLAVEOF", "REPLICAOF",
    "EVAL", "EVALSHA", "SCRIPT", "MIGRATE", "SAVE", "BGSAVE",
    "SET", "MSET", "SETEX", "PSETEX", "DEL", "UNLINK", "RENAME", "RENAMENX",
    "RESTORE", "EXPIRE", "PERSIST",
})
_DANGEROUS_REDIS_COMPOUND = frozenset({
    "CONFIG SET", "MODULE LOAD", "MODULE UNLOAD", "ACL SETUSER", "ACL DELUSER", "CLIENT KILL",
})

_DANGEROUS_NMAP_SCRIPT_RE = re.compile(
    r"(?:\b(?:all|dos|exploit|brute|fuzzer|intrusive|broadcast-)\b|\*)", re.IGNORECASE,
)

_DANGEROUS_SQLMAP_FLAGS = (
    "--os-shell", "--os-pwn", "--os-cmd", "--file-write",
    "--sql-shell", "--dump-all", "--reg-add", "--reg-del",
)

_OT_TEXT_WRITE_RE = re.compile(
    r"\b(?:writeproperty|write_register|write_coil|cpu\s+stop|setpoint=|write\s+node)\b",
    re.IGNORECASE,
)

_IPV4_OR_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")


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


def _extract_target_networks(kwargs: dict[str, Any]) -> list[ipaddress.IPv4Network]:
    """Extract all IPv4 addresses and CIDR networks referenced in tool args."""
    found: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()

    def _add_token(token: str) -> None:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return
        if isinstance(net, ipaddress.IPv4Network) and str(net) not in seen:
            seen.add(str(net))
            found.append(net)

    for key in ("ip", "target_ip", "device_ip", "host", "broker", "target"):
        val = str(kwargs.get(key) or "").strip()
        if not val:
            continue
        for match in _IPV4_OR_CIDR_RE.findall(val):
            _add_token(match)

    url = str(kwargs.get("url") or "").strip()
    if url:
        host = (urlparse(url).hostname or "").strip()
        if host:
            _add_token(host)
    return found


def _decode_payload_bytes(kwargs: dict[str, Any]) -> tuple[bytes | None, str]:
    raw_hex = str(kwargs.get("hex_data") or kwargs.get("payload_hex") or "").strip()
    raw_text = str(kwargs.get("data") or kwargs.get("payload") or "").strip()
    encoding = str(kwargs.get("encoding") or "").strip().lower()
    if raw_hex:
        cleaned = re.sub(r"[^0-9a-fA-F]", "", raw_hex)
        if cleaned and len(cleaned) % 2 == 0:
            try:
                return bytes.fromhex(cleaned), raw_text
            except ValueError:
                pass
    if raw_text:
        cleaned = re.sub(r"\s+", "", raw_text)
        min_hex_len = 2 if encoding == "hex" else 16
        if len(cleaned) >= min_hex_len and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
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
        if entry.get("port") is not None and (port is None or int(entry["port"]) != int(port)):
            continue
        # Fail-closed: if allowlist restricts to a specific register, register must be known & match
        if entry.get("register") is not None and (register is None or int(entry["register"]) != int(register)):
            continue
        return True
    return False


def _inspect_modbus_frames(
    run: Any,
    name: str,
    raw_bytes: bytes,
    target_ip: str | None,
    port: int,
) -> dict[str, Any] | None:
    """Walk all pipelined MBAP frames in raw_bytes; block any unauthorized write/diagnostic FC."""
    offset = 0
    total = len(raw_bytes)
    while offset < total:
        if total - offset < 8:
            return _deny(
                "firewall_ot_write_blocked",
                "ot_modbus_l7_guard",
                f"Blocked truncated/malformed Modbus TCP frame on port {port} via {name}.",
                target_ip=target_ip,
                port=port,
            )
        mbap_len = int.from_bytes(raw_bytes[offset + 4:offset + 6], "big")
        if mbap_len < 2 or offset + 6 + mbap_len > total:
            return _deny(
                "firewall_ot_write_blocked",
                "ot_modbus_l7_guard",
                f"Blocked malformed Modbus TCP MBAP length ({mbap_len}) on port {port} via {name}.",
                target_ip=target_ip,
                port=port,
            )
        fc = raw_bytes[offset + 7]
        if fc in _MODBUS_WRITE_FCS:
            reg_addr: int | None = None
            if fc in _MODBUS_SINGLE_REG_FCS and offset + 10 <= total:
                reg_addr = int.from_bytes(raw_bytes[offset + 8:offset + 10], "big")
            if not _is_ot_write_allowlisted(run, target_ip, port, reg_addr):
                return _deny(
                    "firewall_ot_write_blocked",
                    "ot_modbus_l7_guard",
                    f"Blocked raw Modbus TCP write/diagnostic function code 0x{fc:02X} on port {port} via {name}.",
                    target_ip=target_ip,
                    port=port,
                    function_code=f"0x{fc:02X}",
                )
        offset += 6 + mbap_len
    return None


def _check_ot_write_guard(
    run: Any,
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
) -> dict[str, Any] | None:
    primary_ip = target_ips[0] if target_ips else None

    if name == "modbus_write":
        try:
            port = int(kwargs.get("port", 502))
        except (TypeError, ValueError):
            port = 502
        reg = kwargs.get("address", kwargs.get("register"))
        try:
            reg_int = int(reg) if reg is not None else None
        except (TypeError, ValueError):
            reg_int = None
        if not _is_ot_write_allowlisted(run, primary_ip, port, reg_int):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_fail_closed",
                f"modbus_write is blocked by runtime OT fail-closed policy (no signed ot_write_allowlist entry for {primary_ip}:{port} reg={reg_int}).",
                target_ip=primary_ip,
                port=port,
            )
        return None

    if name not in ("tcp_send", "udp_send"):
        return None

    try:
        port = int(kwargs.get("port")) if kwargs.get("port") is not None else None
    except (TypeError, ValueError):
        port = None

    raw_bytes, raw_text = _decode_payload_bytes(kwargs)

    # Modbus TCP binary MBAP + multi-frame FC inspection
    if port in _MODBUS_PORTS and raw_bytes is not None:
        denial = _inspect_modbus_frames(run, name, raw_bytes, primary_ip, port)
        if denial is not None:
            return denial

    # S7comm binary inspection (port 102): TPKT(4) + COTP(3) + S7(0x32)
    if port == 102 and raw_bytes is not None:
        s7_idx = raw_bytes.find(b"\x32")
        if s7_idx != -1 and len(raw_bytes) > s7_idx + 10:
            param_slice = raw_bytes[s7_idx + 10:]
            if any(b in (0x05, 0x29) for b in param_slice[:2]) and not _is_ot_write_allowlisted(run, primary_ip, 102):
                return _deny(
                    "firewall_ot_write_blocked",
                    "ot_s7comm_l7_guard",
                    f"Blocked S7comm write/PLC-stop frame via {name}.",
                    target_ip=primary_ip,
                    port=102,
                )

    # OPC-UA (4840) / BACnet (47808) write payload check
    if port in (4840, 47808):
        is_text_write = bool(raw_text and _OT_TEXT_WRITE_RE.search(raw_text))
        # BACnet binary APDU WriteProperty (0x0F) / WritePropertyMultiple (0x10) / ReinitializeDevice (0x14)
        is_bacnet_bin_write = (
            port == 47808
            and raw_bytes is not None
            and len(raw_bytes) >= 8
            and raw_bytes[0] == 0x81
            and any(b in (0x0F, 0x10, 0x14) for b in raw_bytes[6:10])
        )
        if (is_text_write or is_bacnet_bin_write) and not _is_ot_write_allowlisted(run, primary_ip, port):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_protocol_write_guard",
                f"Blocked OT write payload on port {port} via {name}.",
                target_ip=primary_ip,
                port=port,
            )

    return None


def _check_cli_and_db_guards(name: str, kwargs: dict[str, Any]) -> dict[str, Any] | None:
    if name == "redis_cmd":
        raw_cmd = str(kwargs.get("command") or "").strip()
        try:
            tokens = [tok.upper() for tok in shlex.split(raw_cmd)]
        except ValueError:
            return _deny(
                "firewall_destructive_cmd_blocked",
                "redis_read_only_guard",
                f"Malformed Redis command blocked fail-closed: {raw_cmd!r}.",
            )
        if tokens:
            first = tokens[0]
            pair = " ".join(tokens[:2]) if len(tokens) >= 2 else first
            if first in _DANGEROUS_REDIS_CMDS or pair in _DANGEROUS_REDIS_COMPOUND:
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "redis_read_only_guard",
                    f"Destructive/mutating Redis command blocked by runtime firewall: {raw_cmd!r}.",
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
    target_ips: list[str],
) -> dict[str, Any] | None:
    if not target_ips or name not in _FRAGILE_HOST_FORBIDDEN_TOOLS:
        return None
    profiles = (getattr(run, "context", None) or {}).get("host_profiles") or {}
    for ip in target_ips:
        profile = profiles.get(ip)
        if not isinstance(profile, dict):
            continue
        device_class = profile.get("device_class", UNKNOWN_HOST)
        if device_class in (OT_PLC_FIELD, IOT_CONSTRAINED):
            return _deny(
                "firewall_host_policy_denied",
                f"host_class:{device_class}",
                f"Tool {name!r} is forbidden on {device_class} host {ip} to prevent service disruption.",
                target_ip=ip,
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
    target_nets = _extract_target_networks(kwargs)
    target_ips = [str(net.network_address) for net in target_nets if net.prefixlen == 32]

    # 1. Universal scope check + LANCE_ALLOWED_CIDR ceiling across all target networks
    if any(kwargs.get(key) not in (None, "") for key in _SCOPE_ARG_KEYS):
        scope_args = dict(kwargs)
        for key in ("target_ip", "device_ip"):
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
    if allowed_cidr is not None:
        for net in target_nets:
            if not net.subnet_of(allowed_cidr):
                return _deny(
                    "firewall_scope_denied",
                    "env_allowed_cidr",
                    f"Target {net} is outside LANCE_ALLOWED_CIDR ({allowed_cidr}).",
                    target_ip=str(net),
                )

    # 2. Binary / L7 OT write guard
    ot_refusal = _check_ot_write_guard(run, name, kwargs, target_ips)
    if ot_refusal is not None:
        return ot_refusal

    # 3. Host-class fragility guard (OT PLC / Constrained MCU) across ALL target IPs
    host_refusal = _check_host_class_policy(run, name, target_ips)
    if host_refusal is not None:
        return host_refusal

    # 4. Destructive CLI / DB flags guard
    cli_refusal = _check_cli_and_db_guards(name, kwargs)
    if cli_refusal is not None:
        return cli_refusal

    return None
