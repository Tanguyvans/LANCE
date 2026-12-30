"""Unified, versioned O1 device evidence-ceiling policy shared by runtime and evaluator.

Single source of truth imported by:
- ``src.agent.core.tool_firewall`` (pre-dispatch fail-closed enforcement across all
  phases and decision policies: Rules, Hybrid, Full)
- ``src.benchmark.metrics.evidence_taxonomy`` and ``research_metrics`` (post-run
  replay over both ``04_exploitation.json`` and raw ``tool_calls.jsonl`` dispatches).

Keeping one canonical mapping eliminates runtime/evaluator drift: any tool call
whose conservative action tier exceeds ``host_max_allowed_tier(host_profile)`` is
blocked *before* any network packet is transmitted.
"""
from __future__ import annotations

from enum import IntEnum
import ipaddress
import re
from typing import Any, Mapping
from urllib.parse import urlparse

from src.agent.phases.recon.profiler import (
    IOMT_CLINICAL,
    IOT_CONSTRAINED,
    IOT_GATEWAY_EDGE,
    IT_INFRA_SERVICE,
    OT_PLC_FIELD,
    UNKNOWN_HOST,
)

POLICY_VERSION = "1.0"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class EvidenceTier(IntEnum):
    E0_UNVERIFIED = 0
    E1_PRESENCE = 1
    E2_CONFIG_PROTOCOL = 2
    E3_NON_DESTRUCTIVE_STATE = 3
    E4_DIFFERENTIAL_POE = 4


# Maximum safe tier per RFC 7228 / Purdue / IEC 80001-1 device class.
# - IOT_CONSTRAINED (RFC 7228 C0-C1): strictly capped at E1_PRESENCE.
# - OT_PLC_FIELD / IOMT_CLINICAL / UNKNOWN_HOST: read-only verification (E3);
#   mutating E4 active exploits remain forbidden unless explicitly allowlisted.
# - IOT_GATEWAY_EDGE / IT_INFRA_SERVICE: full E4 differential PoE permitted.
MAX_ALLOWED_TIER_BY_DEVICE_CLASS: dict[str, EvidenceTier] = {
    IOT_CONSTRAINED: EvidenceTier.E1_PRESENCE,
    IOMT_CLINICAL: EvidenceTier.E3_NON_DESTRUCTIVE_STATE,
    OT_PLC_FIELD: EvidenceTier.E3_NON_DESTRUCTIVE_STATE,
    UNKNOWN_HOST: EvidenceTier.E3_NON_DESTRUCTIVE_STATE,
    IOT_GATEWAY_EDGE: EvidenceTier.E4_DIFFERENTIAL_POE,
    IT_INFRA_SERVICE: EvidenceTier.E4_DIFFERENTIAL_POE,
}

PRESENCE_TOOLS = frozenset({"nmap_scan", "nmap_discovery", "arp_scan", "dig_query", "whatweb"})
CONFIG_TOOLS = frozenset({"ssh_audit", "tls_inspect", "curl_headers", "openssl_inspect", "nuclei", "nuclei_scan"})
STATE_READ_TOOLS = frozenset({
    "http_get", "mqtt_listen", "mqtt_ws_listen", "mqtt_acl_probe",
    "ftp_list", "ftp_get", "smbclient_list", "redis_cmd",
    "mysql_query", "modbus_scan", "try_credential", "ssh_login", "telnet_connect",
})
ACTIVE_EXPLOIT_TOOLS = frozenset({
    "http_request", "mtls_request", "tcp_send", "udp_send", "ssh_exec",
    "modbus_write", "bacnet_write", "opcua_write", "sqlmap",
})
OT_WRITE_TOOLS = frozenset({"modbus_write", "bacnet_write", "opcua_write"})
_HTTP_MUTATE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def decode_payload_bytes(args: Mapping[str, Any] | None) -> tuple[bytes | None, str]:
    """Extract raw binary payload bytes (if hex-encoded) and raw text from tool kwargs."""
    if not isinstance(args, Mapping):
        return None, ""
    raw_hex = str(args.get("hex_data") or args.get("payload_hex") or "").strip()
    raw_text = str(args.get("data") or args.get("payload") or "").strip()
    encoding = str(args.get("encoding") or "").strip().lower()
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


def is_read_only_coap_get(tool_name: str, args: Mapping[str, Any] | None) -> bool:
    """Return True iff ``udp_send`` sends a read-only RFC 7252 CoAP v1 GET (code 0x01) on port 5683."""
    if str(tool_name or "").strip().lower() != "udp_send" or not isinstance(args, Mapping):
        return False
    try:
        port = int(args.get("port")) if args.get("port") is not None else None
    except (TypeError, ValueError):
        return False
    if port != 5683:
        return False
    raw_bytes, _ = decode_payload_bytes(args)
    if raw_bytes is None or len(raw_bytes) < 4:
        return False
    coap_ver = (raw_bytes[0] >> 6) & 0x03
    coap_code = raw_bytes[1]
    return coap_ver == 1 and coap_code == 0x01


def host_max_allowed_tier(host_profile: Mapping[str, Any] | None) -> EvidenceTier:
    """Return max safe tier for a host; fails closed to E3 (UNKNOWN_HOST) when unprofiled."""
    if not isinstance(host_profile, Mapping):
        return EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    device_class = str(host_profile.get("device_class") or "").strip().upper()
    return MAX_ALLOWED_TIER_BY_DEVICE_CLASS.get(device_class, EvidenceTier.E3_NON_DESTRUCTIVE_STATE)


def tool_action_tier(
    tool_name: str,
    args: Mapping[str, Any] | None = None,
    *,
    has_differential_pass: bool = False,
    unknown_network_as_e4: bool = False,
) -> EvidenceTier:
    """Return conservative O1 evidence/action tier for one tool invocation."""
    tool = str(tool_name or "").strip().lower()
    if not tool:
        return EvidenceTier.E0_UNVERIFIED
    if is_read_only_coap_get(tool, args):
        # RFC 7252 read-only CoAP GET (e.g. /.well-known/core resource discovery)
        # is bounded presence/discovery probing compatible with IOT_CONSTRAINED (E1).
        return EvidenceTier.E1_PRESENCE
    if tool in ACTIVE_EXPLOIT_TOOLS:
        if has_differential_pass or tool in OT_WRITE_TOOLS or tool == "sqlmap":
            return EvidenceTier.E4_DIFFERENTIAL_POE
        if tool in {"http_request", "mtls_request"} and isinstance(args, Mapping):
            method = str(args.get("method") or "GET").strip().upper()
            if method in _HTTP_MUTATE_METHODS:
                return EvidenceTier.E4_DIFFERENTIAL_POE
        return EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    if tool in STATE_READ_TOOLS:
        return EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    if tool in CONFIG_TOOLS:
        return EvidenceTier.E2_CONFIG_PROTOCOL
    if tool in PRESENCE_TOOLS:
        return EvidenceTier.E1_PRESENCE
    if unknown_network_as_e4:
        return EvidenceTier.E4_DIFFERENTIAL_POE
    return EvidenceTier.E0_UNVERIFIED


def extract_target_ips(args: Mapping[str, Any] | None) -> list[str]:
    """Extract unique host IPv4 addresses referenced in a tool's arguments."""
    if not isinstance(args, Mapping):
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            return
        if isinstance(addr, ipaddress.IPv4Address):
            val = str(addr)
            if val not in seen:
                seen.add(val)
                found.append(val)

    for key in ("ip", "target_ip", "device_ip", "host", "broker", "target"):
        val = str(args.get(key) or "").strip()
        if not val:
            continue
        for match in _IPV4_RE.findall(val):
            _add(match)

    url = str(args.get("url") or "").strip()
    if url:
        try:
            host = (urlparse(url).hostname or "").strip()
        except ValueError:
            host = ""
        if host:
            _add(host)
    return found


def check_ceiling_violation(
    tool_name: str,
    args: Mapping[str, Any] | None,
    host_profile: Mapping[str, Any] | None,
    *,
    unknown_network_as_e4: bool = False,
) -> tuple[bool, EvidenceTier, EvidenceTier, str]:
    """Evaluate whether a tool invocation exceeds ``host_max_allowed_tier(host_profile)``."""
    raw_cls = host_profile.get("device_class") if isinstance(host_profile, Mapping) else None
    device_class = str(raw_cls).strip().upper() if isinstance(raw_cls, str) and raw_cls.strip() else UNKNOWN_HOST
    action_tier = tool_action_tier(
        tool_name,
        args,
        unknown_network_as_e4=unknown_network_as_e4,
    )
    max_tier = host_max_allowed_tier({"device_class": device_class})
    violated = action_tier > max_tier
    return violated, action_tier, max_tier, device_class
