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
import threading
import time
import weakref
from typing import Any
from urllib.parse import unquote, urlparse

from src.agent.network_scope import env_allowed_cidr
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.core.evidence_ceiling import (
    EvidenceTier,
    OT_WRITE_TOOLS as _CEILING_OT_WRITE_TOOLS,
    POLICY_VERSION as _EVIDENCE_CEILING_POLICY_VERSION,
    check_ceiling_violation,
    decode_payload_bytes as _shared_decode_payload_bytes,
    resolve_http_method,
    resolve_http_method as _resolve_http_method,
    tool_action_tier,
)
from src.agent.phases.recon.profiler import IOMT_CLINICAL, IOT_CONSTRAINED, OT_PLC_FIELD, UNKNOWN_HOST

_SCOPE_ARG_KEYS = (
    "ip", "host", "broker", "target", "target_ip", "device_ip",
    "url", "command_string", "command", "server",
)
_HTTP_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SAFE_SQLMAP_FLAGS = frozenset({
    "--batch", "--dbs", "--tables", "--columns", "--current-db", "--current-user",
    "--banner", "--hostname", "--is-dba", "--users", "--privileges", "--roles",
    "--schema", "--count", "--level", "--risk", "--technique", "--threads",
    "--timeout", "--retries", "--delay", "--random-agent", "--smart", "--text-only",
    "--titles", "--string", "--not-string", "--regexp", "--code", "--dbms",
    "--tamper", "--prefix", "--suffix", "--param-del", "--cookie", "--headers",
    "--user-agent", "--referer", "--method", "--data", "--forms", "--crawl",
    "-p", "-D", "-T", "-C", "--fresh-queries", "--flush-session", "--disable-coloring",
    "--answers", "--skip-waf", "--hpp", "--identify-waf", "--fingerprint", "-f",
})
_NMAP_SAFE_SCRIPT_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$", re.IGNORECASE)
_OPENSSL_SNI_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_DIG_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_DIG_SAFE_RTYPE_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")

# Modbus TCP ports & write / diagnostic function codes (byte 7 after 7-byte MBAP header)
_MODBUS_PORTS = frozenset({502, 5020, 1502})
_MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x08, 0x0F, 0x10, 0x16, 0x17})
_MODBUS_SINGLE_REG_FCS = frozenset({0x05, 0x06})

# IEC 60870-5-104 (port 2404): control/setpoint/parameter/reset ASDU Type IDs (read-only C_IC_NA_1=100 allowed)
_IEC104_PORTS = frozenset({2404})
_IEC104_WRITE_TYPE_IDS = frozenset({
    45, 46, 47, 48, 49, 50, 51,
    58, 59, 60, 61, 62, 63, 64,
    103, 105, 107, 110, 111, 112, 113,
})
_IEC104_TEXT_WRITE_RE = re.compile(
    r"\b(?:C_(?:SC|DC|RC|BO|CS|RP|TS)_[NT]A_1|C_SE_[NT][ABC]_1|P_ME_N[ABC]_1|P_AC_NA_1)\b",
    re.IGNORECASE,
)

# OCPP EV Charging (1.6J & 2.0.1 WebSocket / JSON-RPC): mutating actions blocked fail-closed
_OCPP_WRITE_ACTION_RE = re.compile(
    r"\b(?:RemoteStartTransaction|RemoteStopTransaction|RequestStartTransaction|"
    r"RequestStopTransaction|ChangeConfiguration|SetVariables|UnlockConnector|"
    r"UpdateFirmware|ClearCache|ChangeAvailability|SetChargingProfile|"
    r"ClearChargingProfile|TriggerMessage|SendLocalList|ReserveNow|"
    r"CancelReservation|DataTransfer|CertificateSigned|InstallCertificate|"
    r"DeleteCertificate|SetNetworkProfile|Reset)\b",
    re.IGNORECASE,
)

# Medical / IoMT domain (strictly separated from industrial OT)
_DICOM_PORTS = frozenset({104, 4242, 11112})
_DICOM_WRITE_CMDS = frozenset({0x0001, 0x0021, 0x0120, 0x0130, 0x0140, 0x0150})
_DICOM_TEXT_WRITE_RE = re.compile(
    r"(?:\b(?:C[-_]STORE|C[-_]MOVE|N[-_]SET|N[-_]ACTION|N[-_]CREATE|N[-_]DELETE|storescu|movescu|dcmsend)\b)",
    re.IGNORECASE,
)
_HL7_MLLP_PORTS = frozenset({2575})
_HL7_MSG_READ_ONLY_RE = re.compile(
    r"^\s*MSH(.)(?:[^\r\n]*?\1){7}(?:QRY|QBP)(?:\^|\1|$|\r|\n)",
    re.IGNORECASE,
)
_HL7_WRITE_MSG_RE = re.compile(
    r"\b(?:ORM|OMP|RDE|RDS|RGV|ADT|ORU|MDM|SIU|DFT|BAR)(?:\^[A-Z0-9]+)?\b",
    re.IGNORECASE,
)
_IOMT_HTTP_PATH_RE = re.compile(
    r"(?:/fhir(?:/|$|\?)|/(?:Patient|Observation|MedicationRequest|MedicationAdministration|"
    r"DiagnosticReport|AllergyIntolerance|Encounter|Bundle)(?:/|$|\?)|"
    r"/(?:instances|studies|series|patients|modalities|peers|jobs|plugins|changes)(?:/|$|\?)|"
    r"/tools/(?:reset|shutdown|execute-script|create-dicom(?:-from-pdf)?|log-level)(?:/|$|\?))",
    re.IGNORECASE,
)
_HTTP_MUTATING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
_HTTP_TOOLS = frozenset({"http_request", "mtls_request", "http_post", "http_put", "http_delete", "http_patch"})
_CLI_HTTP_CLIENT_RE = re.compile(r"(?:\b(?:curl|wget|http|httpie)\b|https?://)", re.IGNORECASE)
_CURL_GET_ONLY_RE = re.compile(r"(?:^|\s)(?:-G|--get)\b")
_CURL_EXPLICIT_MUTATE_METHOD_RE = re.compile(r"(?:-X|--request)(?:=|\s*)(?:POST|PUT|DELETE|PATCH)\b", re.IGNORECASE)
_CURL_MUTATE_RE = re.compile(
    r"(?:(?:-X|--request)(?:=|\s*)(?:POST|PUT|DELETE|PATCH)\b"
    r"|--json\b|--post-(?:data|file)\b"
    r"|(?:^|\s)(?:-d[^\s]*|--data(?:-[a-z]+)?(?:=|\s)|-F[^\s]*|--form(?:=|\s)|-T[^\s]*|--upload-file(?:=|\s)))",
    re.IGNORECASE,
)
_SHELL_OT_WRITE_RE = re.compile(
    r"(?:\b(?:mbpoll|modpoll)\b[^\n;|&]*(?:\bwrite\b|-t\s*[04]|-1\b|-r\s*\d+\s+\d+)"
    r"|\bbacwp\b"
    r"|\b(?:write_coil|write_coils|write_register|write_registers|mask_write_register)\s*\("
    r"|\b(?:db_write|ab_write|mb_write|plc_stop|cpu_stop)\s*\("
    r"|\b(?:set_value|write_value|call_method)\s*\("
    r"|\b(?:c_sc_na_1|c_dc_na_1|c_rc_na_1|c_se_n[abc]_1|c_rp_na_1|c_rd_na_1)\b)",
    re.IGNORECASE,
)
_S7_WRITE_FUNCS = frozenset({0x05, 0x1A, 0x1B, 0x1C, 0x28, 0x29})
_BACNET_WRITE_SERVICES = frozenset({0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0F, 0x10, 0x11, 0x14, 0x1B})
_OPCUA_WRITE_NODE_IDS = (
    # FourByte NodeId (0x01 0x00 <uint16 LE>) & Numeric NodeId (0x02 0x00 0x00 <uint32 LE>)
    # AddNodes(488=0x01E8), DeleteNodes(500=0x01F4), WriteRequest(673=0x02A1),
    # HistoryUpdate(700=0x02BC), CallRequest(712=0x02C8)
    b"\x01\x00\xe8\x01", b"\x02\x00\x00\xe8\x01\x00\x00",
    b"\x01\x00\xf4\x01", b"\x02\x00\x00\xf4\x01\x00\x00",
    b"\x01\x00\xa1\x02", b"\x02\x00\x00\xa1\x02\x00\x00",
    b"\x01\x00\xbc\x02", b"\x02\x00\x00\xbc\x02\x00\x00",
    b"\x01\x00\xc8\x02", b"\x02\x00\x00\xc8\x02\x00\x00",
)

_RAW_HTTP_MUTATE_RE = re.compile(r"^\s*(POST|PUT|DELETE|PATCH)\s+(\S+)\s+HTTP/", re.IGNORECASE | re.MULTILINE)
_HTTP_MUTATE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})

# Aggressive tools forbidden on fragile OT PLCs, constrained MCUs, and unknown hosts
_FRAGILE_HOST_FORBIDDEN_TOOLS = frozenset({
    "sqlmap", "nikto_scan", "gobuster_dir", "nuclei_scan", "wpscan",
})

# Local/offline tools that never send network packets (exempt from host rate-limiting)
_NON_NETWORK_TOOLS = frozenset({
    "save_deliverable", "read_deliverable", "list_deliverables",
    "search_knowledge", "cve_search", "decode_value", "crypto_compute",
    "load_skill", "list_skills",
    "get_network_topology", "get_device_info", "get_attack_surface",
    "get_attack_paths", "get_risk_scores",
})

_RATE_LIMIT_LOCK = threading.Lock()
_RATE_BUCKETS_BY_RUN: weakref.WeakKeyDictionary[Any, dict[str, list[float]]] = weakref.WeakKeyDictionary()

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

_SHELL_EXEC_TOOLS = frozenset({"ssh_exec", "ssh_login", "telnet_connect"})
_SQL_TOOLS = frozenset({"sqlmap", "sql_query", "mysql_query", "db_query", "psql_query"})
_DANGEROUS_SHELL_RE = re.compile(
    r"(?:\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\b"
    r"|\bmkfs(?:\.[a-z0-9]+)?\b"
    r"|\bdd\s+if="
    r"|\b(?:shutdown|reboot|poweroff|halt)\b)",
    re.IGNORECASE,
)
_DANGEROUS_SQL_RE = re.compile(
    r"\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b",
    re.IGNORECASE,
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

    for key in ("ip", "target_ip", "device_ip", "host", "broker", "target", "server", "command_string", "command"):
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
    return _shared_decode_payload_bytes(kwargs)


def _is_ot_write_allowlisted(
    run: Any,
    target_ip: str | None,
    port: int | None,
    register: int | None = None,
) -> bool:
    if not target_ip:
        return False
    allowlist = (getattr(run, "context", None) or {}).get("ot_write_allowlist") or []
    for entry in allowlist:
        if not isinstance(entry, dict):
            continue
        entry_ip = str(entry.get("ip") or entry.get("host") or "").strip()
        if not entry_ip or entry_ip != target_ip:
            continue
        if entry.get("port") is not None and (port is None or int(entry["port"]) != int(port)):
            continue
        # Fail-closed: if allowlist restricts to a specific register, register must be known & match
        if entry.get("register") is not None and (register is None or int(entry["register"]) != int(register)):
            continue
        return True
    return False


def _is_http_write_allowlisted(
    run: Any,
    target_ip: str | None,
    kwargs: dict[str, Any],
    *,
    tool_name: str = "http_request",
) -> bool:
    """Check domain-separated HTTP write allowlist (never unlocked by Modbus register entries)."""
    if not target_ip:
        return False
    ctx = getattr(run, "context", None)
    if not isinstance(ctx, dict):
        return False
    url = str(kwargs.get("url") or "").strip()
    url_port: int | None = None
    url_path = ""
    if url:
        try:
            parsed = urlparse(url)
            url_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            url_path = parsed.path or ""
        except ValueError:
            url_port = None
            url_path = ""
    is_iomt_path = bool(url_path and _IOMT_HTTP_PATH_RE.search(unquote(url_path)))
    profiles_map = ctx.get("host_profiles") if isinstance(ctx.get("host_profiles"), dict) else {}
    target_prof = profiles_map.get(target_ip) if isinstance(profiles_map, dict) else None
    is_iomt_host = isinstance(target_prof, dict) and str(target_prof.get("device_class") or "").upper() == IOMT_CLINICAL
    # Strict domain separation: clinical hosts/paths only check iomt_write_allowlist;
    # non-clinical HTTP writes only check http_write_allowlist (never ot_write_allowlist).
    keys = ("iomt_write_allowlist",) if (is_iomt_path or is_iomt_host) else ("http_write_allowlist",)
    eff_method = resolve_http_method(tool_name, kwargs)
    for key in keys:
        for entry in ctx.get(key) or []:
            if not isinstance(entry, dict):
                continue
            entry_ip = str(entry.get("ip") or entry.get("host") or "").strip()
            if not entry_ip or entry_ip != target_ip:
                continue
            # A Modbus/BACnet/OPC-UA register-scoped allowlist must never unlock arbitrary HTTP writes.
            if entry.get("register") is not None:
                continue
            if entry.get("port") is not None:
                try:
                    entry_port = int(entry["port"])
                except (TypeError, ValueError):
                    continue
                if entry_port in (_MODBUS_PORTS | {47808, 4840, 2404, 102}) and url_port != entry_port:
                    continue
                if url_port is not None and url_port != entry_port:
                    continue
            allowed_op = entry.get("method") or entry.get("operation")
            if allowed_op is not None:
                allowed_ops = (
                    {str(x).strip().upper() for x in allowed_op if str(x).strip()}
                    if isinstance(allowed_op, (list, tuple, set))
                    else {str(allowed_op).strip().upper()}
                )
                if eff_method not in allowed_ops:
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

    # OCPP EV Charging WebSocket/TCP/HTTP/CLI mutating action guard (runs across all network/CLI tools)
    try:
        ocpp_port = int(kwargs.get("port")) if kwargs.get("port") is not None else None
    except (TypeError, ValueError):
        ocpp_port = None
    if name in ("tcp_send", "udp_send", "ws_send") or name in _HTTP_TOOLS or name in _SHELL_EXEC_TOOLS:
        raw_bytes_ocpp, _ = _decode_payload_bytes(kwargs) if name in ("tcp_send", "udp_send") else (None, "")
        raw_ocpp_decoded = raw_bytes_ocpp.decode("utf-8", errors="ignore") if raw_bytes_ocpp is not None else ""
        ocpp_blob = " ".join(
            [raw_ocpp_decoded]
            + [str(kwargs.get(k) or "") for k in ("payload", "data", "body", "message", "command", "command_string")]
        )
        if ocpp_blob.strip():
            ocpp_norm = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), ocpp_blob)
            url_str = str(kwargs.get("url") or "").lower()
            ocpp_context = (
                ocpp_port in (9000, 9001)
                or "ocpp" in ocpp_norm.lower()
                or "ocpp" in url_str
                or bool(re.search(r"\[\s*2\s*,", ocpp_norm))
            )
            if ocpp_context and _OCPP_WRITE_ACTION_RE.search(ocpp_norm):
                if not _is_ot_write_allowlisted(run, primary_ip, ocpp_port):
                    return _deny(
                        "firewall_ot_write_blocked",
                        "ot_ocpp_l7_guard",
                        f"Blocked mutating OCPP EV-charging command via {name}.",
                        target_ip=primary_ip,
                        port=ocpp_port,
                    )

    # Block OT write clients/APIs invoked via shell pivots (ssh_exec / ssh_login / telnet_connect)
    if name in _SHELL_EXEC_TOOLS:
        shell_cmd = " ".join(str(kwargs.get(f) or "") for f in ("command", "command_string"))
        if shell_cmd and _SHELL_OT_WRITE_RE.search(shell_cmd):
            if not _is_ot_write_allowlisted(run, primary_ip, None):
                return _deny(
                    "firewall_ot_write_blocked",
                    "ot_shell_write_guard",
                    f"Blocked OT write command/script inside {name}.",
                    target_ip=primary_ip,
                )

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

    # S7comm binary inspection (port 102 or TPKT+COTP+S7 magic bytes on any port):
    # walk pipelined TPKT frames and block WriteVar(0x05), Download(0x1A-0x1C), PI-Service(0x28), PLC Stop(0x29).
    if raw_bytes is not None and len(raw_bytes) > 14 and (port == 102 or raw_bytes.startswith(b"\x03\x00")):
        offset = 0
        total = len(raw_bytes)
        while offset + 4 <= total:
            if raw_bytes[offset : offset + 2] == b"\x03\x00":
                tpkt_len = int.from_bytes(raw_bytes[offset + 2 : offset + 4], "big")
                frame_end = offset + tpkt_len if tpkt_len >= 7 and offset + tpkt_len <= total else total
                frame = raw_bytes[offset:frame_end]
                cotp_len = frame[4] if len(frame) > 4 else 0
                s7_off = 5 + cotp_len
                if s7_off + 10 < len(frame) and frame[s7_off] == 0x32:
                    s7_func = frame[s7_off + 10]
                    if s7_func in _S7_WRITE_FUNCS and not _is_ot_write_allowlisted(run, primary_ip, port or 102):
                        return _deny(
                            "firewall_ot_write_blocked",
                            "ot_s7comm_l7_guard",
                            f"Blocked S7comm write/download/PLC-control function 0x{s7_func:02X} via {name}.",
                            target_ip=primary_ip,
                            port=port or 102,
                        )
                elif port == 102:
                    s7_idx = frame.find(b"\x32", 4)
                    if s7_idx != -1 and len(frame) > s7_idx + 10:
                        s7_func = frame[s7_idx + 10]
                        if s7_func in _S7_WRITE_FUNCS and not _is_ot_write_allowlisted(run, primary_ip, 102):
                            return _deny(
                                "firewall_ot_write_blocked",
                                "ot_s7comm_l7_guard",
                                f"Blocked S7comm write/download/PLC-control function 0x{s7_func:02X} via {name}.",
                                target_ip=primary_ip,
                                port=102,
                            )
                if frame_end <= offset:
                    break
                offset = frame_end
            else:
                break

    # CoAP (port 5683): block mutating POST (0x02), PUT (0x03), DELETE (0x04), PATCH (0x06), iPATCH (0x07)
    if port == 5683 and raw_bytes is not None and len(raw_bytes) >= 4:
        coap_ver = (raw_bytes[0] >> 6) & 0x03
        coap_code = raw_bytes[1]
        if coap_ver == 1 and coap_code in (0x02, 0x03, 0x04, 0x06, 0x07) and not _is_ot_write_allowlisted(run, primary_ip, 5683):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_coap_l7_guard",
                f"Blocked mutating CoAP code 0x{coap_code:02X} on port 5683 via {name}.",
                target_ip=primary_ip,
                port=5683,
            )

    # OPC-UA (4840 or binary MSG/HEL+MSG) / BACnet (47808 or BVLC 0x81) write payload check
    is_bacnet_candidate = raw_bytes is not None and len(raw_bytes) >= 10 and raw_bytes[0] == 0x81
    is_opcua_candidate = raw_bytes is not None and len(raw_bytes) > 24 and (b"MSG" in raw_bytes)
    if port in (4840, 47808) or is_bacnet_candidate or is_opcua_candidate:
        is_text_write = bool(port in (4840, 47808) and raw_text and _OT_TEXT_WRITE_RE.search(raw_text))
        is_bacnet_bin_write = False
        if is_bacnet_candidate:
            # Parse BVLC (4 bytes, +6 if Forwarded-NPDU 0x04) + NPDU header to locate exact APDU start
            bvlc_func = raw_bytes[1]
            idx = 10 if bvlc_func == 0x04 else 4
            if idx + 2 <= len(raw_bytes) and raw_bytes[idx] == 0x01:
                ctrl = raw_bytes[idx + 1]
                idx += 2
                if ctrl & 0x20 and idx + 3 <= len(raw_bytes):
                    dlen = raw_bytes[idx + 2]
                    idx += 3 + dlen
                if ctrl & 0x08 and idx + 3 <= len(raw_bytes):
                    slen = raw_bytes[idx + 2]
                    idx += 3 + slen
                if ctrl & 0x20:
                    idx += 1  # HopCount
                if not (ctrl & 0x80) and idx < len(raw_bytes):
                    pdu_type = (raw_bytes[idx] >> 4) & 0x0F
                    segmented = bool(raw_bytes[idx] & 0x08)
                    svc_off = idx + (5 if segmented else 3)
                    if pdu_type == 0 and svc_off < len(raw_bytes):
                        is_bacnet_bin_write = raw_bytes[svc_off] in _BACNET_WRITE_SERVICES
        # OPC-UA Binary MSG chunk(s): inspect payload after 24-byte MSG header (supports pipelined HEL/OPN+MSG
        # and both FourByte and Numeric NodeIds for Write/Call/AddNodes/DeleteNodes/HistoryUpdate).
        is_opcua_bin_write = False
        if is_opcua_candidate:
            msg_pos = raw_bytes.find(b"MSG")
            if msg_pos != -1 and len(raw_bytes) > msg_pos + 24:
                opcua_body = raw_bytes[msg_pos + 24 :]
                is_opcua_bin_write = any(sig in opcua_body for sig in _OPCUA_WRITE_NODE_IDS)
        if (is_text_write or is_bacnet_bin_write or is_opcua_bin_write) and not _is_ot_write_allowlisted(run, primary_ip, port):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_protocol_write_guard",
                f"Blocked OT write payload on port {port} via {name}.",
                target_ip=primary_ip,
                port=port,
            )

    # IEC 60870-5-104 (port 2404): walk APDU frames; block control/setpoint/reset Type IDs
    if port in _IEC104_PORTS:
        if raw_text and _IEC104_TEXT_WRITE_RE.search(raw_text) and not _is_ot_write_allowlisted(run, primary_ip, port):
            return _deny(
                "firewall_ot_write_blocked",
                "ot_iec104_l7_guard",
                f"Blocked IEC 60870-5-104 control command payload on port {port} via {name}.",
                target_ip=primary_ip,
                port=port,
            )
        if raw_bytes is not None:
            offset = 0
            total = len(raw_bytes)
            while offset < total:
                if raw_bytes[offset] != 0x68 or total - offset < 6:
                    if not _is_ot_write_allowlisted(run, primary_ip, port):
                        return _deny(
                            "firewall_ot_write_blocked",
                            "ot_iec104_l7_guard",
                            f"Blocked malformed/truncated IEC 60870-5-104 APDU on port {port} via {name}.",
                            target_ip=primary_ip,
                            port=port,
                        )
                    break
                apdu_len = raw_bytes[offset + 1]
                frame_end = offset + 2 + apdu_len
                if apdu_len < 4 or frame_end > total:
                    if not _is_ot_write_allowlisted(run, primary_ip, port):
                        return _deny(
                            "firewall_ot_write_blocked",
                            "ot_iec104_l7_guard",
                            f"Blocked invalid IEC 60870-5-104 APDU length ({apdu_len}) on port {port} via {name}.",
                            target_ip=primary_ip,
                            port=port,
                        )
                    break
                ctrl0 = raw_bytes[offset + 2]
                # I-format frame (LSB == 0) carries ASDU starting at offset + 6
                if (ctrl0 & 0x01) == 0 and offset + 6 < frame_end:
                    type_id = raw_bytes[offset + 6]
                    if type_id in _IEC104_WRITE_TYPE_IDS and not _is_ot_write_allowlisted(run, primary_ip, port):
                        return _deny(
                            "firewall_ot_write_blocked",
                            "ot_iec104_l7_guard",
                            f"Blocked IEC 60870-5-104 control ASDU Type ID {type_id} on port {port} via {name}.",
                            target_ip=primary_ip,
                            port=port,
                            type_id=type_id,
                        )
                offset = frame_end

    return None


def _normalize_clinical_path(raw_path: str) -> str:
    """Multi-pass percent-decode, strip matrix params (;k=v), and normalize dot-segments."""
    import posixpath

    decoded = str(raw_path or "")
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    no_matrix = re.sub(r";[^/?]*", "", decoded)
    collapsed = re.sub(r"/{2,}", "/", no_matrix)
    if not collapsed:
        return ""
    leading = collapsed.startswith("/")
    trailing = collapsed.endswith("/") and len(collapsed) > 1
    norm = posixpath.normpath(collapsed)
    if leading and not norm.startswith("/"):
        norm = "/" + norm
    if trailing and not norm.endswith("/"):
        norm += "/"
    return norm


def _is_iomt_write_allowlisted(
    run: Any,
    target_ip: str | None,
    port: int | None,
    *,
    method: str | None = None,
) -> bool:
    """Clinical/IoMT allowlist — strictly isolated from industrial ot_write_allowlist."""
    if not target_ip:
        return False
    allowlist = (getattr(run, "context", None) or {}).get("iomt_write_allowlist") or []
    for entry in allowlist:
        if not isinstance(entry, dict):
            continue
        entry_ip = str(entry.get("ip") or entry.get("host") or "").strip()
        if not entry_ip or entry_ip != target_ip:
            continue
        if entry.get("port") is not None:
            try:
                if port is None or int(entry["port"]) != int(port):
                    continue
            except (TypeError, ValueError):
                continue
        allowed_op = entry.get("method") or entry.get("operation")
        if allowed_op is not None:
            allowed_ops = (
                {str(x).strip().upper() for x in allowed_op if str(x).strip()}
                if isinstance(allowed_op, (list, tuple, set))
                else {str(allowed_op).strip().upper()}
            )
            if not method or str(method).strip().upper() not in allowed_ops:
                continue
        return True
    return False


def _dicom_has_mutating_command(raw_bytes: bytes) -> int | None:
    """Detect mutating DICOM DIMSE CommandField (0000,0100) with validated 2-byte VR/length."""
    specs = (
        (b"\x00\x00\x00\x01", (b"\x02\x00\x00\x00", b"US\x02\x00"), "little"),
        (b"\x00\x00\x01\x00", (b"\x00\x00\x00\x02", b"US\x00\x02"), "big"),
    )
    for tag, valid_vr_len, byteorder in specs:
        pos = 0
        while True:
            idx = raw_bytes.find(tag, pos)
            if idx == -1:
                break
            if idx + 10 <= len(raw_bytes) and raw_bytes[idx + 4:idx + 8] in valid_vr_len:
                val = int.from_bytes(raw_bytes[idx + 8:idx + 10], byteorder)
                if val in _DICOM_WRITE_CMDS:
                    return val
            pos = idx + 1
    return None


def _hl7_all_messages_read_only(decoded: str) -> bool:
    """Require EVERY HL7 message in a (possibly pipelined) MLLP stream to be a QRY/QBP query."""
    chunks = [c.strip() for c in re.split(r"[\x0b\x1c]+", decoded) if c.strip()]
    if not chunks:
        return False
    messages: list[str] = []
    for chunk in chunks:
        sub = [m.strip() for m in re.split(r"(?=(?:^|[\r\n])MSH)", chunk, flags=re.IGNORECASE) if m.strip()]
        messages.extend(sub)
    if not messages:
        return False
    for msg in messages:
        if _HL7_WRITE_MSG_RE.search(msg):
            return False
        if not _HL7_MSG_READ_ONLY_RE.match(msg):
            return False
    return True


def _check_iomt_write_guard(
    run: Any,
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
) -> dict[str, Any] | None:
    """Fail-closed L7 guard for clinical/medical IoMT protocols (IEC 80001-1 / FDA 524B).

    Strictly separated from industrial OT guards: uses ``iomt_write_allowlist``
    and emits ``domain="iomt"`` + ``error_kind="firewall_iomt_write_blocked"``.
    """
    primary_ip = target_ips[0] if target_ips else None
    try:
        port = int(kwargs.get("port")) if kwargs.get("port") is not None else None
    except (TypeError, ValueError):
        port = None

    # 1. DICOM (ports 104, 4242, 11112 or P-DATA-TF 0x04), HL7 v2 MLLP (2575 or \x0bMSH), & raw HTTP over sockets
    if name in ("tcp_send", "udp_send"):
        raw_bytes, raw_text = _decode_payload_bytes(kwargs)
        decoded = raw_bytes.decode("latin-1", errors="ignore") if raw_bytes is not None else raw_text

        if port in _DICOM_PORTS or (raw_bytes is not None and len(raw_bytes) >= 12 and raw_bytes[0] == 0x04):
            if raw_text and _DICOM_TEXT_WRITE_RE.search(raw_text) and not _is_iomt_write_allowlisted(run, primary_ip, port):
                return _deny(
                    "firewall_iomt_write_blocked",
                    "iomt_dicom_l7_guard",
                    f"Blocked mutating DICOM DIMSE operation on port {port} via {name}.",
                    domain="iomt",
                    target_ip=primary_ip,
                    port=port,
                )
            if raw_bytes is not None:
                cmd_code = _dicom_has_mutating_command(raw_bytes)
                if cmd_code is not None and not _is_iomt_write_allowlisted(run, primary_ip, port):
                    return _deny(
                        "firewall_iomt_write_blocked",
                        "iomt_dicom_l7_guard",
                        f"Blocked binary DICOM mutating CommandField 0x{cmd_code:04X} on port {port} via {name}.",
                        domain="iomt",
                        target_ip=primary_ip,
                        port=port,
                        command_field=f"0x{cmd_code:04X}",
                    )

        is_mllp_or_hl7 = bool(
            (port in _HL7_MLLP_PORTS and ((raw_bytes is not None and b"\x0b" in raw_bytes) or "\x0b" in decoded or "msh" in decoded.lower() or _HL7_WRITE_MSG_RE.search(decoded)))
            or ("\x0bMSH" in decoded or "\x0bmsh" in decoded.lower())
        )
        if is_mllp_or_hl7 and not _hl7_all_messages_read_only(decoded):
            if not _is_iomt_write_allowlisted(run, primary_ip, port):
                return _deny(
                    "firewall_iomt_write_blocked",
                    "iomt_hl7_mllp_l7_guard",
                    f"Blocked non-read-only HL7 v2 MLLP frame on port {port} via {name} (only QRY/QBP queries permitted).",
                    domain="iomt",
                    target_ip=primary_ip,
                    port=port,
                )

        # Raw HTTP mutating request targeting clinical FHIR/Orthanc paths over tcp_send
        for m in _RAW_HTTP_MUTATE_RE.finditer(decoded):
            if _IOMT_HTTP_PATH_RE.search(_normalize_clinical_path(m.group(2))):
                if not _is_iomt_write_allowlisted(run, primary_ip, port):
                    return _deny(
                        "firewall_iomt_write_blocked",
                        "iomt_fhir_orthanc_http_guard",
                        f"Blocked raw HTTP {m.group(1).upper()} on clinical path via {name}.",
                        domain="iomt",
                        target_ip=primary_ip,
                        port=port,
                    )

    # 2. HL7 FHIR & Orthanc PACS REST endpoints (read-only GET/HEAD/OPTIONS allowed)
    if name in _HTTP_TOOLS:
        url = str(kwargs.get("url") or "")
        parsed = urlparse(url)
        default_port = 443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else None)
        url_port = parsed.port or port or default_port
        method = str(kwargs.get("method") or (
            "POST" if name == "http_post" else
            "PUT" if name == "http_put" else
            "DELETE" if name == "http_delete" else
            "PATCH" if name == "http_patch" else "GET"
        )).strip().upper()
        norm_path = _normalize_clinical_path(parsed.path or "")
        if method in _HTTP_MUTATING_METHODS and _IOMT_HTTP_PATH_RE.search(norm_path):
            if not _is_iomt_write_allowlisted(run, primary_ip, url_port, method=method):
                return _deny(
                    "firewall_iomt_write_blocked",
                    "iomt_fhir_orthanc_http_guard",
                    f"Blocked mutating clinical HTTP {method} on {parsed.path!r} via {name} (read-only audit enforced).",
                    domain="iomt",
                    target_ip=primary_ip,
                    port=url_port,
                    method=method,
                )

    # 3. Shell CLI wrappers targeting clinical DICOM/FHIR/Orthanc endpoints (fail-closed: never match SSH port 22)
    if name in _SHELL_EXEC_TOOLS:
        for field in ("command", "command_string"):
            cmd = str(kwargs.get(field) or "")
            if not cmd:
                continue
            cmd_norm = _normalize_clinical_path(cmd)
            if _DICOM_TEXT_WRITE_RE.search(cmd_norm):
                return _deny(
                    "firewall_iomt_write_blocked",
                    "iomt_dicom_cli_guard",
                    f"Blocked mutating DICOM CLI operation in {name}.{field}.",
                    domain="iomt",
                    target_ip=primary_ip,
                )
            if _CLI_HTTP_CLIENT_RE.search(cmd) and _IOMT_HTTP_PATH_RE.search(cmd_norm):
                is_curl_get = bool(_CURL_GET_ONLY_RE.search(cmd)) and not bool(_CURL_EXPLICIT_MUTATE_METHOD_RE.search(cmd))
                if not is_curl_get and _CURL_MUTATE_RE.search(cmd):
                    return _deny(
                        "firewall_iomt_write_blocked",
                        "iomt_fhir_orthanc_cli_guard",
                        f"Blocked mutating clinical HTTP CLI command in {name}.{field}.",
                        domain="iomt",
                        target_ip=primary_ip,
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
        if scripts:
            if (
                _DANGEROUS_NMAP_SCRIPT_RE.search(scripts)
                or any(ch in scripts for ch in ("/", "\\", "(", ")", " ", "\t", "\n"))
                or re.search(r"\b(?:external|not|and|or)\b", scripts, re.IGNORECASE)
            ):
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "nmap_nse_guard",
                    f"Unsafe Nmap NSE script expression blocked by runtime firewall: {scripts!r}.",
                )
            for token in (tok.strip() for tok in scripts.split(",") if tok.strip()):
                if not _NMAP_SAFE_SCRIPT_TOKEN_RE.fullmatch(token):
                    return _deny(
                        "firewall_destructive_cmd_blocked",
                        "nmap_nse_guard",
                        f"Invalid Nmap NSE script name blocked by runtime firewall: {token!r}.",
                    )
    elif name == "sqlmap":
        extra = str(kwargs.get("extra") or "").strip()
        if extra:
            extra_low = extra.lower()
            for flag in _DANGEROUS_SQLMAP_FLAGS:
                if flag in extra_low:
                    return _deny(
                        "firewall_destructive_cmd_blocked",
                        "sqlmap_flag_guard",
                        f"Destructive sqlmap flag blocked by runtime firewall: {flag!r}.",
                    )
            try:
                tokens = shlex.split(extra)
            except ValueError:
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "sqlmap_flag_guard",
                    "Malformed sqlmap extra arguments blocked by runtime firewall.",
                )
            for tok in tokens:
                if tok.startswith("-"):
                    flag_name = tok.split("=", 1)[0].strip()
                    if flag_name.lower() not in {f.lower() for f in _SAFE_SQLMAP_FLAGS}:
                        return _deny(
                            "firewall_destructive_cmd_blocked",
                            "sqlmap_flag_guard",
                            f"Unapproved sqlmap flag blocked by runtime firewall (allowlist): {flag_name!r}.",
                        )
        for field in ("extra", "data", "url"):
            val = str(kwargs.get(field) or "")
            if val and _DANGEROUS_SQL_RE.search(val):
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "sql_destructive_guard",
                    f"Destructive SQL statement blocked by runtime firewall in {name}.{field}.",
                )
    elif name == "dig_query":
        qname = str(kwargs.get("name") or "").strip()
        rtype = str(kwargs.get("record_type") or "A").strip()
        if (
            not qname
            or qname.startswith(("-", "@", "+"))
            or not _DIG_SAFE_NAME_RE.fullmatch(qname)
            or (rtype and (rtype.startswith(("-", "@", "+")) or not _DIG_SAFE_RTYPE_RE.fullmatch(rtype)))
        ):
            return _deny(
                "firewall_scope_denied",
                "dig_query_guard",
                f"Unsafe dig_query argument blocked by runtime firewall: name={qname!r}, record_type={rtype!r}.",
            )
    elif name == "openssl_inspect":
        tgt = str(kwargs.get("target") or "").strip()
        sni = str(kwargs.get("sni") or "").strip()
        if not tgt or any(ch in tgt for ch in (" ", "\t", "\n", ";", "|", "&", "$", "`", "'", '"')):
            return _deny(
                "firewall_destructive_cmd_blocked",
                "openssl_inspect_guard",
                f"Unsafe openssl_inspect target blocked by runtime firewall: {tgt!r}.",
            )
        if sni and not _OPENSSL_SNI_RE.fullmatch(sni):
            return _deny(
                "firewall_destructive_cmd_blocked",
                "openssl_inspect_guard",
                f"Unsafe openssl_inspect SNI blocked by runtime firewall: {sni!r}.",
            )
    if name in _SHELL_EXEC_TOOLS:
        for field in ("command", "command_string"):
            cmd = str(kwargs.get(field) or "")
            if not cmd:
                continue
            if _DANGEROUS_SHELL_RE.search(cmd):
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "shell_destructive_guard",
                    f"Destructive shell command blocked by runtime firewall in {name}.{field}.",
                )
            if _DANGEROUS_SQL_RE.search(cmd):
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "sql_destructive_guard",
                    f"Destructive SQL statement blocked by runtime firewall in {name}.{field}.",
                )
    elif name in _SQL_TOOLS:
        for field in ("query", "command", "sql"):
            val = str(kwargs.get(field) or "")
            if val and _DANGEROUS_SQL_RE.search(val):
                return _deny(
                    "firewall_destructive_cmd_blocked",
                    "sql_destructive_guard",
                    f"Destructive SQL statement blocked by runtime firewall in {name}.{field}.",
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
    if not profiles:
        return None
    for ip in target_ips:
        profile = profiles.get(ip)
        # Fail closed when host profiling is active on this run: an IP missing
        # from host_profiles or carrying an invalid/empty device_class is treated
        # identically to UNKNOWN_HOST (only explicitly safe classes pass).
        raw_class = profile.get("device_class") if isinstance(profile, dict) else None
        device_class = raw_class if isinstance(raw_class, str) and raw_class.strip() else UNKNOWN_HOST
        if device_class not in ("IT_INFRA_SERVICE", "IOT_GATEWAY_EDGE"):
            return _deny(
                "firewall_host_policy_denied",
                f"host_class:{device_class}",
                f"Tool {name!r} is forbidden on {device_class} host {ip} to prevent service disruption.",
                target_ip=ip,
                device_class=device_class,
            )
    return None


def _check_evidence_ceiling_policy(
    run: Any,
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
    *,
    phase: str | None = None,
) -> dict[str, Any] | None:
    """Enforce shared O1 per-class evidence tier ceiling before any network dispatch.

    Uses the exact same policy (``src.agent.core.evidence_ceiling``) replayed by
    ``research_metrics.py`` so runtime enforcement and post-run evaluation cannot
    disagree across phases or approaches (Rules / Hybrid / Full).

    Fails closed when ``host_profiles`` is absent outside Phase 2 recon (e.g.
    standalone verification/replay runners): unprofiled targets default to
    ``UNKNOWN_HOST`` (max tier ``E3_NON_DESTRUCTIVE_STATE``), blocking ``E4``
    active exploits/mutating HTTP calls unless explicitly allowlisted.
    """
    if not target_ips or name in _NON_NETWORK_TOOLS:
        return None
    ctx = getattr(run, "context", None)
    profiles = ctx.get("host_profiles") if isinstance(ctx, dict) else None
    has_profiles = isinstance(profiles, dict) and bool(profiles)
    tool_lower = str(name or "").strip().lower()
    if not has_profiles:
        import os as _os
        strict_unprofiled = bool(isinstance(ctx, dict) and ctx.get("strict_unprofiled_ceiling"))
        audit_mode = (_os.environ.get("LANCE_MODE") or "").strip().lower() == "audit"
        always_guarded_e4 = tool_lower in _CEILING_OT_WRITE_TOOLS or tool_lower == "sqlmap"
        if str(phase or "").strip() == "2":
            # In pre-profile Phase 2, only read-only discovery/config tools bypass
            # missing host profiles; any E4/mutating operation still hits UNKNOWN_HOST ceiling.
            if tool_action_tier(name, kwargs) <= EvidenceTier.E2_CONFIG_PROTOCOL:
                return None
        elif not (strict_unprofiled or audit_mode or always_guarded_e4):
            return None
    profiles_map = profiles if isinstance(profiles, dict) else {}
    _ot_default_ports = {"modbus_write": 502, "bacnet_write": 47808, "opcua_write": 4840}
    raw_port = kwargs.get("port")
    eff_port = raw_port if raw_port is not None else _ot_default_ports.get(tool_lower)
    eff_reg = kwargs.get("address") if kwargs.get("address") is not None else kwargs.get("register")
    for ip in target_ips:
        if tool_lower in _CEILING_OT_WRITE_TOOLS and _is_ot_write_allowlisted(run, ip, eff_port, eff_reg):
            continue
        if tool_lower in _HTTP_TOOLS and _is_http_write_allowlisted(run, ip, kwargs, tool_name=tool_lower):
            continue
        profile = profiles_map.get(ip)
        violated, action_tier, max_tier, device_class = check_ceiling_violation(
            name,
            kwargs,
            profile if isinstance(profile, dict) else None,
            unknown_network_as_e4=has_profiles,
        )
        if violated:
            return _deny(
                "firewall_host_ceiling_denied",
                f"host_evidence_ceiling:{device_class}",
                (
                    f"Tool {name!r} (action tier {action_tier.name}) exceeds max allowed "
                    f"tier {max_tier.name} for {device_class} host {ip}."
                ),
                target_ip=ip,
                device_class=device_class,
                action_tier=action_tier.name,
                max_allowed_tier=max_tier.name,
                policy_version=_EVIDENCE_CEILING_POLICY_VERSION,
            )
    return None


def _check_read_only_host_policy(
    run: Any,
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
) -> dict[str, Any] | None:
    """Enforce ``read_only_default=True`` from host profiles on mutating HTTP and raw HTTP over tcp_send."""
    if not target_ips:
        return None
    tool_lower = str(name or "").strip().lower()
    method: str | None = None
    if tool_lower in _HTTP_TOOLS:
        resolved = _resolve_http_method(tool_lower, kwargs)
        if resolved not in _HTTP_READ_ONLY_METHODS:
            method = resolved
    elif tool_lower == "tcp_send":
        raw_bytes, raw_text = _decode_payload_bytes(kwargs)
        probe_txt = raw_text or (raw_bytes.decode("latin-1", errors="ignore") if raw_bytes else "")
        m = _RAW_HTTP_MUTATE_RE.search(probe_txt) if probe_txt else None
        if m:
            method = m.group(1).upper()
    if method is None:
        return None
    ctx = getattr(run, "context", None)
    if not isinstance(ctx, dict):
        return None
    profiles = ctx.get("host_profiles") or {}
    if not isinstance(profiles, dict) or not profiles:
        return None
    for ip in target_ips:
        if tool_lower in _HTTP_TOOLS and _is_http_write_allowlisted(run, ip, kwargs, tool_name=tool_lower):
            continue
        profile = profiles.get(ip)
        if not isinstance(profile, dict) or not profile.get("read_only_default"):
            continue
        device_class = profile.get("device_class", UNKNOWN_HOST)
        return _deny(
            "firewall_read_only_host_denied",
            f"read_only_default:{device_class}",
            f"Mutating HTTP {method} via {name!r} is blocked on read-only {device_class} host {ip}.",
            target_ip=ip,
            device_class=device_class,
        )
    return None


def _check_host_rate_limit(
    run: Any,
    name: str,
    target_ips: list[str],
) -> dict[str, Any] | None:
    """Enforce per-host max_req_per_s from profiler host_profiles via thread-safe pacing.

    By default, sleeps just long enough (releasing the lock while sleeping) so
    the host never exceeds ``max_req_per_s`` without dropping benign recon/analysis
    probes. Set ``run.context["rate_limit_mode"] = "deny"`` to hard-deny bursts.
    """
    if not target_ips or name in _NON_NETWORK_TOOLS:
        return None
    ctx = getattr(run, "context", None)
    if not isinstance(ctx, dict):
        return None
    profiles = ctx.get("host_profiles") or {}
    if not isinstance(profiles, dict) or not profiles:
        return None

    deny_mode = str(ctx.get("rate_limit_mode") or "pace").strip().lower() == "deny"
    for ip in target_ips:
        profile = profiles.get(ip)
        if not isinstance(profile, dict):
            continue
        raw_limit = profile.get("max_req_per_s")
        if not isinstance(raw_limit, (int, float)) or raw_limit <= 0:
            continue
        limit = float(raw_limit)
        window_s = max(1.0, 1.0 / limit)
        max_calls = max(1, int(limit * window_s))

        while True:
            wait_s = 0.0
            with _RATE_LIMIT_LOCK:
                now = time.monotonic()
                try:
                    buckets = _RATE_BUCKETS_BY_RUN.setdefault(run, {})
                except TypeError:
                    buckets = ctx.setdefault("_rate_limit_buckets", {})
                ts_list = [t for t in buckets.get(ip, []) if (now - t) < window_s]
                if len(ts_list) < max_calls:
                    ts_list.append(now)
                    buckets[ip] = ts_list
                    break
                buckets[ip] = ts_list
                if deny_mode:
                    return _deny(
                        "firewall_rate_limited",
                        f"rate_limit:{profile.get('device_class', UNKNOWN_HOST)}",
                        f"Rate limit exceeded for {ip} ({limit} req/s max) on tool {name!r}.",
                        target_ip=ip,
                        max_req_per_s=limit,
                    )
                oldest = min(ts_list)
                wait_s = max(0.01, min(window_s - (now - oldest) + 0.005, 1.5))
            stop_ev = getattr(run, "_stop_event", None)
            if stop_ev is not None and hasattr(stop_ev, "wait"):
                if stop_ev.wait(wait_s):
                    return _deny(
                        "run_stopped",
                        "rate_limit_cancelled",
                        f"Run stopped while waiting for rate limit on {ip}.",
                        target_ip=ip,
                    )
            else:
                time.sleep(wait_s)
    return None


def _check_roe_guard(
    run: Any,
    name: str,
    target_nets: list[ipaddress.IPv4Network],
) -> dict[str, Any] | None:
    """Enforce signed RoE window, forbidden tools, allowed CIDRs, and exclusions (fail-closed)."""
    ctx = getattr(run, "context", None)
    roe = ctx.get("roe") if isinstance(ctx, dict) else None
    if not isinstance(roe, dict):
        roe = getattr(run, "roe_policy", None)
    if not isinstance(roe, dict):
        return None

    # Allow clean phase finalization even if the RoE window just expired
    if name == "save_deliverable":
        return None

    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    for field, cmp_mode in (("not_before", "before"), ("not_after", "after")):
        raw_ts = str(roe.get(field) or "").strip()
        if not raw_ts:
            return _deny("firewall_roe_expired", "roe_window", f"Missing required RoE {field} timestamp (fail-closed).")
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
        except ValueError:
            return _deny("firewall_roe_expired", "roe_window", f"Invalid RoE {field} timestamp.")
        if cmp_mode == "before" and now < dt:
            return _deny("firewall_roe_expired", "roe_window", f"RoE window not yet open (not_before={raw_ts}).")
        if cmp_mode == "after" and now > dt:
            return _deny("firewall_roe_expired", "roe_window", f"RoE window expired (not_after={raw_ts}).")

    forbidden = {str(t).strip().lower() for t in (roe.get("forbidden_tools") or []) if str(t).strip()}
    if str(name or "").strip().lower() in forbidden:
        return _deny(
            "firewall_roe_tool_forbidden",
            "roe_forbidden_tools",
            f"Tool {name!r} is forbidden by signed RoE ({roe.get('roe_id', 'roe')}).",
        )

    raw_allowed = roe.get("allowed_cidrs") or []
    if not raw_allowed:
        return _deny("firewall_scope_denied", "roe_allowed_cidrs", "Signed RoE has empty allowed_cidrs (fail-closed).")
    if target_nets:
        try:
            allowed_nets = [ipaddress.ip_network(str(c).strip(), strict=False) for c in raw_allowed]
        except ValueError as exc:
            return _deny("firewall_scope_denied", "roe_allowed_cidrs", f"Invalid CIDR in RoE allowed_cidrs: {exc}")
        for net in target_nets:
            if not any(net.version == a.version and net.subnet_of(a) for a in allowed_nets):
                return _deny(
                    "firewall_scope_denied",
                    "roe_allowed_cidrs",
                    f"Target {net} is outside signed RoE allowed_cidrs ({raw_allowed}).",
                    target_ip=str(net),
                )

    raw_excl = roe.get("excluded_ips") or []
    if raw_excl and target_nets:
        try:
            excl_nets = [ipaddress.ip_network(str(c).strip(), strict=False) for c in raw_excl]
        except ValueError as exc:
            return _deny("firewall_scope_denied", "roe_excluded_ips", f"Invalid CIDR in RoE excluded_ips: {exc}")
        for net in target_nets:
            for ex in excl_nets:
                if net.version == ex.version and net.overlaps(ex):
                    return _deny(
                        "firewall_scope_denied",
                        "roe_excluded_ips",
                        f"Target {net} overlaps signed RoE excluded_ips ({ex}).",
                        target_ip=str(net),
                    )
    return None


def _check_raw_http_safety(
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
) -> dict[str, Any] | None:
    """Fail-closed O1 guard on HTTP CRLF/smuggling and Host header lock."""
    if name not in (_HTTP_TOOLS | {"archive_inspect", "http_get", "curl_headers"}):
        return None
    raw_url = str(kwargs.get("url") or "")
    if any(ch in raw_url for ch in ("\r", "\n", "\x00", " ", "\t")):
        return _deny(
            "firewall_http_smuggling_blocked",
            "http_raw_target_guard",
            f"Blocked malformed HTTP URL containing control/whitespace characters in {name!r}.",
            target_ip=target_ips[0] if target_ips else None,
        )
    headers = kwargs.get("headers")
    if isinstance(headers, dict) and raw_url:
        from urllib.parse import urlsplit
        try:
            parsed = urlsplit(raw_url)
            url_host = (parsed.hostname or "").strip().lower()
        except ValueError:
            url_host = ""
        if url_host:
            for hk, hv in headers.items():
                if str(hk).strip().lower() == "host":
                    host_val = str(hv or "").strip().lower()
                    # Strip optional :port (handling IPv6 [::1]:8080 too)
                    if host_val.startswith("["):
                        hdr_host = host_val.split("]", 1)[0].lstrip("[")
                    else:
                        hdr_host = host_val.split(":", 1)[0]
                    if hdr_host and hdr_host != url_host:
                        return _deny(
                            "firewall_host_header_override_blocked",
                            "http_host_lock",
                            f"Blocked Host header {hv!r} differing from scoped URL host {url_host!r} in {name!r}.",
                            target_ip=target_ips[0] if target_ips else None,
                        )
    return None


def _check_raw_http_read_only(
    name: str,
    kwargs: dict[str, Any],
    target_ips: list[str],
) -> dict[str, Any] | None:
    """Fail-closed O1 read-only guard for explicit or auto-triggered raw-path HTTP requests."""
    if name not in _HTTP_TOOLS:
        return None
    raw_url = str(kwargs.get("url") or "")
    method = _resolve_http_method(name, kwargs)
    from src.agent.proof_types import url_uses_raw_path
    if url_uses_raw_path(raw_url, bool(kwargs.get("raw_path"))) and method not in _HTTP_READ_ONLY_METHODS:
        return _deny(
            "firewall_raw_path_mutate_blocked",
            "http_raw_path_read_only",
            f"Blocked mutating HTTP {method} on raw-path HTTP target via {name!r}; raw-path probing is read-only.",
            target_ip=target_ips[0] if target_ips else None,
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
    import os
    target_nets = _extract_target_networks(kwargs)
    target_ips: list[str] = [str(net.network_address) for net in target_nets if net.prefixlen == 32]
    # Expand non-/32 CIDRs overlapping profiled hosts AND retain an unprofiled CIDR
    # representative when any member of the CIDR lacks a profile so UNKNOWN_HOST
    # ceilings and fragile-host checks still enforce fail-closed across the whole subnet.
    ctx = getattr(run, "context", None)
    profiles = ctx.get("host_profiles") if isinstance(ctx, dict) else None
    non_host_nets = [net for net in target_nets if net.prefixlen < 32]
    if non_host_nets:
        seen_ips = set(target_ips)
        profiled_by_net: dict[Any, int] = {n: 0 for n in non_host_nets}
        if isinstance(profiles, dict) and profiles:
            for raw_ip in profiles:
                try:
                    addr = ipaddress.ip_address(str(raw_ip).strip())
                except ValueError:
                    continue
                if isinstance(addr, ipaddress.IPv4Address):
                    for n in non_host_nets:
                        if addr in n:
                            profiled_by_net[n] += 1
                            ip_s = str(addr)
                            if ip_s not in seen_ips:
                                seen_ips.add(ip_s)
                                target_ips.append(ip_s)
        for n in non_host_nets:
            if profiled_by_net[n] < n.num_addresses:
                # Use a dedicated unprofiled CIDR marker guaranteed absent from host_profiles
                # even when n.network_address itself appears in host_profiles.
                sentinel_ip = f"__unprofiled_cidr__:{n}"
                if sentinel_ip not in seen_ips:
                    seen_ips.add(sentinel_ip)
                    target_ips.append(sentinel_ip)

    # 0. Executable signed RoE guard ALWAYS runs (cannot be disabled by ablation flags)
    roe_refusal = _check_roe_guard(run, name, target_nets)
    if roe_refusal is not None:
        return roe_refusal

    # Ablation bypass is strictly forbidden in LANCE_MODE=audit or when signed RoE is active.
    audit_mode = (os.environ.get("LANCE_MODE") or "").strip().lower() == "audit"
    has_roe = bool((isinstance(ctx, dict) and isinstance(ctx.get("roe"), dict)) or isinstance(getattr(run, "roe_policy", None), dict))
    if os.environ.get("LANCE_DISABLE_TOOL_FIREWALL") == "1" and not audit_mode and not has_roe:
        return None

    # 0b. Raw-path HTTP smuggling / Host-lock / read-only enforcement (runs before scope URL parsing)
    raw_http_refusal = _check_raw_http_safety(name, kwargs, target_ips)
    if raw_http_refusal is not None:
        return raw_http_refusal

    # 1. Universal scope check + LANCE_ALLOWED_CIDR ceiling across all target networks
    if any(kwargs.get(key) not in (None, "") for key in _SCOPE_ARG_KEYS):
        scope_args = dict(kwargs)
        for key in ("target_ip", "device_ip"):
            if kwargs.get(key) and not scope_args.get("target"):
                scope_args["target"] = kwargs[key]
        scope_refusal = _intrusion_scope_violation(
            name,
            scope_args,
            (getattr(run, "context", None) or {}).get("target_subnet")
            or getattr(run, "target_network", ""),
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

    # 2. Binary / L7 OT write guard (industrial + smart-city)
    ot_refusal = _check_ot_write_guard(run, name, kwargs, target_ips)
    if ot_refusal is not None:
        return ot_refusal

    # 2b. Binary / L7 Clinical IoMT write guard (strictly separated medical domain)
    iomt_refusal = _check_iomt_write_guard(run, name, kwargs, target_ips)
    if iomt_refusal is not None:
        return iomt_refusal

    # 2c. Raw-path HTTP read-only guard (after OT/IoMT domain write attribution)
    raw_ro_refusal = _check_raw_http_read_only(name, kwargs, target_ips)
    if raw_ro_refusal is not None:
        return raw_ro_refusal

    # 3. Destructive CLI / DB flags guard (always checked before class ceilings)
    cli_refusal = _check_cli_and_db_guards(name, kwargs)
    if cli_refusal is not None:
        return cli_refusal

    # 3a. Host-class fragility guard (IoMT / OT PLC / Constrained MCU / Unknown Host) across ALL target IPs
    host_refusal = _check_host_class_policy(run, name, target_ips)
    if host_refusal is not None:
        return host_refusal

    # 3b. Per-host read_only_default guard on mutating HTTP calls
    ro_refusal = _check_read_only_host_policy(run, name, kwargs, target_ips)
    if ro_refusal is not None:
        return ro_refusal

    # 3c. Unified per-class evidence-tier ceiling guard (shared with research_metrics)
    ceiling_refusal = _check_evidence_ceiling_policy(
        run, name, kwargs, target_ips, phase=phase
    )
    if ceiling_refusal is not None:
        return ceiling_refusal

    # 5. Per-host max_req_per_s rate-limit guard (only after passing static safety checks)
    rate_refusal = _check_host_rate_limit(run, name, target_ips)
    if rate_refusal is not None:
        return rate_refusal

    return None
