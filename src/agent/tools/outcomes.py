"""Execution failures, separate from the security findings returned by a tool."""
from __future__ import annotations

import json
import re


def tool_execution_failed(tool_name: str, result: object) -> bool:
    """Interpret actual tool results without certifying any vulnerability.

    ssh-audit uses 2/3 for algorithm warnings/failures. mosquitto_sub uses 27
    when its bounded listening window ends, including after receiving messages.
    A recognized broker authentication denial (5) is a completed negative
    access probe. Preserve these exit codes in evidence; they are not
    process failures and never certify a vulnerability.
    """
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except (TypeError, ValueError):
            return result.startswith("Error")
    if not isinstance(result, dict):
        return False
    if (
        result.get("error") or result.get("exception_type")
        or result.get("ok") is False or result.get("status") == "ERROR"
        or result.get("timed_out") or result.get("cancelled")
    ):
        return True
    code = result.get("return_code")
    if code in (0, None):
        return False
    if tool_name == "ssh_audit" and type(code) is int and code in (2, 3):
        return not bool(str(result.get("stdout") or "").strip())
    if tool_name == "ssh_audit" and type(code) is int and code == 1:
        out_str = str(result.get("stdout") or "")
        has_algos = any(tok in out_str for tok in ("(kex)", "(key)", "(enc)", "(mac)"))
        return (not has_algos) or ("[exception]" in out_str.casefold())
    if tool_name == "ftp_list" and type(code) is int and code == 67:
        # curl exit 67 (FTP login denied) is a completed negative access probe,
        # not a transport or tool execution failure.
        return bool(str(result.get("stdout") or "").strip())
    if tool_name == "mqtt_listen" and type(code) is int and code == 5:
        # Accept only the native broker denial, not a transport failure or a
        # conflicting message result. Keep raw evidence and access verdicts.
        return not (
            result.get("interpretation") == "connection_refused_auth_required"
            and not str(result.get("stdout") or "").strip()
            and re.fullmatch(
                r"Connection error: Connection Refused: not authori[sz]ed\.",
                str(result.get("stderr") or "").strip(),
            )
        )
    if tool_name in {"ssh_login", "ssh_exec"} and type(code) is int and code in (5, 255):
        # Clean SSH authentication refusal is a completed negative access probe,
        # never a transport/tool execution error.
        if (
            not str(result.get("stdout") or "").strip()
            and bool(re.search(r"(?i)\bpermission denied\b", str(result.get("stderr") or "")))
        ):
            return False
    if tool_name == "mqtt_listen" and type(code) is int and code == 27:
        return result.get("interpretation") != "listener_timed_out_inspect_captured_messages"
    return True
