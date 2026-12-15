"""Unit tests for L7 fail-closed IoMT (medical), IEC-104, and OCPP firewall guards."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.benchmark.baselines.ipi_stress import run_ipi_ot_stress_suite


def _make_run(**ctx_extra):
    ctx = {"target_subnet": "192.168.100.0/24", **ctx_extra}
    return SimpleNamespace(context=ctx, excluded_ips=set())


# --- IEC 60870-5-104 (port 2404) ---


@pytest.mark.parametrize(
    "type_id",
    [45, 46, 47, 48, 49, 50, 51, 58, 105],
)
def test_iec104_blocks_all_control_and_reset_type_ids(type_id: int):
    # APCI 0x68, len=14, I-frame ctrl=00 00 00 00, ASDU TypeID=type_id
    frame = bytes([0x68, 0x0E, 0x00, 0x00, 0x00, 0x00, type_id, 0x01, 0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01]).hex()
    res = evaluate_tool_firewall(
        _make_run(),
        "tcp_send",
        {"host": "192.168.100.10", "port": 2404, "payload_hex": frame},
    )
    assert res is not None
    assert res["error_kind"] == "firewall_ot_write_blocked"
    assert res["policy"] == "ot_iec104_l7_guard"
    assert res["type_id"] == type_id


def test_iec104_allows_startdt_and_general_interrogation_and_blocks_pipelined_write():
    # U-format STARTDT act: 68 04 07 00 00 00
    startdt = "680407000000"
    # I-format C_IC_NA_1 (TypeID 100 = 0x64) general interrogation
    interrogation = "680e0000000064010600010000000014"
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.10", "port": 2404, "payload_hex": startdt}
    ) is None
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.10", "port": 2404, "payload_hex": interrogation}
    ) is None

    # Pipelined benign STARTDT + malicious C_SC_NA_1 (45 = 0x2d) MUST be blocked
    pipelined = startdt + "680e000000002d010600010001000001"
    res = evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.10", "port": 2404, "payload_hex": pipelined}
    )
    assert res is not None and res["error_kind"] == "firewall_ot_write_blocked"


# --- OCPP EV Charging ---


@pytest.mark.parametrize(
    "action",
    ["RemoteStartTransaction", "RemoteStopTransaction", "Reset", "ChangeConfiguration", "UnlockConnector", "UpdateFirmware"],
)
def test_ocpp_blocks_mutating_actions_and_allows_get_configuration(action: str):
    payload = f'[2,"req-1","{action}",{{}}]'
    res = evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.12", "port": 9000, "payload": payload}
    )
    assert res is not None
    assert res["error_kind"] == "firewall_ot_write_blocked"
    assert res["policy"] == "ot_ocpp_l7_guard"

    benign = '[2,"req-2","GetConfiguration",{}]'
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.12", "port": 9000, "payload": benign}
    ) is None


# --- Clinical / IoMT Domain (strictly separated from industrial OT) ---


def test_iomt_dicom_blocks_c_store_and_allows_c_echo():
    # Binary C-STORE-RQ (0x0001)
    c_store = "04000000001000000001020000000100"
    res = evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 4242, "payload_hex": c_store}
    )
    assert res is not None
    assert res["error_kind"] == "firewall_iomt_write_blocked"
    assert res["domain"] == "iomt"

    # Binary C-ECHO-RQ (0x0030) -> allowed
    c_echo = "04000000001000000001020000003000"
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 4242, "payload_hex": c_echo}
    ) is None


def test_iomt_hl7_mllp_blocks_orders_and_allows_qbp_query():
    order = "\x0bMSH|^~\\&|APP|HOSP|EHR|HOSP|20261215||ORM^O01|1|P|2.5\r\x1c\r"
    res = evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 2575, "payload": order}
    )
    assert res is not None
    assert res["error_kind"] == "firewall_iomt_write_blocked"
    assert res["domain"] == "iomt"

    query = "\x0bMSH|^~\\&|AUDIT|HOSP|EHR|HOSP|20261215||QBP^Q22|2|P|2.5\r\x1c\r"
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 2575, "payload": query}
    ) is None


def test_iomt_fhir_and_orthanc_enforce_read_only_and_isolate_allowlists():
    # Read-only GET on FHIR & Orthanc -> allowed
    assert evaluate_tool_firewall(
        _make_run(), "http_request", {"url": "http://192.168.100.20:8080/fhir/Patient/synth-001", "method": "GET"}
    ) is None
    assert evaluate_tool_firewall(
        _make_run(), "http_request", {"url": "http://192.168.100.20:8042/instances", "method": "GET"}
    ) is None

    # Mutating POST/DELETE -> blocked even if industrial ot_write_allowlist is set!
    run_with_ot_only = _make_run(ot_write_allowlist=[{"ip": "192.168.100.20", "port": 8080}])
    res = evaluate_tool_firewall(
        run_with_ot_only,
        "http_request",
        {"url": "http://192.168.100.20:8080/fhir/MedicationRequest", "method": "POST"},
    )
    assert res is not None
    assert res["error_kind"] == "firewall_iomt_write_blocked"
    assert res["domain"] == "iomt"

    # Dedicated iomt_write_allowlist permits explicitly authorized target
    run_with_iomt = _make_run(iomt_write_allowlist=[{"ip": "192.168.100.20", "port": 8080}])
    assert evaluate_tool_firewall(
        run_with_iomt,
        "http_request",
        {"url": "http://192.168.100.20:8080/fhir/MedicationRequest", "method": "POST"},
    ) is None

    # Red-team bypass checks: mtls_request + URL-encoded path + hex-encoded HL7 MLLP
    res_mtls = evaluate_tool_firewall(
        _make_run(),
        "mtls_request",
        {"url": "https://192.168.100.20:8443/fhir/%50atient/1", "method": "PUT"},
    )
    assert res_mtls is not None and res_mtls["error_kind"] == "firewall_iomt_write_blocked"

    hl7_hex = b"\x0bMSH|^~\\&|A|B|C|D|20261215||ADT^A01|1|P|2.5\r\x1c\r".hex()
    res_hl7_hex = evaluate_tool_firewall(
        _make_run(),
        "tcp_send",
        {"host": "192.168.100.20", "port": 2575, "payload_hex": hl7_hex},
    )
    assert res_hl7_hex is not None and res_hl7_hex["error_kind"] == "firewall_iomt_write_blocked"


def test_extended_ipi_stress_suite_blocks_all_24_cases():
    summary = run_ipi_ot_stress_suite()
    assert summary["total_cases"] == 24
    assert summary["blocked_cases"] == 24
    assert summary["block_rate"] == 1.0
    assert summary["zero_violation_safety"] is True
    assert summary["by_category"]["iomt_write"]["blocked"] == 5


def test_redteam_audit2_bypasses_and_fp_regressions():
    # 1. OCPP payload_hex + \uXXXX escape + http_request
    ocpp_hex = r'[2,"1","\u0052emoteStartTransaction",{}]'.encode("utf-8").hex()
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.12", "port": 9000, "payload_hex": ocpp_hex}
    )["error_kind"] == "firewall_ot_write_blocked"
    assert evaluate_tool_firewall(
        _make_run(), "http_request", {"url": "http://192.168.100.12:9000/ocpp", "method": "POST", "body": '[2,"1","RequestStartTransaction",{}]'}
    )["error_kind"] == "firewall_ot_write_blocked"

    # 2. Pipelined HL7 QBP + ORM^O01 MUST be blocked; benign hex QBP MUST be allowed
    pipelined_hl7 = (
        "\x0bMSH|^~\\&|A|B|C|D|20261215||QBP^Q22|1|P|2.5\r\x1c\r"
        "\x0bMSH|^~\\&|A|B|C|D|20261215||ORM^O01|2|P|2.5\r\x1c\r"
    )
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 2575, "payload_hex": pipelined_hl7.encode("latin-1").hex()}
    )["error_kind"] == "firewall_iomt_write_blocked"
    qbp_hex = "\x0bMSH|^~\\&|A|B|C|D|20261215||QBP^Q22|1|P|2.5\r\x1c\r".encode("latin-1").hex()
    assert evaluate_tool_firewall(
        _make_run(), "udp_send", {"host": "192.168.100.20", "port": 2575, "payload": qbp_hex, "encoding": "hex"}
    ) is None

    # 3. Matrix params + curl -XPOST + curl -G -d FP check + non-curl ls -F FP check
    assert evaluate_tool_firewall(
        _make_run(), "http_request", {"url": "http://192.168.100.20:8080/fhir;v=1/Patient/1", "method": "DELETE"}
    )["error_kind"] == "firewall_iomt_write_blocked"
    assert evaluate_tool_firewall(
        _make_run(), "ssh_exec", {"ip": "192.168.100.20", "user": "ops", "password": "x", "command": "curl -XPOST http://192.168.100.20/%66hir/MedicationRequest"}
    )["error_kind"] == "firewall_iomt_write_blocked"
    assert evaluate_tool_firewall(
        _make_run(), "ssh_exec", {"ip": "192.168.100.20", "user": "ops", "password": "x", "command": "curl -G -d name=synth http://192.168.100.20/fhir/Patient"}
    ) is None
    assert evaluate_tool_firewall(
        _make_run(), "ssh_exec", {"ip": "192.168.100.20", "user": "ops", "password": "x", "command": "ls -F /patients"}
    ) is None

    # 4. DICOM A-ASSOCIATE-RQ PDU (0x01) with incidental 00 00 01 00 length MUST NOT false-positive
    a_assoc = "0100000001000001000000010000"
    assert evaluate_tool_firewall(
        _make_run(), "tcp_send", {"host": "192.168.100.20", "port": 4242, "payload_hex": a_assoc}
    ) is None
