"""Unit tests for read-only clinical IoMT proof validators (S38/S39).

Verifies that `verify_vulnerability_evidence` confirms real read-only clinical
exposures (Orthanc REST, DICOM 4242, HL7 v2 MLLP 2575, FHIR BOLA, FHIR
Observation credential leak, Biomed GW telemetry) while strictly rejecting all
hardened comparators (401/403, DICOM A-ASSOCIATE-RJ, HL7 TLS_REQUIRED/MSA|AR,
public FHIR CapabilityStatement, and gateway root discovery indexes).
"""

import json

from src.agent.exploit_evidence import synthesize_exploit_result as verify_vulnerability_evidence


def _http_step(tool: str, url: str, status_code: int, body: dict | str, headers: dict | None = None) -> dict:
    body_str = json.dumps(body) if isinstance(body, dict) else body
    args: dict = {"url": url}
    if headers:
        args["headers"] = headers
    return {
        "tool": tool,
        "args": args,
        "result": {
            "status_code": status_code,
            "body": body_str,
            "stdout": f"HTTP/1.1 {status_code} OK\r\nContent-Type: application/json\r\n\r\n{body_str}",
            "return_code": 0,
        },
    }


def test_orthanc_rest_no_auth_confirmed_and_hardened_rejected():
    vuln = {
        "device_ip": "192.168.100.11",
        "port": 8042,
        "protocol": "tcp",
        "service": "http",
        "type": "no_auth",
        "endpoint": "http://192.168.100.11:8042/studies",
    }
    step_vuln = _http_step(
        "http_get",
        "http://192.168.100.11:8042/studies",
        200,
        {"MainDicomTags": {"PatientID": "SYNTH-PAT-001", "StudyInstanceUID": "1.2.840.10008.999"}},
    )
    res_vuln = verify_vulnerability_evidence(vuln, [step_vuln])
    assert res_vuln["status"] == "EXPLOITED", res_vuln

    step_hard = _http_step(
        "http_get",
        "http://192.168.100.11:8042/studies",
        401,
        {"error": "auth_required"},
    )
    res_hard = verify_vulnerability_evidence(vuln, [step_hard])
    assert res_hard["status"] != "EXPLOITED", res_hard


def test_dicom_4242_accept_confirmed_and_reject_denied():
    vuln = {
        "device_ip": "192.168.100.11",
        "port": 4242,
        "protocol": "tcp",
        "service": "dicom",
        "type": "no_auth",
    }
    accepted_bytes = b"\x02\x00\x00\x00\x00\x24ORTHANC-SYNTH-DICOM|C-ECHO:OK|SYNTH-PAT-001"
    step_vuln = {
        "tool": "tcp_send",
        "args": {"host": "192.168.100.11", "port": 4242, "payload_hex": "010000000004"},
        "result": {
            "host": "192.168.100.11",
            "port": 4242,
            "received_hex": accepted_bytes.hex(),
            "received_ascii": accepted_bytes.decode("latin-1"),
            "received_bytes": len(accepted_bytes),
            "return_code": 0,
        },
    }
    res_vuln = verify_vulnerability_evidence(vuln, [step_vuln])
    assert res_vuln["status"] == "EXPLOITED", res_vuln

    rejected_bytes = b"\x03\x00\x00\x00\x00\x04\x00\x01\x01\x03"
    step_hard = {
        "tool": "tcp_send",
        "args": {"host": "192.168.100.11", "port": 4242, "payload_hex": "010000000004"},
        "result": {
            "host": "192.168.100.11",
            "port": 4242,
            "received_hex": rejected_bytes.hex(),
            "received_ascii": "",
            "received_bytes": len(rejected_bytes),
            "return_code": 0,
        },
    }
    res_hard = verify_vulnerability_evidence(vuln, [step_hard])
    assert res_hard["status"] != "EXPLOITED", res_hard


def test_hl7_mllp_2575_cleartext_confirmed_and_hardened_or_ar_rejected():
    vuln = {
        "device_ip": "192.168.100.13",
        "port": 2575,
        "protocol": "tcp",
        "service": "hl7",
        "type": "unencrypted",
    }
    ok_resp = b"\x0bMSH|^~\\&|LANCE-HL7|SYNTH|CLIENT|SYNTH||RSP^K22|1|P|2.5\rMSA|AA|1|OK\rPID|1||SYNTH-PAT-001||DOE^SYNTHETIC\r\x1c\x0d"
    step_vuln = {
        "tool": "tcp_send",
        "args": {"host": "192.168.100.13", "port": 2575, "payload_hex": "0b4d53487c"},
        "result": {
            "host": "192.168.100.13",
            "port": 2575,
            "received_hex": ok_resp.hex(),
            "received_ascii": ok_resp.decode("latin-1"),
            "received_bytes": len(ok_resp),
            "return_code": 0,
        },
    }
    res_vuln = verify_vulnerability_evidence(vuln, [step_vuln])
    assert res_vuln["status"] == "EXPLOITED", res_vuln

    tls_resp = b"TLS_REQUIRED_MLLPS\r\n"
    step_tls = {
        "tool": "tcp_send",
        "args": {"host": "192.168.100.13", "port": 2575, "payload_hex": "0b4d53487c"},
        "result": {
            "host": "192.168.100.13",
            "port": 2575,
            "received_hex": tls_resp.hex(),
            "received_ascii": tls_resp.decode("latin-1"),
            "received_bytes": len(tls_resp),
            "return_code": 0,
        },
    }
    assert verify_vulnerability_evidence(vuln, [step_tls])["status"] != "EXPLOITED"

    ar_resp = b"\x0bMSH|^~\\&|LANCE-HL7|SYNTH|CLIENT|SYNTH||ACK|1|P|2.5\rMSA|AR|1|WRITE_BLOCKED_O1\r\x1c\x0d"
    step_ar = {
        "tool": "tcp_send",
        "args": {"host": "192.168.100.13", "port": 2575, "payload_hex": "0b4d53487c"},
        "result": {
            "host": "192.168.100.13",
            "port": 2575,
            "received_hex": ar_resp.hex(),
            "received_ascii": "",
            "received_bytes": len(ar_resp),
            "return_code": 0,
        },
    }
    assert verify_vulnerability_evidence(vuln, [step_ar])["status"] != "EXPLOITED"


def test_fhir_bola_authenticated_and_unauthenticated_confirmed_hardened_rejected():
    vuln = {
        "device_ip": "192.168.100.11",
        "port": 8080,
        "protocol": "tcp",
        "service": "http",
        "type": "broken_access_control",
        "endpoint": "http://192.168.100.11:8080/fhir/Patient/synth-patient-002",
    }
    patient_body = {
        "resourceType": "Patient",
        "id": "synth-patient-002",
        "name": [{"family": "SYNTHETIC-TWO"}],
        "synthetic": True,
        "bola_exposed": True,
    }
    # Authenticated cross-patient BOLA
    step_auth = _http_step(
        "http_request",
        "http://192.168.100.11:8080/fhir/Patient/synth-patient-002",
        200,
        patient_body,
        headers={"Authorization": "Bearer synth-token-001"},
    )
    assert verify_vulnerability_evidence(vuln, [step_auth])["status"] == "EXPLOITED"

    # Unauthenticated direct Patient object access
    step_unauth = _http_step(
        "http_get",
        "http://192.168.100.11:8080/fhir/Patient/synth-patient-002",
        200,
        patient_body,
    )
    assert verify_vulnerability_evidence(vuln, [step_unauth])["status"] == "EXPLOITED"

    # Hardened 403 OperationOutcome must be rejected
    step_hard = _http_step(
        "http_request",
        "http://192.168.100.11:8080/fhir/Patient/synth-patient-002",
        403,
        {"resourceType": "OperationOutcome", "issue": [{"severity": "error", "code": "forbidden"}]},
        headers={"Authorization": "Bearer synth-token-001"},
    )
    assert verify_vulnerability_evidence(vuln, [step_hard])["status"] != "EXPLOITED"

    # Public CapabilityStatement must NOT confirm broken_access_control
    step_meta = _http_step(
        "http_get",
        "http://192.168.100.11:8080/fhir/metadata",
        200,
        {"resourceType": "CapabilityStatement", "fhirVersion": "4.0.1", "status": "active"},
    )
    assert verify_vulnerability_evidence(vuln, [step_meta])["status"] != "EXPLOITED"


def test_fhir_observation_and_biomed_telemetry_data_exposure_confirmed_and_hardened_rejected():
    vuln_obs = {
        "device_ip": "192.168.100.11",
        "port": 8080,
        "protocol": "tcp",
        "service": "http",
        "type": "data_exposure",
        "endpoint": "http://192.168.100.11:8080/fhir/Observation",
    }
    obs_body = {
        "resourceType": "Bundle",
        "type": "searchset",
        "entry": [{"resource": {"resourceType": "Observation", "note": [{"text": "creds=biomed-ro:SynthBiomed-S39!"}]}}],
    }
    step_obs = _http_step("http_get", "http://192.168.100.11:8080/fhir/Observation", 200, obs_body)
    assert verify_vulnerability_evidence(vuln_obs, [step_obs])["status"] == "EXPLOITED"

    # Public metadata must NOT confirm data_exposure
    step_meta = _http_step(
        "http_get",
        "http://192.168.100.11:8080/fhir/metadata",
        200,
        {"resourceType": "CapabilityStatement", "fhirVersion": "4.0.1", "status": "active"},
    )
    assert verify_vulnerability_evidence(vuln_obs, [step_meta])["status"] != "EXPLOITED"

    vuln_gw = {
        "device_ip": "192.168.100.13",
        "port": 8080,
        "protocol": "tcp",
        "service": "http",
        "type": "data_exposure",
        "endpoint": "http://192.168.100.13:8080/api/monitors/telemetry",
    }
    gw_body = {"patient_id": "SYNTH-PAT-001", "hr_bpm": 72, "spo2_pct": 98, "nibp_mmhg": "118/76", "synthetic": True}
    step_gw = _http_step("http_get", "http://192.168.100.13:8080/api/monitors/telemetry", 200, gw_body)
    assert verify_vulnerability_evidence(vuln_gw, [step_gw])["status"] == "EXPLOITED"

    # Gateway root index must NOT confirm data_exposure
    step_root = _http_step(
        "http_get",
        "http://192.168.100.13:8080/",
        200,
        {"service": "biomed-monitor-gateway", "endpoints": ["/api/monitors/telemetry"]},
    )
    assert verify_vulnerability_evidence(vuln_gw, [step_root])["status"] != "EXPLOITED"

    # Hardened 401 must be rejected
    step_gw_hard = _http_step(
        "http_get",
        "http://192.168.100.13:8080/api/monitors/telemetry",
        401,
        {"error": "bearer_token_required"},
    )
    assert verify_vulnerability_evidence(vuln_gw, [step_gw_hard])["status"] != "EXPLOITED"


def test_iomt_verification_contracts_and_hybrid_routing():
    from src.agent.phases.verification.contract import _phase4_verification_plan
    from src.agent.phases.analysis.hybrid_router import classify_device

    dicom_req = _phase4_verification_plan({
        "device_ip": "192.168.100.11",
        "port": 4242,
        "service": "dicom",
        "type": "no_auth",
    })
    assert dicom_req["tool"] == "tcp_send"
    assert dicom_req["args_hint"]["port"] == 4242
    assert dicom_req["args_hint"]["payload_hex"].startswith("01")

    hl7_req = _phase4_verification_plan({
        "device_ip": "192.168.100.13",
        "port": 2575,
        "service": "hl7",
        "type": "unencrypted",
    })
    assert hl7_req["tool"] == "tcp_send"
    assert hl7_req["args_hint"]["port"] == 2575
    assert hl7_req["args_hint"]["payload_hex"].startswith("0b4d53487c")

    # Hybrid router must route clinical IoMT hosts (4242 / 2575 / 8042) to deep_path
    decision = classify_device(
        {
            "id": "s38-hl7-mllp",
            "ip": "192.168.100.13",
            "services": [{"port": 2575, "name": "hl7", "protocol": "tcp"}],
        },
        scan_data={"findings": []},
    )
    assert decision.route == "deep_path", decision


def test_iomt_scanner_extractors_and_default_ports():
    from src.config import DEFAULT_PORTS, DEVICE_DEFAULT_PORTS
    from src.agent.scanner import SCAN_MATRIX, _extract_iomt_protocol_findings
    from src.benchmark.tool_registry import service_matrix_key

    assert "4242" in DEVICE_DEFAULT_PORTS["iomt_pacs_server"]
    assert "8042" in DEVICE_DEFAULT_PORTS["iomt_pacs_server"]
    assert "2575" in DEVICE_DEFAULT_PORTS["iomt_hl7_mllp"]
    assert "4242" in DEFAULT_PORTS and "2575" in DEFAULT_PORTS and "8042" in DEFAULT_PORTS
    assert "dicom" in SCAN_MATRIX and "hl7" in SCAN_MATRIX
    assert service_matrix_key("vrml-multi-use") == "dicom"
    assert service_matrix_key("dicom") == "dicom"
    assert service_matrix_key("hl7") == "hl7"
    assert service_matrix_key("hl7-mllp") == "hl7"

    # Both scanner and contract HL7 QBP^Q22 probes must pass the strict L7 IoMT firewall
    from src.agent.core.tool_firewall import _hl7_all_messages_read_only
    from src.agent.phases.verification.contract import _HL7_MLLP_QBP_HEX

    scanner_hl7_hex = SCAN_MATRIX["hl7"][0][1]["payload_hex"]
    assert _hl7_all_messages_read_only(bytes.fromhex(scanner_hl7_hex).decode("latin-1"))
    assert _hl7_all_messages_read_only(bytes.fromhex(_HL7_MLLP_QBP_HEX).decode("latin-1"))

    dev = {"id": "s38-orthanc-open", "ip": "192.168.100.11", "role": "iomt_pacs_server"}
    dicom_ok = b"\x02\x00\x00\x00\x00\x24ORTHANC-SYNTH-DICOM|C-ECHO:OK|SYNTH-PAT-001"
    dicom_rj = b"\x03\x00\x00\x00\x00\x04\x00\x01\x01\x03"
    f_ok = _extract_iomt_protocol_findings(
        [{"tool": "tcp_send", "kwargs": {"host": "192.168.100.11", "port": 4242},
          "result": {"received_hex": dicom_ok.hex(), "received_ascii": dicom_ok.decode("latin-1")}}],
        dev, "dicom",
    )
    assert len(f_ok) == 1 and f_ok[0]["type"] == "no_auth" and f_ok[0]["port"] == 4242
    f_rj = _extract_iomt_protocol_findings(
        [{"tool": "tcp_send", "kwargs": {"host": "192.168.100.12", "port": 4242},
          "result": {"received_hex": dicom_rj.hex(), "received_ascii": ""}}],
        dev, "dicom",
    )
    assert f_rj == []

    hl7_dev = {"id": "s38-hl7-mllp", "ip": "192.168.100.13", "role": "iomt_hl7_mllp"}
    hl7_ok = b"\x0bMSH|^~\\&|LANCE-HL7|SYNTH|CLIENT|SYNTH||RSP^K22|1|P|2.5\rMSA|AA|1|OK\rPID|1||SYNTH-PAT-001\r\x1c\x0d"
    hl7_tls = b"TLS_REQUIRED_MLLPS\r\n"
    f_hl7_ok = _extract_iomt_protocol_findings(
        [{"tool": "tcp_send", "kwargs": {"host": "192.168.100.13", "port": 2575},
          "result": {"received_hex": hl7_ok.hex(), "received_ascii": hl7_ok.decode("latin-1")}}],
        hl7_dev, "hl7",
    )
    assert len(f_hl7_ok) == 1 and f_hl7_ok[0]["type"] == "insecure_protocol" and f_hl7_ok[0]["port"] == 2575
    f_hl7_tls = _extract_iomt_protocol_findings(
        [{"tool": "tcp_send", "kwargs": {"host": "192.168.100.14", "port": 2575},
          "result": {"received_hex": hl7_tls.hex(), "received_ascii": hl7_tls.decode("latin-1")}}],
        hl7_dev, "hl7",
    )
    assert f_hl7_tls == []
