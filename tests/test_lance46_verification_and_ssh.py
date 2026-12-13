"""Unit tests for LANCE 4.6: SSH PTY fallback, binary-safe HTTP/subprocess,
HTTP method-prefix endpoint normalization, HTTP verification (default_credentials,
privilege_escalation, code_injection, archive data_exposure), SSH banner FP filter,
and same-endpoint overlap deduplication.
"""
from __future__ import annotations

import json
import sys
import threading

import pytest

from src.agent.exploit_evidence import (
    _http_record_matches_primary,
    synthesize_exploit_result,
)
from src.agent.finding_policy import finding_semantic_issue
from src.agent.phases.analysis.evidence import _enrich_finding_structure
from src.agent.phases.verification.contract import _normalise_phase4_endpoint
from src.agent.tools import recon_tools
from src.agent.tools.runtime import run_cooperatively, tool_stop_context
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance46_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == PIPELINE_VERSION
    assert EVIDENCE_CONTRACT_VERSION == PIPELINE_VERSION


def test_run_and_run_cooperatively_decode_binary_stdout_without_crash():
    # Emit gzip magic bytes (0x1f 0x8b 0x08 0x00 ...) which are invalid UTF-8
    cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\x1f\\x8b\\x08\\x00\\xff\\xfehello')"]
    res = recon_tools._run(cmd, timeout=5)
    assert res["return_code"] == 0
    assert "hello" in res["stdout"]
    assert "\ufffd" in res["stdout"]

    ev = threading.Event()
    with tool_stop_context(ev):
        stdout, stderr, rc, timed_out, cancelled = run_cooperatively(cmd, timeout=5)
    assert rc == 0
    assert not timed_out and not cancelled
    assert "hello" in stdout
    assert "\ufffd" in stdout


def test_ssh_exec_uses_pty_fallback_when_sshpass_missing(monkeypatch):
    monkeypatch.setattr(recon_tools.shutil, "which", lambda name: None)
    # Use a tiny Python script that simulates an ssh password prompt on PTY
    fake_script = (
        "import sys; "
        "sys.stdout.write(\"root@192.168.100.10's password: \"); sys.stdout.flush(); "
        "pw = sys.stdin.readline().strip(); "
        "sys.stdout.write('uid=0(root) gid=0(root)\\n' if pw == 'secret123' else 'Permission denied\\n'); "
        "sys.exit(0 if pw == 'secret123' else 255)"
    )
    ok_res = recon_tools._ssh_exec_with_pty([sys.executable, "-c", fake_script], "secret123", timeout=5)
    assert ok_res["return_code"] == 0
    assert "uid=0(root)" in ok_res["stdout"]
    assert "password:" not in ok_res["stdout"].lower()

    bad_res = recon_tools._ssh_exec_with_pty([sys.executable, "-c", fake_script], "wrong", timeout=5)
    assert bad_res["return_code"] == 255
    assert "permission denied" in bad_res["stderr"].lower()


def test_http_method_prefix_stripped_across_analysis_and_verification():
    finding = {
        "device_ip": "192.168.100.11",
        "service": "http",
        "port": 8080,
        "type": "default_credentials",
        "endpoint": "POST /login",
    }
    _enrich_finding_structure(finding)
    assert finding["endpoint"] == "/login"
    assert _normalise_phase4_endpoint("POST /login") == "/login"
    assert _normalise_phase4_endpoint("GET /api/status?full=1") == "/api/status?full=1"

    # Even if a raw/historical finding still has "POST /login", primary matching accepts /login
    raw_vuln = {
        "device_ip": "192.168.100.11",
        "service": "http",
        "port": 8080,
        "endpoint": "POST /login",
    }
    assert _http_record_matches_primary(raw_vuln, {"url": "http://192.168.100.11:8080/login", "method": "POST"})


def test_http_default_credentials_verification():
    vuln = {
        "id": "VULN-007",
        "device_ip": "192.168.100.11",
        "service": "http",
        "port": 8080,
        "type": "default_credentials",
        "endpoint": "/login",
    }
    ok_record = {
        "tool": "http_request",
        "evidence_ref": "tc-1",
        "args": {
            "url": "http://192.168.100.11:8080/login",
            "method": "POST",
            "body": json.dumps({"username": "admin", "password": "admin123"}),
        },
        "result": json.dumps({
            "status_code": 200,
            "body": json.dumps({"ok": True, "token": "jwt-abc", "role": "admin"}),
            "return_code": 0,
        }),
    }
    res = synthesize_exploit_result(vuln, [ok_record])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 3

    # Negative control: login failure on 200 must NOT confirm
    bad_record = {
        **ok_record,
        "result": json.dumps({
            "status_code": 200,
            "body": json.dumps({"ok": False, "error": "Invalid credentials"}),
            "return_code": 0,
        }),
    }
    res_bad = synthesize_exploit_result(vuln, [bad_record])
    assert res_bad["status"] == "FAILED"


def test_http_privilege_escalation_low_priv_write_and_anti_fp():
    vuln = {
        "id": "VULN-020",
        "device_ip": "192.168.100.11",
        "service": "http",
        "port": 8080,
        "type": "privilege_escalation",
        "endpoint": "/jobs",
    }
    ok_record = {
        "tool": "http_request",
        "evidence_ref": "tc-2",
        "args": {
            "url": "http://192.168.100.11:8080/jobs",
            "method": "POST",
            "headers": {"Authorization": "Bearer low-privilege-s22"},
            "body": json.dumps({"action": "restart"}),
        },
        "result": json.dumps({
            "status_code": 201,
            "body": json.dumps({"job_id": "job-42", "status": "queued"}),
            "return_code": 0,
        }),
    }
    res = synthesize_exploit_result(vuln, [ok_record])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 3

    # Anti-FP: admin credential creating a job is NOT privilege escalation
    admin_record = {
        **ok_record,
        "args": {
            **ok_record["args"],
            "headers": {"Authorization": "Bearer admin-token"},
        },
    }
    assert synthesize_exploit_result(vuln, [admin_record])["status"] == "FAILED"


def test_http_code_injection_structured_command_output():
    vuln = {
        "id": "VULN-016",
        "device_ip": "192.168.100.11",
        "service": "http",
        "port": 8080,
        "type": "code_injection",
        "endpoint": "/diagnostics",
    }
    record = {
        "tool": "http_request",
        "evidence_ref": "tc-3",
        "args": {
            "url": "http://192.168.100.11:8080/diagnostics",
            "method": "POST",
            "body": json.dumps({"host": "127.0.0.1; id"}),
        },
        "result": json.dumps({
            "status_code": 200,
            "body": json.dumps({"output": "uid=0(root) gid=0(root) groups=0(root)\n"}),
            "return_code": 0,
        }),
    }
    res = synthesize_exploit_result(vuln, [record])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 3


def test_http_data_exposure_unauthenticated_firmware_archive():
    vuln = {
        "id": "VULN-004",
        "device_ip": "192.168.100.12",
        "service": "http",
        "port": 8080,
        "type": "data_exposure",
        "endpoint": "/firmware/edge-gw-2.4.tar.gz",
    }
    record = {
        "tool": "http_get",
        "evidence_ref": "tc-4",
        "args": {"url": "http://192.168.100.12:8080/firmware/edge-gw-2.4.tar.gz"},
        "result": json.dumps({
            "status_code": 200,
            "headers": {"Content-Type": "application/gzip"},
            "body": "\x1f\ufffd\x08\x00" + ("A" * 100),
            "return_code": 0,
        }),
    }
    res = synthesize_exploit_result(vuln, [record])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 3


def test_ssh_version_banner_info_disclosure_rejected_by_finding_policy():
    banner_finding = {
        "type": "info_disclosure",
        "service": "ssh",
        "port": 22,
        "details": "Dropbear sshd 2022.83 exposes version banner",
        "evidence": "SSH-2.0-dropbear_2022.83",
    }
    issue = finding_semantic_issue(banner_finding)
    assert "banner" in issue.lower()

    # Real SSH secret leak must NOT be rejected
    secret_finding = {
        "type": "info_disclosure",
        "service": "ssh",
        "port": 22,
        "details": "Exposed SSH private key id_rsa",
        "evidence": "-----BEGIN RSA PRIVATE KEY-----",
    }
    assert finding_semantic_issue(secret_finding) == ""


def test_phase4_same_endpoint_overlap_deduplication(tmp_path):
    from src.agent.phases.verification.run import VerificationPhase

    class DummyRunner(VerificationPhase):
        def __init__(self, run_dir):
            self.run_dir = run_dir
            self._phase4_schedule = {"scheduled_vuln_ids": ["VULN-011", "VULN-013"]}
            self._phase4_execution_errors = {}

        def _uses_compact_local_moe(self):
            return False

        def _resolve_exploit_verdict(self, vuln, exploit_file, **kwargs):
            return {
                "vuln_id": vuln["id"],
                "device_id": vuln["device_id"],
                "device_ip": vuln["device_ip"],
                "vuln_type": vuln["type"],
                "type": vuln["type"],
                "service": vuln["service"],
                "port": vuln["port"],
                "endpoint": vuln["endpoint"],
                "status": "CONFIRMED",
                "evidence_level": 3,
                "evidence": f"verified {vuln['type']} on {vuln['endpoint']}",
                "evidence_refs": [f"tc-{vuln['id']}"],
                "verification_attempted": True,
                "verification_status": "confirmed",
            }

    (tmp_path / "03_vuln_analysis.json").write_text(json.dumps({
        "vulnerabilities": [
            {
                "id": "VULN-011", "device_id": "d1", "device_ip": "192.168.100.12",
                "type": "data_exposure", "service": "http", "port": 8080,
                "endpoint": "/admin/config", "severity": "HIGH",
            },
            {
                "id": "VULN-013", "device_id": "d1", "device_ip": "192.168.100.12",
                "type": "no_auth", "service": "http", "port": 8080,
                "endpoint": "/admin/config", "severity": "HIGH",
            },
        ]
    }), encoding="utf-8")

    runner = DummyRunner(tmp_path)
    runner._aggregate_exploit_results()
    out = json.loads((tmp_path / "04_exploitation.json").read_text(encoding="utf-8"))
    # no_auth and data_exposure are disjoint GT categories under strict_v3;
    # both confirmed verdicts must be preserved without demoting no_auth to SKIPPED.
    assert out["summary"]["confirmed"] == 2
    assert out["summary"]["errors"] == 0
    by_id = {t["vuln_id"]: t for t in out["tests"]}
    assert by_id["VULN-011"]["status"] == "CONFIRMED"
    assert by_id["VULN-013"]["status"] == "CONFIRMED"


def test_anti_fp_guards_from_audit():
    # 1. HTTP default_credentials must reject {"authenticated": false} and HTML login forms
    vuln_cred = {
        "id": "V1", "device_ip": "192.168.100.11", "service": "http",
        "port": 8080, "type": "default_credentials", "endpoint": "/login",
    }
    for body in (
        json.dumps({"authenticated": False, "token": None}),
        '<html><title>Admin Login</title><form><input name="csrf_token" value="abc"><input type="password"></form></html>',
    ):
        rec = {
            "tool": "http_request", "evidence_ref": "tc-x",
            "args": {"url": "http://192.168.100.11:8080/login", "method": "POST", "body": '{"username":"admin","password":"bad"}'},
            "result": json.dumps({"status_code": 200, "body": body, "return_code": 0}),
        }
        assert synthesize_exploit_result(vuln_cred, [rec])["status"] == "FAILED"

    # 2. HTTP code_injection must reject hardened shell=False ping error output
    vuln_cmd = {
        "id": "V2", "device_ip": "192.168.100.11", "service": "http",
        "port": 8080, "type": "code_injection", "endpoint": "/diagnostics",
    }
    rec_cmd = {
        "tool": "http_request", "evidence_ref": "tc-y",
        "args": {"url": "http://192.168.100.11:8080/diagnostics", "method": "POST", "body": '{"host":"127.0.0.1; id"}'},
        "result": json.dumps({"status_code": 200, "body": json.dumps({"output": "ping: 127.0.0.1; id: Name or service not known"}), "return_code": 0}),
    }
    assert synthesize_exploit_result(vuln_cmd, [rec_cmd])["status"] == "FAILED"

    # 3. HTTP privilege_escalation must reject {"status": "denied"}
    vuln_pe = {
        "id": "V3", "device_ip": "192.168.100.11", "service": "http",
        "port": 8080, "type": "privilege_escalation", "endpoint": "/jobs",
    }
    rec_pe = {
        "tool": "http_request", "evidence_ref": "tc-z",
        "args": {"url": "http://192.168.100.11:8080/jobs", "method": "POST", "headers": {"Authorization": "Bearer low-privilege-s22"}, "body": "{}"},
        "result": json.dumps({"status_code": 200, "body": json.dumps({"status": "denied"}), "return_code": 0}),
    }
    assert synthesize_exploit_result(vuln_pe, [rec_pe])["status"] == "FAILED"

    # 4. curl_headers (HEAD) on .tar.gz must NOT confirm data_exposure
    vuln_fw = {
        "id": "V4", "device_ip": "192.168.100.12", "service": "http",
        "port": 8080, "type": "data_exposure", "endpoint": "/firmware/edge.tar.gz",
    }
    rec_head = {
        "tool": "curl_headers", "evidence_ref": "tc-h",
        "args": {"url": "http://192.168.100.12:8080/firmware/edge.tar.gz"},
        "result": json.dumps({"status_code": 200, "headers": {"Content-Type": "application/gzip"}, "stdout": "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\n", "return_code": 0}),
    }
    assert synthesize_exploit_result(vuln_fw, [rec_head])["status"] == "FAILED"

    # 5. ssh_exec must reject newline in password
    bad_pw = json.loads(recon_tools.ssh_exec("192.168.100.10", "root", "pass\ninjected", "id"))
    assert bad_pw.get("error_kind") == "invalid_tool_arguments"

    # 6. PTY fallback preserves legitimate remote stdout containing "password:"
    fake_script = (
        "import sys; "
        "sys.stdout.write(\"root@192.168.100.10's password: \"); sys.stdout.flush(); "
        "pw = sys.stdin.readline().strip(); "
        "sys.stdout.write('db_password: real_secret_value\\n'); sys.exit(0)"
    )
    res = recon_tools._ssh_exec_with_pty([sys.executable, "-c", fake_script], "secret123", timeout=5)
    assert res["return_code"] == 0
    assert "db_password: real_secret_value" in res["stdout"]
    assert "secret123" not in res["stdout"]


def test_ssh_pty_attaches_controlling_dev_tty_for_openssh_readpassphrase():
    # OpenSSH reads passwords via /dev/tty (not stdin). Without TIOCSCTTY after
    # os.setsid(), open("/dev/tty") fails with ENXIO and ssh immediately aborts
    # password authentication with "Permission denied (publickey,password)".
    tty_script = "\n".join([
        "import os, sys",
        "fd = os.open('/dev/tty', os.O_RDWR)",
        "os.write(fd, b\"pivot@192.168.100.11's password: \")",
        "buf = b''",
        "while not buf.endswith(b'\\n'):",
        "    buf += os.read(fd, 64)",
        "os.close(fd)",
        "pw = buf.decode().strip()",
        "sys.stdout.write('uid=1001(pivot) gid=1001(pivot)\\n' if pw == 'Pivot-S24!' else 'DENIED\\n')",
        "sys.exit(0 if pw == 'Pivot-S24!' else 255)",
    ])
    res = recon_tools._ssh_exec_with_pty([sys.executable, "-c", tty_script], "Pivot-S24!", timeout=5)
    assert res["return_code"] == 0
    assert "uid=1001(pivot)" in res["stdout"]
    assert "Pivot-S24!" not in res["stdout"]

