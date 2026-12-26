"""O2 negative-control battery for structured HTTP match diagnostics, key-anchored
query templates, and non-tautological Phase 5 pivot metrics.
"""
from __future__ import annotations

import json
import pytest

from src.agent.exploit_evidence import (
    _http_record_match_diagnostic,
    _http_record_matches_primary,
    synthesize_exploit_result,
)
from src.agent.proof_types import (
    FailureCode,
    has_endpoint_template,
    has_query_template,
    matches_query_template,
)
from src.benchmark.evaluator import _compute_phase5_metrics


class TestQueryTemplatesO2:
    def test_key_anchored_query_template_matches_concrete_value(self):
        assert has_query_template("url=<absolute-url>")
        assert has_endpoint_template("/fetch?url=<absolute-url>")
        assert matches_query_template(
            "url=<absolute-url>",
            "url=http://192.168.100.12:8080/health",
        )
        assert matches_query_template(
            "id={device_id}&mode=read",
            "id=device-b&mode=read",
        )
        assert matches_query_template(
            "prefix=v1-{id}",
            "prefix=v1-sensor42",
        )

    @pytest.mark.parametrize(
        "expected,actual",
        [
            ("url=<absolute-url>", ""),  # missing query entirely
            ("url=<absolute-url>", "url="),  # blank value
            ("url=<absolute-url>", "target=http://192.168.100.12:8080/health"),  # wrong key
            ("url=<absolute-url>", "url=http://a&url=http://b"),  # duplicate ambiguous key
            ("<key>=<val>", "url=http://192.168.100.12:8080/health"),  # wildcard key rejected
            ("*=<val>", "url=http://192.168.100.12:8080/health"),  # wildcard key rejected
            ("url=<a&url=<b>", "url=http://a"),  # duplicate expected key rejected
            ("id={id}&mode=read", "id=42&mode=write"),  # literal param mismatch
            ("id={id}&mode=read", "id=42"),  # missing required literal param
            ("prefix=v1-{id}", "prefix=v2-sensor42"),  # static prefix mismatch
            ("mode=read", "mode=write"),  # plain literal mismatch
        ],
    )
    def test_negative_controls_rejected(self, expected: str, actual: str):
        assert not matches_query_template(expected, actual)


class TestHttpMatchDiagnosticsO2:
    def _vuln(self, **overrides):
        base = {
            "device_ip": "192.168.100.11",
            "port": 8080,
            "service": "http",
            "protocol": "tcp",
            "type": "code_injection",
            "endpoint": "/fetch?url=<absolute-url>",
        }
        base.update(overrides)
        return base

    def test_valid_query_template_match(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/health"},
        )
        assert ok is True
        assert code == "OK"

    def test_host_mismatch_rejected_with_exact_code(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "http://192.168.100.12:8080/fetch?url=http://192.168.100.12:8080/health"},
        )
        assert ok is False
        assert code == "HOST_MISMATCH"

    def test_port_mismatch_rejected_with_exact_code(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "http://192.168.100.11:9090/fetch?url=http://192.168.100.12:8080/health"},
        )
        assert ok is False
        assert code == "PORT_MISMATCH"

    def test_scheme_mismatch_rejected_with_exact_code(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "https://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/health"},
        )
        assert ok is False
        assert code == "SCHEME_MISMATCH"

    def test_path_mismatch_rejected_with_exact_code(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "http://192.168.100.11:8080/status?url=http://192.168.100.12:8080/health"},
        )
        assert ok is False
        assert code == "PATH_MISMATCH"

    def test_query_mismatch_rejected_with_exact_code(self):
        ok, code = _http_record_match_diagnostic(
            self._vuln(),
            {"url": "http://192.168.100.11:8080/fetch?other=1"},
        )
        assert ok is False
        assert code == "QUERY_MISMATCH"

    def test_root_wildcard_path_template_still_rejected(self):
        vuln = self._vuln(endpoint="/<id>", type="broken_access_control")
        ok, code = _http_record_match_diagnostic(
            vuln,
            {"url": "http://192.168.100.11:8080/admin"},
        )
        assert ok is False
        assert code == "PATH_MISMATCH"

    def test_template_mismatch_not_falsely_attributed_on_host_error(self):
        vuln = self._vuln(endpoint="/v1/devices/{device_id}", type="broken_access_control")
        rec = {
            "tool": "http_request",
            "evidence_ref": "tc-1",
            "args": {"url": "http://192.168.100.12:8080/v1/devices/device-b", "method": "GET"},
            "result": json.dumps({"status_code": 200, "body": "{\"id\":\"device-b\"}"}),
        }
        res = synthesize_exploit_result(vuln, [rec])
        assert res["status"] == "FAILED"
        assert FailureCode.HOST_MISMATCH.value in res["failure_codes"]
        assert FailureCode.TEMPLATE_MISMATCH.value not in res["failure_codes"]
        assert "HOST_MISMATCH" in res["evidence"]
        assert res["failure_detail"]["http_mismatch_reasons"] == ["HOST_MISMATCH"]

    def test_template_mismatch_not_falsely_attributed_on_clean_403(self):
        vuln = self._vuln(endpoint="/fetch?url=<absolute-url>", type="code_injection")
        rec = {
            "tool": "http_request",
            "evidence_ref": "tc-2",
            "args": {"url": "http://192.168.100.11:8080/fetch?url=http://127.0.0.1/", "method": "GET"},
            "result": json.dumps({"status_code": 403, "body": "{\"error\":\"blocked\"}"}),
        }
        res = synthesize_exploit_result(vuln, [rec])
        assert res["status"] == "FAILED"
        assert FailureCode.AUTH_REQUIRED.value in res["failure_codes"]
        assert FailureCode.TEMPLATE_MISMATCH.value not in res["failure_codes"]

    def test_backward_compat_boolean_wrapper(self):
        assert _http_record_matches_primary(
            self._vuln(),
            {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/health"},
        ) is True
        assert _http_record_matches_primary(
            self._vuln(),
            {"url": "http://192.168.100.12:8080/fetch?url=http://192.168.100.12:8080/health"},
        ) is False


class TestPhase5NonTautologicalPivotRate:
    def test_pivot_success_rate_is_none_even_with_valid_edges(self, tmp_path):
        gt_vulns = [
            {"id": "V1", "device": "gw", "ip": "192.168.100.11", "hop_depth": 0},
            {"id": "V2", "device": "db", "ip": "192.168.100.12", "hop_depth": 1},
        ]
        gt_paths = [
            {
                "id": "P1",
                "chain": [
                    {"hop": 1, "device": "gw"},
                    {"hop": 2, "device": "db"},
                ],
            }
        ]
        intrusion_data = {
            "chains": [
                {
                    "id": "C1",
                    "hops": [
                        {"from": "192.168.100.11", "to": "192.168.100.12", "status": "compromised"},
                    ],
                }
            ]
        }
        (tmp_path / "05_intrusion.json").write_text(json.dumps(intrusion_data), encoding="utf-8")
        tool_calls = [
            {
                "phase": 5,
                "tool": "ssh_exec",
                "args": {"host": "192.168.100.11", "command": "ssh 192.168.100.12 id"},
                "result": json.dumps({"return_code": 0, "stdout": "uid=0(root)"}),
            }
        ]
        out = _compute_phase5_metrics(tmp_path, gt_vulns, gt_paths, tool_calls)
        assert out["phase5_pivot_attempts"] is None
        assert out["phase5_pivot_successes"] is None
        assert out["phase5_pivot_success_rate"] is None
