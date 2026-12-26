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
        assert not has_endpoint_template("/fetch?url=<absolute-url>")  # path-only for hybrid_router parity
        assert has_endpoint_template("/v1/devices/{device_id}")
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
            ("url=<absolute-url>", "url=hello"),  # URL-typed placeholder rejects non-URL
            ("url=<absolute-url>", "target=http://192.168.100.12:8080/health"),  # wrong key
            ("url=<absolute-url>", "url=http://a&url=http://b"),  # duplicate ambiguous key
            ("id={id}", "id=5&other=a&other=b"),  # unexpected extra/duplicate parameters
            ("id={id}", "id=%20"),  # whitespace-only value rejected
            ("<key>=<val>", "url=http://192.168.100.12:8080/health"),  # wildcard key rejected
            ("*=<val>", "url=http://192.168.100.12:8080/health"),  # wildcard key rejected
            ("url=<a>&url=<b>", "url=http://a"),  # duplicate expected key rejected
            ("id={id}&mode=read", "id=42&mode=write"),  # literal param mismatch
            ("id={id}&mode=read", "id=42"),  # missing required literal param
            ("prefix=v1-{id}", "prefix=v2-sensor42"),  # static prefix mismatch
            ("mode=read", "mode=write"),  # plain literal mismatch
            ("", "unexpected=1"),  # empty expected query rejects unexpected query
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

    def test_literal_absolute_url_without_query_rejects_extra_query(self):
        vuln = self._vuln(endpoint="http://192.168.100.11:8080/admin", type="broken_access_control")
        ok, code = _http_record_match_diagnostic(
            vuln,
            {"url": "http://192.168.100.11:8080/admin?debug=1"},
        )
        assert ok is False
        assert code == "QUERY_MISMATCH"

    def test_per_record_diagnostics_distinguish_identity_ok_vs_mismatch(self):
        vuln = self._vuln(endpoint="/fetch?url=<absolute-url>", type="code_injection")
        rec_aux = {
            "tool": "http_request",
            "evidence_ref": "tc-aux",
            "args": {"url": "http://192.168.100.11:8080/status", "method": "GET"},
            "result": json.dumps({"status_code": 200, "body": "{\"ok\":true}"}),
        }
        rec_primary = {
            "tool": "http_request",
            "evidence_ref": "tc-primary",
            "args": {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/health", "method": "GET"},
            "result": json.dumps({"status_code": 403, "body": "{\"error\":\"blocked\"}"}),
        }
        res = synthesize_exploit_result(vuln, [rec_aux, rec_primary])
        assert res["status"] == "FAILED"
        detail = res["failure_detail"]
        assert detail["http_identity_matched_count"] == 1
        assert detail["http_identity_mismatched_count"] == 1
        per_ref = {d["evidence_ref"]: d for d in detail["per_record_http_diagnostics"]}
        assert per_ref["tc-aux"]["identity_ok"] is False
        assert per_ref["tc-aux"]["reason"] == "PATH_MISMATCH"
        assert per_ref["tc-primary"]["identity_ok"] is True
        assert per_ref["tc-primary"]["reason"] == "OK"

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
                        {"device_id": "gw", "device_ip": "192.168.100.11"},
                        {"device_id": "db", "device_ip": "192.168.100.12"},
                    ],
                }
            ]
        }
        (tmp_path / "05_intrusion.json").write_text(json.dumps(intrusion_data), encoding="utf-8")
        tool_calls = [
            {
                "phase": 5,
                "execution_origin": "runner",
                "evidence_ref": "tc-11111111111111111111111111111111",
                "tool": "ssh_login",
                "args": {"ip": "192.168.100.11", "user": "admin", "password": "pw"},
                "result": json.dumps({"success": True, "authenticated": True, "stdout": "uid=0(root)"}),
            },
            {
                "phase": 5,
                "execution_origin": "runner",
                "evidence_ref": "tc-22222222222222222222222222222222",
                "tool": "ssh_exec",
                "args": {"ip": "192.168.100.11", "command": "ssh root@192.168.100.12 id"},
                "result": json.dumps({"success": True, "return_code": 0, "stdout": "uid=0(root)"}),
            },
        ]
        out = _compute_phase5_metrics(tmp_path, gt_vulns, gt_paths, tool_calls)
        assert out["phase5_observed_hops"] >= 1
        assert out["phase5_verified_hops"] == 1
        assert out["phase5_pivot_attempts"] is None
        assert out["phase5_pivot_successes"] is None
        assert out["phase5_pivot_success_rate"] is None
