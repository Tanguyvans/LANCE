"""Unit tests for LANCE 4.7: Hybrid efficiency (structured Phase 4 fast-path
refutation, anti-recall-loss guards, and NTP signature-covered routing).
"""
from __future__ import annotations

import json

from src.agent.phases.analysis.hybrid_router import (
    classify_device,
    is_phase4_fast_path_refuted,
    save_phase4_hybrid_routing,
)
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance47_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == PIPELINE_VERSION
    assert EVIDENCE_CONTRACT_VERSION == PIPELINE_VERSION


def test_phase4_fast_path_refuted_uses_structured_payloads_without_recall_loss():
    rec_401 = [{"tool": "http_get", "args": {"url": "http://192.168.100.10:8080/admin"}, "result": json.dumps({"status_code": 401})}]
    rec_404 = [{"tool": "http_get", "args": {"url": "http://192.168.100.10:8080/admin"}, "result": json.dumps({"status_code": 404})}]
    rec_200_not_found = [{"tool": "http_get", "args": {"url": "http://192.168.100.10:8080/admin"}, "result": json.dumps({"status_code": 200, "body": '{"last_error":"sensor not found"}'})}]
    rec_mqtt_denied = [{"tool": "mqtt_listen", "args": {"broker": "192.168.100.10"}, "result": json.dumps({"return_code": 5})}]
    rec_redis_noauth = [{"tool": "redis_cmd", "args": {"host": "192.168.100.10"}, "result": json.dumps({"stdout": "NOAUTH Authentication required"})}]

    # no_auth cleanly blocked by actual 401/404, MQTT rc=5, or Redis NOAUTH -> refuted without LLM
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "http"}, {"status": "FAILED", "evidence": "auth"}, rec_401) is True
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "http"}, {"status": "FAILED", "evidence": "404"}, rec_404) is True
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "mqtt"}, {"status": "FAILED", "evidence": "auth"}, rec_mqtt_denied) is True
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "redis"}, {"status": "FAILED", "evidence": "auth"}, rec_redis_noauth) is True

    # Anti-recall-loss: HTTP 200 with "not found" in body MUST NOT refute!
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "http"}, {"status": "FAILED", "evidence": "http_get returned HTTP 404/Not Found"}, rec_200_not_found) is False
    assert is_phase4_fast_path_refuted({"type": "data_exposure", "service": "http"}, {"status": "FAILED", "evidence": "http_get returned HTTP 404/Not Found"}, rec_200_not_found) is False

    # Anti-recall-loss: multi-endpoint findings MUST NOT fast-path refute on a single 404
    assert is_phase4_fast_path_refuted(
        {"type": "data_exposure", "service": "http", "endpoint": "/a", "endpoints": ["/a", "/b"]},
        {"status": "FAILED", "evidence": "404"},
        rec_404,
    ) is False

    # data_exposure on single-endpoint 404 -> refuted, but 401 must NOT be refuted (Wave-1 cred might unlock)
    assert is_phase4_fast_path_refuted({"type": "data_exposure", "service": "http", "endpoint": "/missing"}, {"status": "FAILED", "evidence": "404"}, rec_404) is True
    assert is_phase4_fast_path_refuted({"type": "data_exposure", "service": "http", "endpoint": "/secret"}, {"status": "FAILED", "evidence": "401"}, rec_401) is False

    # Injection / privilege escalation / BAC / default_credentials / known_cve must NEVER be fast-path refuted
    for vtype in ("code_injection", "privilege_escalation", "broken_access_control", "default_credentials", "known_cve"):
        assert is_phase4_fast_path_refuted({"type": vtype, "service": "http"}, {"status": "FAILED", "evidence": "401"}, rec_401) is False

    # Timeout/transport error must NEVER refute
    assert is_phase4_fast_path_refuted({"type": "no_auth", "service": "http"}, {"status": "FAILED", "evidence": "http_get timed out"}, rec_401) is False


def test_save_phase4_hybrid_routing_counts_refuted(tmp_path):
    out = save_phase4_hybrid_routing(tmp_path, [
        {"vuln_id": "V1", "route": "fast_path_confirmed"},
        {"vuln_id": "V2", "route": "fast_path_conclusive"},
        {"vuln_id": "V3", "route": "fast_path_refuted"},
        {"vuln_id": "V4", "route": "deep_path_escalated"},
    ])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["fast_path_refuted"] == 1
    assert data["summary"]["llm_candidates_saved_pct"] == 75.0


def test_ntp_only_clean_host_routes_fast_path():
    device = {"id": "ntp1", "ip": "192.168.100.50", "services": [{"service": "ntp", "port": 123}]}
    scan = {"findings": [], "scan_results": {"ntp": [{"tool": "nmap_scan", "result": {"return_code": 0}}]}}
    decision = classify_device(device, scan)
    assert decision.route == "fast_path"
