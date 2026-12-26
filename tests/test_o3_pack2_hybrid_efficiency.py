"""Unit tests for O3 Pack 2: P3 service-scoped hardening & curl_headers parsing,
SSH weak_cipher signature guard, OpenSSH 10 connection-closed throttle, archive
insecure_update non-refutation, and Phase 5 Hybrid zero-foothold fast-skip."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from src.agent.core.runner import AgentRunner
from src.agent.execution_profiles import EXECUTION_PROFILES
from src.agent.phases.analysis.hybrid_router import (
    classify_device,
    is_phase4_fast_path_conclusive_type,
    is_phase4_fast_path_refuted,
)
from src.agent.phases.intrusion.run import IntrusionPhase
from src.agent.registry import AgentConfig


def test_p3_service_scoped_mqtt_and_curl_headers_web_hardening():
    # Hardened MQTT host with an unrelated SSH finding still routes fast_path!
    mqtt_dev = {
        "id": "mqtt-strict",
        "ip": "192.168.100.12",
        "services": [{"name": "mqtt", "port": 1883}, {"name": "ssh", "port": 22}],
    }
    mqtt_scan = {
        "findings": [{"service": "ssh", "port": 22, "type": "default_credentials"}],
        "scan_results": {
            "mqtt": [{"tool": "mqtt_listen", "result": {"return_code": 5, "stderr": "Connection Refused: not authorised"}}],
            "ssh": [{"tool": "ssh_audit", "result": {"return_code": 0, "stdout": "ok"}}],
        },
    }
    dec_mqtt = classify_device(mqtt_dev, mqtt_scan)
    assert dec_mqtt.route == "fast_path"

    # Hardened web host probed with curl_headers (status only in stdout, not status_code key!)
    web_dev = {
        "id": "web-strict",
        "ip": "192.168.100.14",
        "services": [{"name": "http", "port": 80}, {"name": "ssh", "port": 22}],
    }
    web_scan = {
        "findings": [{"service": "ssh", "port": 22, "type": "default_credentials"}],
        "scan_results": {
            "http": [{
                "tool": "curl_headers",
                "result": {
                    "return_code": 0,
                    "stdout": (
                        "HTTP/1.1 401 Unauthorized\r\n"
                        "X-Frame-Options: DENY\r\n"
                        "X-Content-Type-Options: nosniff\r\n"
                        "Content-Security-Policy: default-src 'self'\r\n\r\n"
                    ),
                },
            }],
        },
    }
    dec_web = classify_device(web_dev, web_scan)
    assert dec_web.route == "fast_path"


def test_ssh_weak_cipher_signature_prose_stays_conclusive_and_archive_insecure_update_not_refuted():
    assert is_phase4_fast_path_conclusive_type(
        "weak_cipher",
        {"service": "ssh", "port": 22, "details": "ssh_audit flags host-key signature algorithm"},
    ) is True

    # Archive URL .tar.gz returning 404/405 to POST must NOT fast-path refute insecure_update
    rec_405 = [{"tool": "http_request", "result": json.dumps({"status_code": 405, "body": "Method Not Allowed"})}]
    assert is_phase4_fast_path_refuted(
        {"type": "insecure_update", "service": "http", "endpoint": "/firmware/edge-gw-2.4.tar.gz"},
        {"status": "FAILED", "evidence": "405"},
        rec_405,
    ) is False
    # Non-archive endpoint returning 405 still refutes
    assert is_phase4_fast_path_refuted(
        {"type": "insecure_update", "service": "http", "endpoint": "/api/upload"},
        {"status": "FAILED", "evidence": "405"},
        rec_405,
    ) is True


def test_phase5_hybrid_zero_foothold_fast_skip_saves_100pct_tokens(tmp_path: Path):
    (tmp_path / "05_intrusion_context.json").write_text(json.dumps({
        "entry_points": [],
        "recovered_credentials": [],
        "shared_artifact_refs": [],
        "hop_complexity": {
            "pivot_candidates": 1,
            "distinct_subnets": 1,
            "actionable_foothold_class": "none",
            "multi_hop_likely": False,
        },
    }), encoding="utf-8")

    chat_called = []

    class _ZeroFootholdRunner(IntrusionPhase, AgentRunner):
        def __init__(self):
            self.run_dir = tmp_path
            self.decision_policy = "hybrid"
            self.hybrid_routing = True
            self.execution_profile = EXECUTION_PROFILES["full"]
            self.context = {"target_subnet": "192.168.100.0/24"}
            self.dry_run = False
            self._stop_event = None
            self.provider = SimpleNamespace(model="test-model", chat_with_tools=lambda **kw: chat_called.append(kw))

        def _resolve_tools(self, config):
            return []

    runner = _ZeroFootholdRunner()
    cfg = AgentConfig(
        name="intrusion",
        phase=5,
        prompt_template="intrusion",
        deliverable_file="05_intrusion.json",
        tools=[],
        validator="json_intrusion",
    )
    status = runner._run_agent(cfg)
    assert status == "completed"
    assert chat_called == []
    saved = json.loads((tmp_path / "05_intrusion.json").read_text(encoding="utf-8"))
    assert saved["summary"]["devices_compromised"] == 0
