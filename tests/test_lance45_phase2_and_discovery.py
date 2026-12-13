"""Unit tests for LANCE 4.5: Phase 2 multi-VLAN resilience, 32k context compaction,
and generic JSON-advertised HTTP endpoint discovery.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from src.agent.phases.recon.subagents import merge_recon_progress
from src.agent.provider import _compact_messages_for_finalization
from src.agent.scanner import _discovered_json_endpoints
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance45_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == PIPELINE_VERSION
    assert EVIDENCE_CONTRACT_VERSION == PIPELINE_VERSION


def test_nmap_discovery_has_bounded_timeout_flags():
    cfg = yaml.safe_load(
        Path("src/agent/tools/definitions/nmap_discovery.yaml").read_text(encoding="utf-8")
    )
    args = cfg.get("args") or []
    assert "-sn" in args
    assert "--max-retries" in args
    assert "--host-timeout" in args


def test_merge_recon_progress_two_strike_isolated_vlan_and_multi_subnet():
    subnets = ["192.168.100.0/24", "192.168.133.0/24", "192.168.134.0/24"]
    base_entries = [
        {"phase": 2, "tool": "arp_scan", "args": {}, "result": json.dumps({"hosts": []})},
        {
            "phase": 2,
            "tool": "read_deliverable",
            "args": {"filename": "01_graph_analysis.md"},
            "result": json.dumps({"content": "# Phase 1"}),
        },
        {
            "phase": 2,
            "tool": "nmap_discovery",
            "args": {"target": "192.168.100.0/24"},
            "result": json.dumps({"stdout": "Host is up", "return_code": 0}),
        },
        # Only 1 failure on isolated VLANs (even with duplicate token & comma) -> still missing!
        {
            "phase": 2,
            "tool": "nmap_discovery",
            "args": {"target": "192.168.133.0/24,192.168.133.0/24 192.168.134.0/24"},
            "result": json.dumps({"stdout": "", "stderr": "Command timed out", "return_code": -1}),
        },
    ]
    prog1 = merge_recon_progress([], base_entries, subnets)
    assert prog1["ready_to_save"] is False
    missing_targets = {m["target"] for m in prog1["missing_requirements"] if m["requirement"] == "subnet_discovery"}
    assert missing_targets == {"192.168.133.0/24", "192.168.134.0/24"}

    # Second failure on each isolated VLAN -> two-strike satisfies subnet discovery!
    entries2 = base_entries + [
        {
            "phase": 2,
            "tool": "nmap_discovery",
            "args": {"target": "192.168.133.0/24"},
            "result": json.dumps({"stdout": "", "stderr": "Command timed out", "return_code": -1}),
        },
        {
            "phase": 2,
            "tool": "nmap_discovery",
            "args": {"target": "192.168.134.0/24"},
            "result": json.dumps({"stdout": "", "stderr": "Command timed out", "return_code": -1}),
        },
    ]
    prog2 = merge_recon_progress([], entries2, subnets)
    assert prog2["ready_to_save"] is True
    assert prog2["completed"]["subnet_discovery"] is True


def test_compact_messages_keep_recent_preserves_tail():
    long_tool_1 = "A" * 1000
    long_tool_2 = "B" * 1000
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "start"},
        {"role": "tool", "tool_call_id": "1", "content": long_tool_1},
        {"role": "assistant", "content": "C" * 800},
        {"role": "tool", "tool_call_id": "2", "content": long_tool_2},
        {"role": "user", "content": "continue"},
    ]
    saved = _compact_messages_for_finalization(messages, keep_recent=2)
    assert saved > 0
    assert "compacted" in messages[2]["content"]
    assert "compacted" in messages[3]["content"]
    # Last 2 messages must remain untouched
    assert messages[4]["content"] == long_tool_2
    assert messages[5]["content"] == "continue"

    # Full finalization compaction (keep_recent=0) also compacts index 4
    saved_more = _compact_messages_for_finalization(messages, keep_recent=0)
    assert saved_more > 0
    assert "compacted" in messages[4]["content"]


def test_discovered_json_endpoints_parses_standard_metadata_safely():
    docs_body = json.dumps({
        "service": "device-api",
        "endpoints": [
            "POST /login",
            "GET /files?path=sample",
            "/diagnostics",
            "/items/{id}",  # template -> skipped
            "http://10.99.99.99/evil",  # off-host -> skipped
        ],
        "paths": {
            "/jobs": {"post": {}},
            "/users/{uid}": {"get": {}},  # template key in OpenAPI dict -> skipped
        },
    })
    results = {
        "http": [
            {
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.11:8080/docs"},
                "result": json.dumps({
                    "stdout": f"HTTP/2 200\r\nContent-Type: application/json\r\n\r\n{docs_body}",
                    "return_code": 0,
                }),
            },
            {
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.11:8080/diagnostics"},
                "result": json.dumps({"stdout": "HTTP/1.0 405 Method Not Allowed\r\n\r\n{}", "return_code": 0}),
            },
            {
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.11:8080/missing"},
                "result": json.dumps({
                    "stdout": 'HTTP/1.0 404 Not Found\r\n\r\n{"endpoints": ["/should-not-follow"]}',
                    "return_code": 0,
                }),
            },
        ]
    }
    discovered = _discovered_json_endpoints(results, "192.168.100.11", limit=8)
    assert discovered == [
        "http://192.168.100.11:8080/files?path=sample",
        "http://192.168.100.11:8080/jobs",
        "http://192.168.100.11:8080/login",
    ]
