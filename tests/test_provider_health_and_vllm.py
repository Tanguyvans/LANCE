"""Tests for live provider health probing (/api/models/health) and vllm-umons support."""

from __future__ import annotations

from unittest.mock import patch

from src.agent.provider import _OLLAMA_UMONS_API_TIMEOUT, _request_timeout_for, _resolve_provider_cfg
from src.api.routes import models as models_route


class _FakeResp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_vllm_umons_env_resolution_and_timeout(monkeypatch):
    monkeypatch.setenv("VLLM_UMONS_BASE_URL", "http://192.168.10.12:8000/v1")
    monkeypatch.setenv("VLLM_UMONS_DEFAULT_MODEL", "qwen3.5-27b")
    with patch("src.db.database.get_provider", return_value=None):
        cfg = _resolve_provider_cfg("vllm-umons")
    assert cfg is not None
    assert cfg["base_url"] == "http://192.168.10.12:8000/v1"
    assert cfg["api_key_env"] == "VLLM_UMONS_API_KEY"
    assert cfg["default_model"] == "qwen3.5-27b"
    assert _request_timeout_for("vllm-umons") == _OLLAMA_UMONS_API_TIMEOUT


def test_probe_provider_health_caches_and_handles_connection_reset():
    models_route._HEALTH_CACHE.clear()
    with patch("urllib.request.urlopen", side_effect=ConnectionResetError("Connection reset by peer")):
        res = models_route._probe_provider_health("http://192.168.10.12:11434/v1", force_refresh=True)
    assert res["reachable"] is False
    assert "ConnectionResetError" in str(res["error"])

    with patch("urllib.request.urlopen", return_value=_FakeResp()) as mock_open:
        cached = models_route._probe_provider_health("http://192.168.10.12:11434/v1")
        assert cached["reachable"] is False
        assert mock_open.call_count == 0

        refreshed = models_route._probe_provider_health("http://192.168.10.12:11434/v1", force_refresh=True)
        assert refreshed["reachable"] is True
        assert refreshed["error"] is None
        assert mock_open.call_count == 1
