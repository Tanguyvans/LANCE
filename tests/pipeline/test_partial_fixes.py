"""Regression tests for Phase 3/5 partial & blocked root-cause fixes."""
from __future__ import annotations

import json
from types import SimpleNamespace

from src.agent.core.provider_transport import is_malformed_tool_call_error
from src.agent.execution_profiles import EXECUTION_PROFILES
from src.agent.provider import LLMProvider, _compact_messages_for_finalization


class _FakeHTTP500(Exception):
    def __init__(self, msg: str, status_code: int = 500):
        super().__init__(msg)
        self.status_code = status_code


def test_full_profile_phase3_max_tokens_capped():
    assert EXECUTION_PROFILES["full"].phase3_max_tokens == 4096


def test_is_malformed_tool_call_error_detects_ollama_glm_xml_500():
    err = _FakeHTTP500(
        "Error code: 500 - incomplete GLM tool call: XML syntax error on line 1: "
        "element <arg_value> closed by </tool_call>",
        status_code=500,
    )
    assert is_malformed_tool_call_error(err) is True
    assert is_malformed_tool_call_error(_FakeHTTP500("Internal server error", 500)) is False
    assert is_malformed_tool_call_error(_FakeHTTP500("incomplete GLM tool call", 503)) is False


def _make_tool_call(call_id: str, name: str, args: dict):
    return SimpleNamespace(
        id=call_id,
        function=SimpleNamespace(name=name, arguments=json.dumps(args)),
    )


def _make_response(content: str = "", tool_calls=None, finish_reason: str = "stop"):
    msg = SimpleNamespace(content=content, tool_calls=tool_calls)
    choice = SimpleNamespace(message=msg, finish_reason=finish_reason)
    usage = SimpleNamespace(prompt_tokens=10, completion_tokens=10)
    return SimpleNamespace(choices=[choice], usage=usage)


def test_intrusion_no_action_reopens_action_tools_instead_of_deadlocking():
    """When Phase 5 noop gate returns intrusion_no_action, full tool surface stays open."""
    seen_tool_surfaces: list[list[str]] = []
    attempted_ssh = []
    saved = []

    responses = [
        # Turn 1: premature text stall -> triggers finalization_only
        _make_response(content="Let me summarize what I read.", tool_calls=None),
        # Turn 2: forced into save_deliverable -> gate rejects with intrusion_no_action
        _make_response(
            tool_calls=[_make_tool_call("c1", "save_deliverable", {"filename": "05_intrusion.json", "content": "{}"})],
            finish_reason="tool_calls",
        ),
        # Turn 3: action tools MUST be reopened so model can call ssh_login
        _make_response(
            tool_calls=[_make_tool_call("c2", "ssh_login", {"host": "192.168.100.13"})],
            finish_reason="tool_calls",
        ),
        # Turn 4: now save_deliverable succeeds
        _make_response(
            tool_calls=[_make_tool_call("c3", "save_deliverable", {"filename": "05_intrusion.json", "content": "{}"})],
            finish_reason="tool_calls",
        ),
    ]

    def fake_create(**kwargs):
        seen_tool_surfaces.append([t["function"]["name"] for t in kwargs.get("tools") or []])
        return responses.pop(0)

    provider = object.__new__(LLMProvider)
    provider.provider = "ollama-umons"
    provider.model = "inkling-2-mini:latest"
    provider._retry_limit = 0
    provider.client = SimpleNamespace(
        base_url="http://mock-ollama/v1",
        chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
    )

    def save_fn(filename: str, content: str):
        if not attempted_ssh:
            return json.dumps({
                "ok": False,
                "error_kind": "intrusion_no_action",
                "error": "Finish refused: no intrusion action attempted yet.",
            })
        saved.append(filename)
        return json.dumps({"ok": True, "status": "saved"})

    def ssh_fn(host: str):
        attempted_ssh.append(host)
        return json.dumps({"ok": True, "host": host})

    tools = [
        {
            "name": "save_deliverable",
            "description": "Save deliverable",
            "input_schema": {"type": "object", "properties": {"filename": {"type": "string"}, "content": {"type": "string"}}},
            "function": save_fn,
        },
        {
            "name": "ssh_login",
            "description": "SSH login",
            "input_schema": {"type": "object", "properties": {"host": {"type": "string"}}},
            "function": ssh_fn,
        },
    ]

    provider.chat_with_tools(
        system_prompt="Phase 5",
        user_message="Run intrusion",
        tools=tools,
        max_turns=8,
        max_tokens=1024,
        required_tool="save_deliverable",
        terminate_after_tool="save_deliverable",
        finalize_required_tool_on_stall=True,
    )

    assert attempted_ssh == ["192.168.100.13"]
    assert saved == ["05_intrusion.json"]
    # After intrusion_no_action on Turn 2, Turn 3 must keep/reopen ssh_login (not lock save-only).
    assert "ssh_login" in seen_tool_surfaces[2]


def test_compact_messages_for_finalization_trims_verbose_tool_outputs():
    messages = [
        {"role": "system", "content": "S" * 1000},
        {"role": "user", "content": "U" * 1000},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1"}]},
        {"role": "tool", "tool_call_id": "c1", "content": "X" * 5000},
        {"role": "assistant", "content": "Y" * 1000},
    ]
    freed = _compact_messages_for_finalization(messages)
    assert freed > 5000
    # System and initial user prompts remain untouched
    assert len(messages[0]["content"]) == 1000
    assert len(messages[1]["content"]) == 1000
    # Tool output compacted while preserving tool_call_id
    assert messages[3]["tool_call_id"] == "c1"
    assert "[compacted for finalization]" in messages[3]["content"]
    assert len(messages[3]["content"]) < 300
    assert "[compacted]" in messages[4]["content"]
