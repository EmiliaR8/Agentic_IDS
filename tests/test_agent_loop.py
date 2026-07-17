import pytest

from agentic_ids.orchestrator.agent_loop import AgentLoopError, run_episode
from agentic_ids.orchestrator.llm_client import LLMResponse, ToolCall
from agentic_ids.orchestrator.tools import Tool
from tests.fakes import FakeLLMClient


@pytest.fixture
def signature_scan_tool():
    def execute(_args):
        return {"alert_count": 1, "alerts": [{"signature_id": 1000001, "signature": "TEST"}]}

    return Tool(
        name="signature_scan",
        description="test signature scanner",
        input_schema={"type": "object", "properties": {}},
        execute=execute,
    )


def test_run_episode_calls_tool_then_returns_verdict(signature_scan_tool):
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Scanning first.",
                tool_calls=[ToolCall(id="call_1", name="signature_scan", arguments={})],
                stop_reason="tool_use",
            ),
            LLMResponse(
                text='{"verdict": "malicious", "confidence": 0.9, "signature_ids": [1000001], "rationale": "matched"}',
                tool_calls=[],
                stop_reason="end_turn",
            ),
        ]
    )

    decision = run_episode(client, [signature_scan_tool], "Analyze this capture.")

    assert decision.verdict == "malicious"
    assert decision.confidence == 0.9
    assert decision.tool_call_count == 1
    assert len(client.calls) == 2
    # the tool result should have been fed back into the second call's messages
    second_call_messages = client.calls[1]["messages"]
    assert any(m["role"] == "tool_result" for m in second_call_messages)


def test_run_episode_no_tool_calls_needed(signature_scan_tool):
    client = FakeLLMClient(
        [
            LLMResponse(
                text='{"verdict": "benign", "confidence": 0.6, "signature_ids": [], "rationale": "nothing suspicious"}',
                tool_calls=[],
            )
        ]
    )

    decision = run_episode(client, [signature_scan_tool], "Analyze this capture.")
    assert decision.verdict == "benign"
    assert decision.tool_call_count == 0


def test_run_episode_unknown_tool_name_reports_error_and_continues(signature_scan_tool):
    client = FakeLLMClient(
        [
            LLMResponse(text="", tool_calls=[ToolCall(id="call_1", name="not_a_real_tool", arguments={})]),
            LLMResponse(
                text='{"verdict": "benign", "confidence": 0.5, "signature_ids": [], "rationale": "gave up on bad tool"}',
                tool_calls=[],
            ),
        ]
    )

    decision = run_episode(client, [signature_scan_tool], "Analyze this capture.")
    assert decision.verdict == "benign"
    # unknown tool calls aren't counted as real tool usage
    assert decision.tool_call_count == 0
    second_call_messages = client.calls[1]["messages"]
    tool_result = next(m for m in second_call_messages if m["role"] == "tool_result")
    assert "error" in tool_result["content"]


def test_run_episode_raises_when_max_iterations_exceeded(signature_scan_tool):
    endless_tool_calls = [
        LLMResponse(text="", tool_calls=[ToolCall(id=f"call_{i}", name="signature_scan", arguments={})])
        for i in range(10)
    ]
    client = FakeLLMClient(endless_tool_calls)

    with pytest.raises(AgentLoopError, match="max_tool_iterations"):
        run_episode(client, [signature_scan_tool], "Analyze this capture.", max_tool_iterations=3)


def test_run_episode_raises_on_unparseable_final_verdict(signature_scan_tool):
    client = FakeLLMClient([LLMResponse(text="I really don't know, sorry.", tool_calls=[])])

    with pytest.raises(AgentLoopError):
        run_episode(client, [signature_scan_tool], "Analyze this capture.")
