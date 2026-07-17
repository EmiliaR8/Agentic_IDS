from agentic_ids.orchestrator.llm_client import ToolCall, _to_anthropic_messages, _to_openai_messages


def _sample_messages():
    return [
        {"role": "user", "content": "Analyze this capture."},
        {
            "role": "assistant",
            "content": "Let me scan it first.",
            "tool_calls": [ToolCall(id="call_1", name="signature_scan", arguments={})],
        },
        {
            "role": "tool_result",
            "tool_call_id": "call_1",
            "name": "signature_scan",
            "content": {"alert_count": 1, "alerts": [{"signature_id": 1000001}]},
        },
    ]


def test_to_anthropic_messages_shape():
    out = _to_anthropic_messages(_sample_messages())
    assert out[0] == {"role": "user", "content": "Analyze this capture."}

    assistant_msg = out[1]
    assert assistant_msg["role"] == "assistant"
    types = [block["type"] for block in assistant_msg["content"]]
    assert types == ["text", "tool_use"]
    assert assistant_msg["content"][1]["id"] == "call_1"
    assert assistant_msg["content"][1]["name"] == "signature_scan"

    tool_result_msg = out[2]
    assert tool_result_msg["role"] == "user"
    assert tool_result_msg["content"][0]["type"] == "tool_result"
    assert tool_result_msg["content"][0]["tool_use_id"] == "call_1"


def test_to_openai_messages_shape():
    out = _to_openai_messages(_sample_messages())
    assert out[0] == {"role": "user", "content": "Analyze this capture."}

    assistant_msg = out[1]
    assert assistant_msg["role"] == "assistant"
    assert assistant_msg["tool_calls"][0]["id"] == "call_1"
    assert assistant_msg["tool_calls"][0]["function"]["name"] == "signature_scan"

    tool_result_msg = out[2]
    assert tool_result_msg["role"] == "tool"
    assert tool_result_msg["tool_call_id"] == "call_1"


def test_to_anthropic_messages_assistant_with_no_text_omits_empty_text_block():
    messages = [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [ToolCall(id="call_2", name="signature_scan", arguments={})],
        }
    ]
    out = _to_anthropic_messages(messages)
    types = [block["type"] for block in out[0]["content"]]
    assert types == ["tool_use"]
