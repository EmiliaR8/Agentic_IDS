"""A backend-agnostic LLM client interface, so the orchestrator itself
never depends on whether it's talking to a local Qwen/Llama endpoint or
the Claude API -- only the client implementation changes at swap time.

Internal message format (provider-independent):
  {"role": "user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": list[ToolCall]}
  {"role": "tool_result", "tool_call_id": str, "name": str, "content": dict}
Each client translates this list to/from its own wire format on every call.
"""

import json
from dataclasses import dataclass, field
from typing import Protocol

from .tools import Tool


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"


class LLMClient(Protocol):
    def send(self, system: str, messages: list[dict], tools: list[Tool]) -> LLMResponse: ...


# --- Anthropic (Claude API) backend -----------------------------------------


def _to_anthropic_messages(messages: list[dict]) -> list[dict]:
    out = []
    for msg in messages:
        role = msg["role"]
        if role == "user":
            out.append({"role": "user", "content": msg["content"]})
        elif role == "assistant":
            content = []
            if msg.get("content"):
                content.append({"type": "text", "text": msg["content"]})
            for tc in msg.get("tool_calls", []):
                content.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments})
            out.append({"role": "assistant", "content": content})
        elif role == "tool_result":
            out.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": msg["tool_call_id"],
                            "content": json.dumps(msg["content"]),
                        }
                    ],
                }
            )
        else:
            raise ValueError(f"unknown message role: {role!r}")
    return out


class AnthropicClient:
    def __init__(self, model: str = "claude-sonnet-5", api_key: str | None = None, max_tokens: int = 1536):
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model
        self._max_tokens = max_tokens

    def send(self, system: str, messages: list[dict], tools: list[Tool]) -> LLMResponse:
        api_tools = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in tools
        ]
        response = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=system,
            messages=_to_anthropic_messages(messages),
            tools=api_tools,
        )
        text_parts = []
        tool_calls = []
        for block in response.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(ToolCall(id=block.id, name=block.name, arguments=block.input))
        return LLMResponse(text="\n".join(text_parts), tool_calls=tool_calls, stop_reason=response.stop_reason)


# --- OpenAI-compatible backend (Ollama-served local Qwen/Llama) ------------


def _to_openai_messages(messages: list[dict]) -> list[dict]:
    out = []
    for msg in messages:
        role = msg["role"]
        if role == "user":
            out.append({"role": "user", "content": msg["content"]})
        elif role == "assistant":
            entry = {"role": "assistant", "content": msg.get("content") or None}
            if msg.get("tool_calls"):
                entry["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
                    }
                    for tc in msg["tool_calls"]
                ]
            out.append(entry)
        elif role == "tool_result":
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": msg["tool_call_id"],
                    "content": json.dumps(msg["content"]),
                }
            )
        else:
            raise ValueError(f"unknown message role: {role!r}")
    return out


class OpenAICompatibleClient:
    """For any OpenAI-chat-completions-compatible local endpoint (e.g. Ollama)."""

    def __init__(self, model: str, base_url: str = "http://localhost:11434/v1", api_key: str = "unused"):
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key

    def send(self, system: str, messages: list[dict], tools: list[Tool]) -> LLMResponse:
        import requests

        api_tools = [
            {
                "type": "function",
                "function": {"name": t.name, "description": t.description, "parameters": t.input_schema},
            }
            for t in tools
        ]
        payload = {
            "model": self._model,
            "messages": [{"role": "system", "content": system}] + _to_openai_messages(messages),
            "tools": api_tools,
        }
        resp = requests.post(
            f"{self._base_url}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {self._api_key}"},
            timeout=120,
        )
        resp.raise_for_status()
        message = resp.json()["choices"][0]["message"]
        tool_calls = [
            ToolCall(id=tc["id"], name=tc["function"]["name"], arguments=json.loads(tc["function"]["arguments"]))
            for tc in message.get("tool_calls") or []
        ]
        stop_reason = "tool_use" if tool_calls else "end_turn"
        return LLMResponse(text=message.get("content") or "", tool_calls=tool_calls, stop_reason=stop_reason)
