from agentic_ids.orchestrator.llm_client import LLMResponse


class FakeLLMClient:
    """Returns a pre-scripted sequence of LLMResponses, one per `send` call."""

    def __init__(self, responses: list[LLMResponse]):
        self._responses = list(responses)
        self.calls: list[dict] = []

    def send(self, system, messages, tools):
        self.calls.append({"system": system, "messages": [dict(m) for m in messages], "tools": tools})
        if not self._responses:
            raise AssertionError("FakeLLMClient ran out of scripted responses")
        return self._responses.pop(0)
