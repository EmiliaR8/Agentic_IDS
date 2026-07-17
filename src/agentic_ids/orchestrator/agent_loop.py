import logging

from .decision import AgentDecision, VerdictParseError, parse_verdict
from .llm_client import LLMClient
from .system_prompt import STAGE1_SYSTEM_PROMPT
from .tools import Tool

logger = logging.getLogger(__name__)

DEFAULT_MAX_TOOL_ITERATIONS = 5


class AgentLoopError(RuntimeError):
    pass


def run_episode(
    client: LLMClient,
    tools: list[Tool],
    task_description: str,
    system_prompt: str = STAGE1_SYSTEM_PROMPT,
    max_tool_iterations: int = DEFAULT_MAX_TOOL_ITERATIONS,
) -> AgentDecision:
    """Run one LLM-orchestrated triage episode over a single capture.

    Loops: send the conversation so far -> if the model calls tools, execute
    them and feed results back -> repeat, until it returns a final verdict
    (no tool calls) or `max_tool_iterations` is exceeded.
    """
    tool_by_name = {t.name: t for t in tools}
    messages: list[dict] = [{"role": "user", "content": task_description}]
    tool_call_count = 0

    for _ in range(max_tool_iterations + 1):
        response = client.send(system_prompt, messages, tools)
        messages.append({"role": "assistant", "content": response.text, "tool_calls": response.tool_calls})

        if not response.tool_calls:
            try:
                verdict = parse_verdict(response.text)
            except VerdictParseError as e:
                raise AgentLoopError(str(e)) from e
            return AgentDecision(
                verdict=verdict["verdict"],
                confidence=float(verdict.get("confidence", 0.0)),
                signature_ids=list(verdict.get("signature_ids", [])),
                rationale=verdict.get("rationale", ""),
                tool_call_count=tool_call_count,
                transcript=messages,
            )

        for tc in response.tool_calls:
            tool = tool_by_name.get(tc.name)
            if tool is None:
                result = {"error": f"unknown tool: {tc.name}"}
            else:
                tool_call_count += 1
                logger.info("tool call: %s(%s)", tc.name, tc.arguments)
                result = tool.execute(tc.arguments)
            messages.append({"role": "tool_result", "tool_call_id": tc.id, "name": tc.name, "content": result})

    raise AgentLoopError(f"exceeded max_tool_iterations={max_tool_iterations} without a final verdict")
