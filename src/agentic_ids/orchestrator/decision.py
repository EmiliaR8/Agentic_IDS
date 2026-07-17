import json
import re
from dataclasses import dataclass


@dataclass
class AgentDecision:
    verdict: str  # "malicious" | "benign"
    confidence: float
    signature_ids: list[int]
    rationale: str
    tool_call_count: int
    transcript: list[dict]


class VerdictParseError(ValueError):
    pass


_JSON_LINE_RE = re.compile(r"^\s*(\{.*\})\s*$", re.MULTILINE)


def parse_verdict(text: str) -> dict:
    """Extract the final {"verdict": ...} JSON object the system prompt asks for."""
    matches = _JSON_LINE_RE.findall(text)
    for candidate in reversed(matches):
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if "verdict" in obj:
            return obj
    raise VerdictParseError(f"no valid verdict JSON found in model output: {text!r}")
