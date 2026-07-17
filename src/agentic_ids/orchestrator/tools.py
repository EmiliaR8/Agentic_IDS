"""Tool definitions available to the LLM orchestrator.

Stage 1: signature-based detection only. Each tool is bound to a specific
episode's pcap via closure (`build_*_tool(pcap_path, ...)`), so the LLM
never has to supply a file path itself -- one less thing it can get wrong
or that a crafted input could redirect.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..tools.alert import Alert
from ..tools.suricata_tool import DEFAULT_RULES_DIR, run_suricata


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    execute: Callable[[dict], dict]


def _alert_to_dict(a: Alert) -> dict:
    return {
        "timestamp": a.timestamp,
        "src_ip": a.src_ip,
        "src_port": a.src_port,
        "dest_ip": a.dest_ip,
        "dest_port": a.dest_port,
        "protocol": a.protocol,
        "signature_id": a.signature_id,
        "signature": a.signature,
        "category": a.category,
        "severity": a.severity,
        "app_proto": a.app_proto,
    }


def build_signature_scan_tool(
    pcap_path: str | Path,
    rules_path: str | Path = DEFAULT_RULES_DIR,
) -> Tool:
    def execute(_args: dict) -> dict:
        alerts = run_suricata(pcap_path, rules_path=rules_path)
        return {"alert_count": len(alerts), "alerts": [_alert_to_dict(a) for a in alerts]}

    return Tool(
        name="signature_scan",
        description=(
            "Run deterministic signature-based detection (Suricata, using the ET Open "
            "ruleset) against this task's network capture. Cheap, fast, and precise for "
            "known attack patterns -- prefer this over guessing, and use it before reaching "
            "any conclusion. Takes no arguments; always scans the capture for this task. "
            "Returns how many signatures triggered and, for each, its severity, category, "
            "message, and the specific flow (source/destination IP and port) it matched. "
            "An empty result means no known signature matched -- it does not by itself mean "
            "the traffic is benign, only that nothing in the current ruleset recognized it."
        ),
        input_schema={"type": "object", "properties": {}},
        execute=execute,
    )
