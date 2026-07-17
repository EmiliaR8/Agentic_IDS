#!/usr/bin/env python3
"""Run the stage-1 (signature-tools-only) LLM orchestrator over a batch of pcaps.

Requires:
  - suricata installed (`apt-get install suricata`)
  - ET Open rules fetched locally (scripts/acquire_et_open_rules.sh), or pass
    --rules-path pointing at your own ruleset for a smoke test
  - an LLM backend: --backend anthropic (needs ANTHROPIC_API_KEY) or
    --backend openai (an Ollama-compatible endpoint serving e.g. qwen2.5)

Input is a manifest CSV with columns: pcap_path,label
`label` is compared case-insensitively against "benign" to derive the
malicious/benign ground truth -- any non-BENIGN CICIDS2017 label (or a
custom "malicious"/"benign") works.

Example:
    python scripts/run_stage1_orchestrator.py \\
        --manifest data/processed/stage1_manifest.csv \\
        --backend anthropic --model claude-sonnet-5 \\
        --rules-path config/rules \\
        --reflect-every 10 \\
        --out data/processed/stage1_results.json
"""

import argparse
import csv
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agentic_ids.orchestrator.agent_loop import AgentLoopError, run_episode  # noqa: E402
from agentic_ids.orchestrator.llm_client import AnthropicClient, OpenAICompatibleClient  # noqa: E402
from agentic_ids.orchestrator.metrics import MetricsTracker  # noqa: E402
from agentic_ids.orchestrator.reflection import apply_reflection, build_reflection_note  # noqa: E402
from agentic_ids.orchestrator.system_prompt import STAGE1_SYSTEM_PROMPT  # noqa: E402
from agentic_ids.orchestrator.tools import build_signature_scan_tool  # noqa: E402
from agentic_ids.tools.suricata_tool import DEFAULT_RULES_DIR  # noqa: E402

log = logging.getLogger("run_stage1_orchestrator")


def load_manifest(path: Path) -> list[dict]:
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["ground_truth_malicious"] = r["label"].strip().upper() != "BENIGN"
    return rows


def build_client(args):
    if args.backend == "anthropic":
        return AnthropicClient(model=args.model)
    return OpenAICompatibleClient(model=args.model, base_url=args.base_url)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path, help="CSV with columns: pcap_path,label")
    parser.add_argument("--backend", choices=["anthropic", "openai"], default="anthropic")
    parser.add_argument("--model", default="claude-sonnet-5")
    parser.add_argument("--base-url", default="http://localhost:11434/v1", help="only used for --backend openai")
    parser.add_argument("--rules-path", type=Path, default=DEFAULT_RULES_DIR)
    parser.add_argument("--reflect-every", type=int, default=0, help="0 disables the reflection feedback loop")
    parser.add_argument("--max-tool-iterations", type=int, default=5)
    parser.add_argument("--out", type=Path, default=None, help="write per-episode results + summary as JSON")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    manifest = load_manifest(args.manifest)
    log.info("Loaded %d episodes from %s", len(manifest), args.manifest)

    client = build_client(args)
    tracker = MetricsTracker()
    system_prompt = STAGE1_SYSTEM_PROMPT
    results = []

    for i, row in enumerate(manifest):
        pcap_path = row["pcap_path"]
        tools = [build_signature_scan_tool(pcap_path, rules_path=args.rules_path)]
        task_description = (
            f"Analyze the network capture for this task (id={pcap_path}) and determine "
            "whether it represents malicious or benign activity."
        )

        try:
            decision = run_episode(
                client,
                tools,
                task_description,
                system_prompt=system_prompt,
                max_tool_iterations=args.max_tool_iterations,
            )
        except AgentLoopError as e:
            log.error("episode %d (%s) failed: %s", i, pcap_path, e)
            continue

        tracker.record(decision, ground_truth_malicious=row["ground_truth_malicious"], pcap_id=pcap_path)
        results.append(
            {
                "pcap_path": pcap_path,
                "label": row["label"],
                "verdict": decision.verdict,
                "confidence": decision.confidence,
                "signature_ids": decision.signature_ids,
                "rationale": decision.rationale,
                "tool_call_count": decision.tool_call_count,
            }
        )
        log.info(
            "[%d/%d] %s -> verdict=%s (actual=%s) tool_calls=%d",
            i + 1,
            len(manifest),
            pcap_path,
            decision.verdict,
            row["label"],
            decision.tool_call_count,
        )

        if args.reflect_every and (i + 1) % args.reflect_every == 0:
            note = build_reflection_note(tracker.summary(), tracker.recent(args.reflect_every))
            system_prompt = apply_reflection(STAGE1_SYSTEM_PROMPT, note)
            log.info("Applied reflection note after %d episodes:\n%s", i + 1, note)

    summary = tracker.summary()
    log.info("Final summary: %s", json.dumps(summary, indent=2))

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("w") as f:
            json.dump({"summary": summary, "episodes": results}, f, indent=2)
        log.info("Wrote results to %s", args.out)


if __name__ == "__main__":
    main()
