from dataclasses import dataclass, field

from .decision import AgentDecision


@dataclass
class MetricsTracker:
    """Accumulates per-decision outcomes and derives confusion-matrix metrics.

    `records` doubles as the action-history log the Reflexion-style feedback
    loop (see reflection.py) summarizes back to the LLM.
    """

    records: list[dict] = field(default_factory=list)

    def record(self, decision: AgentDecision, ground_truth_malicious: bool, pcap_id: str) -> None:
        predicted_malicious = decision.verdict == "malicious"
        self.records.append(
            {
                "pcap_id": pcap_id,
                "predicted_malicious": predicted_malicious,
                "actual_malicious": ground_truth_malicious,
                "confidence": decision.confidence,
                "tool_call_count": decision.tool_call_count,
                "signature_ids": decision.signature_ids,
                "rationale": decision.rationale,
            }
        )

    def confusion_counts(self) -> dict:
        tp = sum(1 for r in self.records if r["predicted_malicious"] and r["actual_malicious"])
        fp = sum(1 for r in self.records if r["predicted_malicious"] and not r["actual_malicious"])
        fn = sum(1 for r in self.records if not r["predicted_malicious"] and r["actual_malicious"])
        tn = sum(1 for r in self.records if not r["predicted_malicious"] and not r["actual_malicious"])
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}

    def summary(self) -> dict:
        c = self.confusion_counts()
        total = sum(c.values())
        accuracy = (c["tp"] + c["tn"]) / total if total else 0.0
        precision = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else 0.0
        recall = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        avg_tool_calls = sum(r["tool_call_count"] for r in self.records) / total if total else 0.0
        return {
            **c,
            "total": total,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "avg_tool_calls": avg_tool_calls,
        }

    def recent(self, n: int) -> list[dict]:
        return self.records[-n:]
