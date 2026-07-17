from agentic_ids.orchestrator.decision import AgentDecision
from agentic_ids.orchestrator.metrics import MetricsTracker


def _decision(verdict, tool_call_count=1):
    return AgentDecision(
        verdict=verdict,
        confidence=0.8,
        signature_ids=[],
        rationale="test",
        tool_call_count=tool_call_count,
        transcript=[],
    )


def test_confusion_counts_and_summary():
    tracker = MetricsTracker()
    tracker.record(_decision("malicious"), ground_truth_malicious=True, pcap_id="a")  # TP
    tracker.record(_decision("benign"), ground_truth_malicious=False, pcap_id="b")  # TN
    tracker.record(_decision("malicious"), ground_truth_malicious=False, pcap_id="c")  # FP
    tracker.record(_decision("benign"), ground_truth_malicious=True, pcap_id="d")  # FN

    counts = tracker.confusion_counts()
    assert counts == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}

    summary = tracker.summary()
    assert summary["total"] == 4
    assert summary["accuracy"] == 0.5
    assert summary["precision"] == 0.5
    assert summary["recall"] == 0.5
    assert summary["avg_tool_calls"] == 1.0


def test_summary_handles_empty_tracker():
    tracker = MetricsTracker()
    summary = tracker.summary()
    assert summary["total"] == 0
    assert summary["accuracy"] == 0.0


def test_recent_returns_last_n_records():
    tracker = MetricsTracker()
    for i in range(5):
        tracker.record(_decision("benign"), ground_truth_malicious=False, pcap_id=str(i))
    recent = tracker.recent(2)
    assert [r["pcap_id"] for r in recent] == ["3", "4"]
