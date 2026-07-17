from agentic_ids.orchestrator.decision import AgentDecision
from agentic_ids.orchestrator.metrics import MetricsTracker
from agentic_ids.orchestrator.reflection import apply_reflection, build_reflection_note


def _decision(verdict):
    return AgentDecision(
        verdict=verdict, confidence=0.7, signature_ids=[], rationale="r", tool_call_count=1, transcript=[]
    )


def test_reflection_note_flags_high_false_negatives():
    tracker = MetricsTracker()
    tracker.record(_decision("benign"), ground_truth_malicious=True, pcap_id="a")
    tracker.record(_decision("benign"), ground_truth_malicious=True, pcap_id="b")
    tracker.record(_decision("malicious"), ground_truth_malicious=False, pcap_id="c")

    note = build_reflection_note(tracker.summary(), tracker.recent(5))
    assert "missing more malicious traffic" in note


def test_reflection_note_flags_high_false_positives():
    tracker = MetricsTracker()
    tracker.record(_decision("malicious"), ground_truth_malicious=False, pcap_id="a")
    tracker.record(_decision("malicious"), ground_truth_malicious=False, pcap_id="b")
    tracker.record(_decision("benign"), ground_truth_malicious=True, pcap_id="c")

    note = build_reflection_note(tracker.summary(), tracker.recent(5))
    assert "over-flagging benign traffic" in note


def test_apply_reflection_appends_note_to_prompt():
    base = "You are an analyst."
    result = apply_reflection(base, "some note")
    assert base in result
    assert "some note" in result


def test_apply_reflection_no_note_returns_prompt_unchanged():
    base = "You are an analyst."
    assert apply_reflection(base, None) == base
