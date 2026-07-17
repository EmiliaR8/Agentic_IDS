import pytest

from agentic_ids.orchestrator.decision import VerdictParseError, parse_verdict


def test_parse_verdict_clean_json_line():
    text = '{"verdict": "malicious", "confidence": 0.9, "signature_ids": [1000001], "rationale": "FTP brute force"}'
    verdict = parse_verdict(text)
    assert verdict["verdict"] == "malicious"
    assert verdict["confidence"] == 0.9
    assert verdict["signature_ids"] == [1000001]


def test_parse_verdict_with_surrounding_reasoning_text():
    text = (
        "I ran the signature scan and found one match for FTP brute forcing.\n"
        "Based on that, my final answer is:\n"
        '{"verdict": "malicious", "confidence": 0.8, "signature_ids": [1000001], "rationale": "matched ET rule"}\n'
    )
    verdict = parse_verdict(text)
    assert verdict["verdict"] == "malicious"


def test_parse_verdict_picks_last_json_object_if_multiple():
    text = (
        '{"verdict": "benign", "confidence": 0.2, "signature_ids": [], "rationale": "draft, ignore"}\n'
        "Actually let me reconsider given the scan results.\n"
        '{"verdict": "malicious", "confidence": 0.95, "signature_ids": [42], "rationale": "final"}\n'
    )
    verdict = parse_verdict(text)
    assert verdict["verdict"] == "malicious"
    assert verdict["rationale"] == "final"


def test_parse_verdict_raises_when_no_json_present():
    with pytest.raises(VerdictParseError):
        parse_verdict("I am not sure, let me think about this some more.")


def test_parse_verdict_raises_when_json_has_no_verdict_key():
    with pytest.raises(VerdictParseError):
        parse_verdict('{"confidence": 0.5}')
