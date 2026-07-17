import csv
import importlib.util
import json
import sys
from pathlib import Path

from scapy.all import IP, TCP, wrpcap

from agentic_ids.orchestrator.llm_client import LLMResponse

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "run_stage1_orchestrator.py"


def _load_script_module(monkeypatch, scripted_responses):
    """Import the driver script fresh, with AnthropicClient replaced by a
    factory whose single instance (the script builds one client for the
    whole batch) serves `scripted_responses` in order across all episodes."""

    class _FakeClientFactory:
        def __init__(self, model=None):
            self._responses = list(scripted_responses)

        def send(self, system, messages, tools):
            return self._responses.pop(0)

    monkeypatch.setattr("agentic_ids.orchestrator.llm_client.AnthropicClient", _FakeClientFactory)

    spec = importlib.util.spec_from_file_location("run_stage1_orchestrator", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["run_stage1_orchestrator"] = module
    spec.loader.exec_module(module)
    return module


def _write_manifest(tmp_path, pcap_paths_and_labels):
    manifest_path = tmp_path / "manifest.csv"
    with manifest_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["pcap_path", "label"])
        writer.writeheader()
        for pcap_path, label in pcap_paths_and_labels:
            writer.writerow({"pcap_path": str(pcap_path), "label": label})
    return manifest_path


def _tiny_pcap(tmp_path, name):
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S")
    pkt.time = 1_700_000_000.0
    path = tmp_path / name
    wrpcap(str(path), [pkt])
    return path


def test_driver_runs_episodes_and_writes_summary(tmp_path, monkeypatch):
    pcap_a = _tiny_pcap(tmp_path, "a.pcap")
    pcap_b = _tiny_pcap(tmp_path, "b.pcap")
    manifest_path = _write_manifest(tmp_path, [(pcap_a, "BENIGN"), (pcap_b, "FTP-Patator")])

    scripted_responses = [
        LLMResponse(text='{"verdict": "benign", "confidence": 0.6, "signature_ids": [], "rationale": "clean"}'),
        LLMResponse(
            text='{"verdict": "malicious", "confidence": 0.9, "signature_ids": [], "rationale": "brute force"}'
        ),
    ]
    module = _load_script_module(monkeypatch, scripted_responses)

    out_path = tmp_path / "results.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_stage1_orchestrator.py",
            "--manifest",
            str(manifest_path),
            "--backend",
            "anthropic",
            "--rules-path",
            str(Path(__file__).parent / "fixtures" / "test_signature.rules"),
            "--out",
            str(out_path),
        ],
    )
    module.main()

    with out_path.open() as f:
        output = json.load(f)

    assert output["summary"]["total"] == 2
    assert output["summary"]["tp"] == 1  # b.pcap: predicted malicious, actual malicious
    assert output["summary"]["tn"] == 1  # a.pcap: predicted benign, actual benign
    assert len(output["episodes"]) == 2
