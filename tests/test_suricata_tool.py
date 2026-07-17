import shutil

import pytest
from scapy.all import IP, TCP, wrpcap

from agentic_ids.tools.suricata_tool import run_suricata

pytestmark = pytest.mark.skipif(shutil.which("suricata") is None, reason="suricata binary not installed")


@pytest.fixture
def http_pcap(tmp_path):
    p1 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S", seq=0, window=8192)
    p1.time = 1_700_000_000.0
    p2 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1234, flags="SA", seq=0, ack=1, window=4096)
    p2.time = 1_700_000_000.01
    p3 = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=1234, dport=80, flags="PA", seq=1, ack=1, window=8192)
        / b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    p3.time = 1_700_000_000.02
    path = tmp_path / "http.pcap"
    wrpcap(str(path), [p1, p2, p3])
    return path


@pytest.fixture
def test_rules_path():
    from pathlib import Path

    return Path(__file__).parent / "fixtures" / "test_signature.rules"


def test_run_suricata_matches_expected_signature(http_pcap, test_rules_path):
    alerts = run_suricata(http_pcap, rules_path=test_rules_path)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.signature_id == 1000001
    assert alert.src_ip == "10.0.0.1"
    assert alert.dest_ip == "10.0.0.2"
    assert alert.dest_port == 80
    assert alert.app_proto == "http"


def test_run_suricata_no_match_on_unrelated_traffic(tmp_path, test_rules_path):
    p1 = IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=9999, dport=22, flags="S")
    p1.time = 1_700_000_000.0
    path = tmp_path / "ssh.pcap"
    wrpcap(str(path), [p1])

    alerts = run_suricata(path, rules_path=test_rules_path)
    assert alerts == []
