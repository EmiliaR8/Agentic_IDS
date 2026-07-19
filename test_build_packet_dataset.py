import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))

from build_packet_dataset import _extract_day  # noqa: E402
from agentic_ids.features.attack_windows import AttackWindow  # noqa: E402

ATTACKER = "205.174.165.73"
VICTIM = "192.168.10.50"
OTHER_A, OTHER_B = "10.0.0.1", "10.0.0.2"

WINDOW_START = datetime(2017, 7, 4, 12, 0, tzinfo=timezone.utc)
WINDOW_END = datetime(2017, 7, 4, 13, 0, tzinfo=timezone.utc)
WINDOWS = [
    AttackWindow(
        day="Tuesday",
        attack_family="FTP-Patator",
        attacker_ips=frozenset({ATTACKER}),
        victim_ips=frozenset({VICTIM}),
        start_utc=WINDOW_START,
        end_utc=WINDOW_END,
    )
]


def _frame(src, dst, sport, dport, ts, flags="S"):
    pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") / IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=dport, flags=flags, window=8192) / b"payload"
    pkt.time = ts
    return pkt


def _build_pcap(tmp_path, n_forward_malicious, n_reverse_malicious, n_benign):
    pkts = []
    mid = (WINDOW_START + timedelta(minutes=10)).timestamp()
    for i in range(n_forward_malicious):
        pkts.append(_frame(ATTACKER, VICTIM, 51000 + i, 21, mid + i))
    for i in range(n_reverse_malicious):
        pkts.append(_frame(VICTIM, ATTACKER, 21, 51000 + i, mid + i))
    benign_ts = (WINDOW_END + timedelta(hours=2)).timestamp()
    for i in range(n_benign):
        pkts.append(_frame(OTHER_A, OTHER_B, 40000 + i, 443, benign_ts + i))

    path = tmp_path / "synthetic.pcap"
    wrpcap(str(path), pkts)
    return path


def test_extract_day_keeps_only_forward_malicious_and_balances_benign(tmp_path):
    pcap_path = _build_pcap(tmp_path, n_forward_malicious=4, n_reverse_malicious=3, n_benign=50)

    records = _extract_day(pcap_path, WINDOWS, balance_ratio=1.5, rng=random.Random(0))

    malicious = [r for r in records if r["label"] == "malicious"]
    benign = [r for r in records if r["label"] == "benign"]

    assert len(malicious) == 4
    assert all(r["attack_family"] == "FTP-Patator" for r in malicious)
    assert len(benign) == round(4 * 1.5)
    assert all(r["attack_family"] is None for r in benign)


def test_extract_day_is_deterministic_given_seed(tmp_path):
    pcap_path = _build_pcap(tmp_path, n_forward_malicious=2, n_reverse_malicious=0, n_benign=30)

    records_a = _extract_day(pcap_path, WINDOWS, balance_ratio=1.5, rng=random.Random(42))
    records_b = _extract_day(pcap_path, WINDOWS, balance_ratio=1.5, rng=random.Random(42))

    assert records_a == records_b


def test_extract_day_with_no_malicious_yields_no_benign(tmp_path):
    pcap_path = _build_pcap(tmp_path, n_forward_malicious=0, n_reverse_malicious=0, n_benign=20)

    records = _extract_day(pcap_path, WINDOWS, balance_ratio=1.5, rng=random.Random(0))

    assert records == []
