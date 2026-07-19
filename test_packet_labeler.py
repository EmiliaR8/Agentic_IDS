from datetime import datetime, timedelta, timezone

from agentic_ids.features.attack_windows import AttackWindow
from agentic_ids.features.packet_labeler import label_packet

START = datetime(2017, 7, 4, 12, 20, tzinfo=timezone.utc)
END = datetime(2017, 7, 4, 13, 20, tzinfo=timezone.utc)

WINDOW = AttackWindow(
    day="Tuesday",
    attack_family="FTP-Patator",
    attacker_ips=frozenset({"205.174.165.73"}),
    victim_ips=frozenset({"192.168.10.50"}),
    start_utc=START,
    end_utc=END,
)


def test_forward_direction_in_window_is_malicious():
    result = label_packet(START + timedelta(minutes=5), "205.174.165.73", "192.168.10.50", 51000, 21, 6, [WINDOW])
    assert result.label == "malicious"
    assert result.attack_family == "FTP-Patator"
    assert result.is_attacker_forward is True


def test_reverse_direction_in_window_is_malicious_but_not_forward():
    result = label_packet(START + timedelta(minutes=5), "192.168.10.50", "205.174.165.73", 21, 51000, 6, [WINDOW])
    assert result.label == "malicious"
    assert result.is_attacker_forward is False


def test_outside_time_window_is_benign():
    result = label_packet(END + timedelta(hours=1), "205.174.165.73", "192.168.10.50", 51000, 21, 6, [WINDOW])
    assert result.label == "benign"
    assert result.attack_family is None


def test_unrelated_ips_in_window_are_benign():
    result = label_packet(START + timedelta(minutes=5), "10.0.0.1", "10.0.0.2", 1234, 80, 6, [WINDOW])
    assert result.label == "benign"


def test_non_tcp_protocol_is_benign_even_if_ips_and_time_match():
    result = label_packet(START + timedelta(minutes=5), "205.174.165.73", "192.168.10.50", 51000, 21, 17, [WINDOW])
    assert result.label == "benign"


def test_boundary_timestamps_are_inclusive():
    assert label_packet(START, "205.174.165.73", "192.168.10.50", 1, 2, 6, [WINDOW]).label == "malicious"
    assert label_packet(END, "205.174.165.73", "192.168.10.50", 1, 2, 6, [WINDOW]).label == "malicious"
