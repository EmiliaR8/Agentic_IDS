from datetime import datetime, timezone

from agentic_ids.features.attack_windows import REFERENCE_ATTACK_WINDOWS


def test_all_windows_are_well_formed():
    assert len(REFERENCE_ATTACK_WINDOWS) == 10
    for w in REFERENCE_ATTACK_WINDOWS:
        assert w.day in {"Tuesday", "Wednesday", "Friday"}
        assert w.start_utc.tzinfo is not None
        assert w.end_utc.tzinfo is not None
        assert w.start_utc < w.end_utc
        assert w.attacker_ips
        assert w.victim_ips
        assert w.attacker_ips.isdisjoint(w.victim_ips)


def test_ftp_patator_window_converts_atlantic_daylight_time_to_utc():
    # 2017-07-04 falls under Atlantic Daylight Time (UTC-3); published window is
    # 09:20-10:20 local, so UTC should be 12:20-13:20.
    ftp = next(w for w in REFERENCE_ATTACK_WINDOWS if w.attack_family == "FTP-Patator")
    assert ftp.start_utc == datetime(2017, 7, 4, 12, 20, tzinfo=timezone.utc)
    assert ftp.end_utc == datetime(2017, 7, 4, 13, 20, tzinfo=timezone.utc)


def test_ddos_attacker_and_victim_roles_are_reversed_vs_other_friday_windows():
    ddos = next(w for w in REFERENCE_ATTACK_WINDOWS if w.attack_family == "DDoS")
    portscan = next(w for w in REFERENCE_ATTACK_WINDOWS if w.attack_family == "PortScan")
    # Kali (205.174.165.73) is the attacker for PortScan but the *victim* for DDoS.
    assert "205.174.165.73" in portscan.attacker_ips
    assert "205.174.165.73" in ddos.victim_ips


def test_is_forward_matches_attacker_to_victim_direction():
    ftp = next(w for w in REFERENCE_ATTACK_WINDOWS if w.attack_family == "FTP-Patator")
    assert ftp.is_forward("205.174.165.73", "192.168.10.50") is True
    assert ftp.is_forward("192.168.10.50", "205.174.165.73") is False
    assert ftp.is_forward("10.0.0.1", "10.0.0.2") is None


def test_contains_is_inclusive_of_boundaries():
    ftp = next(w for w in REFERENCE_ATTACK_WINDOWS if w.attack_family == "FTP-Patator")
    assert ftp.contains(ftp.start_utc)
    assert ftp.contains(ftp.end_utc)
    assert not ftp.contains(ftp.start_utc.replace(year=2000))
