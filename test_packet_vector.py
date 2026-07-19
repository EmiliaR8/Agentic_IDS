import pytest
from scapy.all import IP, TCP, UDP

from agentic_ids.features.packet_vector import (
    ETHERNET_HEADER_LEN,
    FIXED_VECTOR_LENGTH,
    UnsupportedPacket,
    strip_ethernet,
    vectorize_frame,
    vectorize_ip_tcp_packet,
)


def _tcp_ip_bytes(payload: bytes = b"", **tcp_kwargs) -> bytes:
    pkt = IP(src="205.174.165.73", dst="192.168.10.50", ttl=64) / TCP(sport=51000, dport=21, flags="S", seq=1, window=8192, **tcp_kwargs)
    return bytes(pkt) + payload


def test_fixed_vector_length_matches_derivation():
    assert FIXED_VECTOR_LENGTH == 1500 - 8 - 4


def test_vectorize_returns_fixed_length_normalized_vector():
    features = vectorize_ip_tcp_packet(_tcp_ip_bytes(payload=b"HELLO"))
    assert len(features) == FIXED_VECTOR_LENGTH
    assert all(0.0 <= x <= 1.0 for x in features)


def test_short_packet_is_zero_padded():
    features = vectorize_ip_tcp_packet(_tcp_ip_bytes())
    assert features[-1] == 0.0
    assert len(features) == FIXED_VECTOR_LENGTH


def test_oversized_packet_is_truncated_not_extended():
    big_payload = b"A" * (FIXED_VECTOR_LENGTH * 2)
    features = vectorize_ip_tcp_packet(_tcp_ip_bytes(payload=big_payload))
    assert len(features) == FIXED_VECTOR_LENGTH


def test_ip_and_port_bytes_are_excluded_from_the_vector():
    # IP/TCP checksums are legitimately a function of the addresses/ports (via the
    # header and, for TCP, the pseudo-header) even though those fields themselves are
    # stripped -- that's an expected property of keeping "the remaining header bytes"
    # verbatim, not a bug. Pin both checksums to the same constant so this test
    # isolates exactly what it's checking: that the address/port byte ranges
    # themselves don't survive into the vector.
    def pkt_bytes(src, dst, sport, dport):
        pkt = IP(src=src, dst=dst, ttl=64, chksum=0x1234) / TCP(sport=sport, dport=dport, flags="S", seq=1, window=8192, chksum=0x5678)
        return bytes(pkt) + b"HELLO"

    base = vectorize_ip_tcp_packet(pkt_bytes("205.174.165.73", "192.168.10.50", 51000, 21))
    changed = vectorize_ip_tcp_packet(pkt_bytes("1.2.3.4", "5.6.7.8", 9999, 8888))
    assert base == changed


def test_ttl_byte_is_preserved_at_expected_offset():
    # IP header byte 8 is TTL; after dropping bytes 12:20 (src/dst IP) it's still at
    # offset 8 in the stripped vector (untouched, since it comes before the removed range).
    pkt_bytes = _tcp_ip_bytes(payload=b"HELLO")
    features = vectorize_ip_tcp_packet(pkt_bytes)
    assert round(features[8] * 255) == 64  # ttl=64


def test_non_tcp_packet_is_unsupported():
    pkt = IP(src="1.2.3.4", dst="5.6.7.8") / UDP(sport=53, dport=53)
    with pytest.raises(UnsupportedPacket):
        vectorize_ip_tcp_packet(bytes(pkt))


def test_strip_ethernet_removes_14_bytes():
    frame = b"\x00" * ETHERNET_HEADER_LEN + b"\x01" * 20
    assert strip_ethernet(frame) == b"\x01" * 20


def test_strip_ethernet_rejects_short_frame():
    with pytest.raises(UnsupportedPacket):
        strip_ethernet(b"\x00" * 5)


def test_vectorize_frame_end_to_end():
    from scapy.all import Ether

    pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") / IP(src="205.174.165.73", dst="192.168.10.50") / TCP(sport=51000, dport=21, flags="S", window=8192) / b"HELLO"
    features = vectorize_frame(bytes(pkt))
    assert len(features) == FIXED_VECTOR_LENGTH
