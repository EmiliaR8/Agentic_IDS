"""Single-packet feature vectorization, reproducing the packet-to-vector transform
described in Deep PackGen (Hore et al., "Deep PackGen: A Deep Reinforcement Learning
Framework for Adversarial Network Packet Generation", arXiv:2305.11039, Section 3.1):
strip the fields that identify *who* is talking (Ethernet addressing, IP addresses,
TCP ports) and keep the fields that describe *how* -- the remaining IP header bytes,
the remaining TCP header bytes (including options), and the TCP payload -- as a
fixed-length, zero-padded, [0, 1]-normalized byte vector.

We don't reuse the paper's own reported dimensionality (1,525) verbatim: that number
depends on exactly which header fields their pipeline keeps, and we can't confirm that
byte-offset table from this environment (arxiv.org is not reachable through this
sandbox's network egress policy). Instead FIXED_VECTOR_LENGTH is *derived* from the
same header math the paper describes -- see below -- so it's self-consistent with our
own field selection regardless of whether it matches their exact number.

Scope: IPv4 + TCP only. CICIDS2017's attacks (Patator, DoS/DDoS, Heartbleed, PortScan,
Bot) are all TCP-based, and the field-removal rules above are only well-defined for a
TCP header (which has ports; ICMP/UDP don't have the same fields). Packets that aren't
IPv4/TCP are rejected via UnsupportedPacket and skipped upstream by the caller -- this
applies uniformly to both benign and malicious extraction (see build_packet_dataset.py).
"""

from __future__ import annotations

import dpkt

ETHERNET_HEADER_LEN = 14  # untagged Ethernet II; CICIDS2017's capture doesn't use VLAN tagging
IP_ADDR_BYTES = 8  # IPv4 header bytes 12:20 -- 4 (source) + 4 (destination)
TCP_PORT_BYTES = 4  # TCP header bytes 0:4 -- 2 (source) + 2 (destination)

# Standard, non-jumbo Ethernet MTU bounds the IP datagram size for this capture (a LAN
# testbed, not a jumbo-frame network) -- i.e. the largest (IP header + TCP header +
# payload) a captured packet can be. FIXED_VECTOR_LENGTH is that bound minus the 12
# identity bytes we strip below, so every packet's stripped-byte vector fits without
# truncation in the ordinary case.
ETHERNET_MTU = 1500
FIXED_VECTOR_LENGTH = ETHERNET_MTU - IP_ADDR_BYTES - TCP_PORT_BYTES  # 1488


class UnsupportedPacket(Exception):
    """Raised for packets outside this vectorizer's scope: non-Ethernet-framed,
    non-IPv4, non-TCP, or malformed/truncated headers."""


def strip_ethernet(frame: bytes) -> bytes:
    """Discard the Ethernet header, returning the raw IP datagram bytes."""
    if len(frame) <= ETHERNET_HEADER_LEN:
        raise UnsupportedPacket(f"frame too short to contain an Ethernet header ({len(frame)} bytes)")
    return frame[ETHERNET_HEADER_LEN:]


def vectorize_ip_tcp_packet(ip_bytes: bytes) -> list[float]:
    """Turn a raw IPv4 datagram (post-Ethernet-header, i.e. IP header onward) into the
    fixed-length, [0, 1]-normalized feature vector.

    Steps: keep the IP header minus its source/destination address bytes, keep the TCP
    header (including options) minus its source/destination port bytes, keep the TCP
    payload unchanged, concatenate, zero-pad or truncate to FIXED_VECTOR_LENGTH, then
    divide every byte by 255.
    """
    try:
        ip = dpkt.ip.IP(ip_bytes)
    except Exception as exc:
        raise UnsupportedPacket(f"unparseable IP header: {exc}") from exc

    if ip.v != 4:
        raise UnsupportedPacket(f"non-IPv4 packet (version={ip.v})")
    if ip.p != dpkt.ip.IP_PROTO_TCP:
        raise UnsupportedPacket(f"non-TCP packet (ip proto={ip.p})")

    ip_header_len = ip.hl * 4
    if ip_header_len < 20 or ip_header_len > len(ip_bytes):
        raise UnsupportedPacket(f"implausible IP header length {ip_header_len}")
    ip_header = ip_bytes[:ip_header_len]
    ip_stripped = ip_header[:12] + ip_header[20:]  # drop bytes 12:20 (source + dest IP)

    tcp_bytes = ip_bytes[ip_header_len:]
    try:
        tcp = dpkt.tcp.TCP(tcp_bytes)
    except Exception as exc:
        raise UnsupportedPacket(f"unparseable TCP header: {exc}") from exc

    tcp_header_len = tcp.off * 4
    if tcp_header_len < 20 or tcp_header_len > len(tcp_bytes):
        raise UnsupportedPacket(f"implausible TCP header length {tcp_header_len}")
    tcp_header = tcp_bytes[:tcp_header_len]
    tcp_payload = tcp_bytes[tcp_header_len:]
    tcp_stripped = tcp_header[4:]  # drop bytes 0:4 (source + dest port)

    feature_bytes = ip_stripped + tcp_stripped + tcp_payload
    if len(feature_bytes) >= FIXED_VECTOR_LENGTH:
        feature_bytes = feature_bytes[:FIXED_VECTOR_LENGTH]
    else:
        feature_bytes = feature_bytes + b"\x00" * (FIXED_VECTOR_LENGTH - len(feature_bytes))

    return [b / 255.0 for b in feature_bytes]


def vectorize_frame(frame: bytes) -> list[float]:
    """Convenience wrapper: Ethernet frame bytes -> fixed-length normalized vector."""
    return vectorize_ip_tcp_packet(strip_ethernet(frame))
