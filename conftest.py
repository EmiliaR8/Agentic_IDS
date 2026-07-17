import pytest
from scapy.all import IP, TCP, UDP, wrpcap

T0 = 1_700_000_000.0


@pytest.fixture
def synthetic_pcap(tmp_path):
    """A tiny pcap with one TCP flow (SYN..FIN) and one UDP flow."""
    pkts = []

    p1 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S", seq=0, window=8192)
    p1.time = T0
    p2 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1234, flags="SA", seq=0, ack=1, window=4096)
    p2.time = T0 + 0.01
    p3 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="A", seq=1, ack=1, window=8192)
    p3.time = T0 + 0.02
    p4 = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=1234, dport=80, flags="PA", seq=1, ack=1, window=8192)
        / b"GET / HTTP/1.1\r\n"
    )
    p4.time = T0 + 0.03
    p5 = (
        IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=80, dport=1234, flags="PA", seq=1, ack=17, window=4096)
        / b"HTTP/1.1 200 OK\r\n"
    )
    p5.time = T0 + 0.05
    p6 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="FA", seq=17, ack=18, window=8192)
    p6.time = T0 + 0.06
    pkts += [p1, p2, p3, p4, p5, p6]

    u1 = IP(src="10.0.0.3", dst="10.0.0.4") / UDP(sport=5000, dport=53)
    u1.time = T0 + 1.0
    u2 = IP(src="10.0.0.4", dst="10.0.0.3") / UDP(sport=53, dport=5000)
    u2.time = T0 + 1.02
    pkts += [u1, u2]

    path = tmp_path / "synthetic.pcap"
    wrpcap(str(path), pkts)
    return path
