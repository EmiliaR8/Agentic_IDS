from dataclasses import dataclass


@dataclass(frozen=True)
class PacketRecord:
    """Fields pulled out of a single L3/L4 packet, direction-agnostic."""

    timestamp: float  # seconds, epoch
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # IANA protocol number, e.g. 6=TCP, 17=UDP
    length: int  # total packet length on the wire
    header_length: int  # IP header + transport header bytes
    window: int  # TCP window size, 0 for non-TCP
    flags: frozenset[str]  # subset of {FIN,SYN,RST,PSH,ACK,URG,ECE,CWR}

    @property
    def flow_key_forward(self) -> tuple[str, str, int, int, int]:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)

    @property
    def flow_key_canonical(self) -> tuple[str, str, int, int, int]:
        """Undirected key: same value regardless of which side sent the packet."""
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        lo, hi = (a, b) if a <= b else (b, a)
        return (lo[0], hi[0], lo[1], hi[1], self.protocol)
