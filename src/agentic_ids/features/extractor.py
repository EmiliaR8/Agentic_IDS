"""Deterministic raw-.pcap -> flow-feature-vector extraction.

This is the single feature-extraction code path shared by (a) the offline
training-batch script and (b) the LLM orchestrator's tool for live packets.
Keeping one implementation for both is what makes the "vectors the
classifier trains on" and "vectors the classifier sees at inference" the
same thing.
"""

from collections.abc import Iterator
from pathlib import Path

import pandas as pd
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

from .flow import Flow
from .packet_record import PacketRecord
from .schema import ALL_COLUMNS

DEFAULT_ACTIVITY_TIMEOUT = 120.0  # seconds; matches CICFlowMeter's default flow timeout

_TCP_FLAG_BITS = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}


def _packet_to_record(pkt) -> PacketRecord | None:
    if IP in pkt:
        ip_layer = pkt[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        header_length = ip_layer.ihl * 4
    elif IPv6 in pkt:
        ip_layer = pkt[IPv6]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        header_length = 40
    else:
        return None

    if TCP in pkt:
        transport = pkt[TCP]
        proto = 6
        src_port, dst_port = int(transport.sport), int(transport.dport)
        header_length += transport.dataofs * 4
        window = int(transport.window)
        flags = frozenset(_TCP_FLAG_BITS[c] for c in str(transport.flags) if c in _TCP_FLAG_BITS)
    elif UDP in pkt:
        transport = pkt[UDP]
        proto = 17
        src_port, dst_port = int(transport.sport), int(transport.dport)
        header_length += 8
        window = 0
        flags = frozenset()
    else:
        proto = int(ip_layer.proto)
        src_port, dst_port = 0, 0
        window = 0
        flags = frozenset()

    length = int(getattr(pkt, "wirelen", None) or len(bytes(pkt)))

    return PacketRecord(
        timestamp=float(pkt.time),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        length=length,
        header_length=header_length,
        window=window,
        flags=flags,
    )


def _iter_packet_records(pcap_path: Path) -> Iterator[PacketRecord]:
    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            record = _packet_to_record(pkt)
            if record is not None:
                yield record


def extract_flows(
    pcap_path: str | Path,
    activity_timeout: float = DEFAULT_ACTIVITY_TIMEOUT,
    max_packets: int | None = None,
) -> pd.DataFrame:
    """Parse a .pcap into one row per flow, columns = schema.ALL_COLUMNS.

    Flows are keyed by unordered 5-tuple; a flow instance closes (and a new
    one opens for the same tuple) on a TCP FIN/RST or after `activity_timeout`
    seconds of silence, matching CICFlowMeter's bidirectional-flow model.
    """
    pcap_path = Path(pcap_path)
    open_flows: dict[tuple, Flow] = {}
    closed_records: list[dict] = []

    for i, pkt in enumerate(_iter_packet_records(pcap_path)):
        if max_packets is not None and i >= max_packets:
            break

        key = pkt.flow_key_canonical
        flow = open_flows.get(key)

        if flow is not None and (pkt.timestamp - flow.end_time) > activity_timeout:
            closed_records.append(flow.to_record())
            flow = None

        if flow is None:
            flow = Flow(pkt)
            open_flows[key] = flow
        else:
            flow.add(pkt)

        if flow.should_close_on(pkt):
            closed_records.append(flow.to_record())
            del open_flows[key]

    closed_records.extend(f.to_record() for f in open_flows.values())

    if not closed_records:
        return pd.DataFrame(columns=ALL_COLUMNS)

    df = pd.DataFrame.from_records(closed_records, columns=ALL_COLUMNS)
    return df.sort_values("Timestamp").reset_index(drop=True)
