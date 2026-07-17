import statistics
from datetime import datetime, timezone

from .packet_record import PacketRecord


def _mean(xs: list[float]) -> float:
    return statistics.fmean(xs) if xs else 0.0


def _std(xs: list[float]) -> float:
    return statistics.pstdev(xs) if len(xs) > 1 else 0.0


def _iat(timestamps: list[float]) -> list[float]:
    """Inter-arrival times in seconds between consecutive timestamps."""
    return [b - a for a, b in zip(timestamps, timestamps[1:])]


class Flow:
    """Accumulates packets for one bidirectional flow instance.

    The first packet observed for a 5-tuple defines the "forward" direction,
    matching CICFlowMeter's convention. A flow instance is closed either by
    a TCP FIN/RST or by the extractor detecting an idle gap past the
    configured activity timeout -- at which point a *new* Flow instance is
    started for any further packets sharing the same 5-tuple.
    """

    def __init__(self, first_packet: PacketRecord):
        self.forward_key = first_packet.flow_key_forward
        self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol = self.forward_key
        self.fwd_packets: list[PacketRecord] = []
        self.bwd_packets: list[PacketRecord] = []
        self.start_time = first_packet.timestamp
        self.end_time = first_packet.timestamp
        self.closed = False
        self.add(first_packet)

    def add(self, pkt: PacketRecord) -> None:
        if pkt.flow_key_forward == self.forward_key:
            self.fwd_packets.append(pkt)
        else:
            self.bwd_packets.append(pkt)
        self.end_time = max(self.end_time, pkt.timestamp)

    def should_close_on(self, pkt: PacketRecord) -> bool:
        return bool(pkt.flags & {"FIN", "RST"})

    @property
    def flow_id(self) -> str:
        return f"{self.src_ip}-{self.dst_ip}-{self.src_port}-{self.dst_port}-{self.protocol}"

    def to_record(self) -> dict:
        all_packets = sorted(self.fwd_packets + self.bwd_packets, key=lambda p: p.timestamp)
        all_ts = [p.timestamp for p in all_packets]
        fwd_ts = [p.timestamp for p in self.fwd_packets]
        bwd_ts = [p.timestamp for p in self.bwd_packets]
        all_lengths = [p.length for p in all_packets]
        fwd_lengths = [p.length for p in self.fwd_packets]
        bwd_lengths = [p.length for p in self.bwd_packets]

        duration = max(self.end_time - self.start_time, 0.0)
        duration_us = duration * 1_000_000

        flow_iat = _iat(all_ts)
        fwd_iat = _iat(fwd_ts)
        bwd_iat = _iat(bwd_ts)

        flag_counts = {f: 0 for f in ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")}
        fwd_psh = bwd_psh = fwd_urg = bwd_urg = 0
        for p in self.fwd_packets:
            for f in p.flags:
                flag_counts[f] += 1
            if "PSH" in p.flags:
                fwd_psh += 1
            if "URG" in p.flags:
                fwd_urg += 1
        for p in self.bwd_packets:
            for f in p.flags:
                flag_counts[f] += 1
            if "PSH" in p.flags:
                bwd_psh += 1
            if "URG" in p.flags:
                bwd_urg += 1

        total_bytes = sum(all_lengths)
        record = {
            "Flow ID": self.flow_id,
            "Source IP": self.src_ip,
            "Source Port": self.src_port,
            "Destination IP": self.dst_ip,
            "Destination Port": self.dst_port,
            "Protocol": self.protocol,
            "Timestamp": datetime.fromtimestamp(self.start_time, tz=timezone.utc).isoformat(),
            "Flow Duration": duration_us,
            "Total Fwd Packets": len(self.fwd_packets),
            "Total Backward Packets": len(self.bwd_packets),
            "Total Length of Fwd Packets": sum(fwd_lengths),
            "Total Length of Bwd Packets": sum(bwd_lengths),
            "Fwd Packet Length Max": max(fwd_lengths, default=0),
            "Fwd Packet Length Min": min(fwd_lengths, default=0),
            "Fwd Packet Length Mean": _mean(fwd_lengths),
            "Fwd Packet Length Std": _std(fwd_lengths),
            "Bwd Packet Length Max": max(bwd_lengths, default=0),
            "Bwd Packet Length Min": min(bwd_lengths, default=0),
            "Bwd Packet Length Mean": _mean(bwd_lengths),
            "Bwd Packet Length Std": _std(bwd_lengths),
            "Flow Bytes/s": total_bytes / duration if duration > 0 else 0.0,
            "Flow Packets/s": len(all_packets) / duration if duration > 0 else 0.0,
            "Flow IAT Mean": _mean(flow_iat) * 1_000_000,
            "Flow IAT Std": _std(flow_iat) * 1_000_000,
            "Flow IAT Max": (max(flow_iat) if flow_iat else 0.0) * 1_000_000,
            "Flow IAT Min": (min(flow_iat) if flow_iat else 0.0) * 1_000_000,
            "Fwd IAT Total": sum(fwd_iat) * 1_000_000,
            "Fwd IAT Mean": _mean(fwd_iat) * 1_000_000,
            "Fwd IAT Std": _std(fwd_iat) * 1_000_000,
            "Fwd IAT Max": (max(fwd_iat) if fwd_iat else 0.0) * 1_000_000,
            "Fwd IAT Min": (min(fwd_iat) if fwd_iat else 0.0) * 1_000_000,
            "Bwd IAT Total": sum(bwd_iat) * 1_000_000,
            "Bwd IAT Mean": _mean(bwd_iat) * 1_000_000,
            "Bwd IAT Std": _std(bwd_iat) * 1_000_000,
            "Bwd IAT Max": (max(bwd_iat) if bwd_iat else 0.0) * 1_000_000,
            "Bwd IAT Min": (min(bwd_iat) if bwd_iat else 0.0) * 1_000_000,
            "Fwd PSH Flags": fwd_psh,
            "Bwd PSH Flags": bwd_psh,
            "Fwd URG Flags": fwd_urg,
            "Bwd URG Flags": bwd_urg,
            "Fwd Header Length": sum(p.header_length for p in self.fwd_packets),
            "Bwd Header Length": sum(p.header_length for p in self.bwd_packets),
            "Fwd Packets/s": len(self.fwd_packets) / duration if duration > 0 else 0.0,
            "Bwd Packets/s": len(self.bwd_packets) / duration if duration > 0 else 0.0,
            "Min Packet Length": min(all_lengths, default=0),
            "Max Packet Length": max(all_lengths, default=0),
            "Packet Length Mean": _mean(all_lengths),
            "Packet Length Std": _std(all_lengths),
            "Packet Length Variance": _std(all_lengths) ** 2,
            "FIN Flag Count": flag_counts["FIN"],
            "SYN Flag Count": flag_counts["SYN"],
            "RST Flag Count": flag_counts["RST"],
            "PSH Flag Count": flag_counts["PSH"],
            "ACK Flag Count": flag_counts["ACK"],
            "URG Flag Count": flag_counts["URG"],
            "CWE Flag Count": flag_counts["CWR"],
            "ECE Flag Count": flag_counts["ECE"],
            "Down/Up Ratio": (len(self.bwd_packets) / len(self.fwd_packets)) if self.fwd_packets else 0.0,
            "Average Packet Size": _mean(all_lengths),
            "Avg Fwd Segment Size": _mean(fwd_lengths),
            "Avg Bwd Segment Size": _mean(bwd_lengths),
            "Init_Win_bytes_forward": self.fwd_packets[0].window if self.fwd_packets else 0,
            "Init_Win_bytes_backward": self.bwd_packets[0].window if self.bwd_packets else 0,
            "Subflow Fwd Packets": len(self.fwd_packets),
            "Subflow Fwd Bytes": sum(fwd_lengths),
            "Subflow Bwd Packets": len(self.bwd_packets),
            "Subflow Bwd Bytes": sum(bwd_lengths),
        }
        return record
