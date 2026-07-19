#!/usr/bin/env python3
"""Build the packet-level, class-balanced CICIDS2017 dataset for Tuesday, Wednesday,
and Friday, per Deep PackGen's (arXiv:2305.11039, Section 3.1) packet vectorization
methodology -- single packets, not flows. This is a separate pipeline from
`build_training_batch.py` (which builds CICFlowMeter-style flow features labeled from
the official CSVs); this one builds raw-byte packet vectors labeled from the published
attacker-IP/victim-IP/time-window table instead.

Run this wherever you have the raw pcaps on disk (see scripts/acquire_tuesday_data.sh
for why that can't be this sandbox). Deliberate simplifications, documented here since
getting them wrong changes what's in the dataset:

  * Forward-only for attacks, unfiltered for benign. A packet in an attack window is
    only kept if it's the attacker -> victim direction; the victim's response packets
    in that same flow are dropped entirely (not counted as benign -- they're not).
    The rationale (an adversary only controls packets they send) is specific to
    attack traffic and doesn't apply to benign traffic, so benign packets are kept in
    both directions. The paper doesn't specify a benign-side convention at all; this
    is our choice, not theirs.
  * Feature construction is IPv4/TCP only (see packet_vector.py's docstring) -- every
    CICIDS2017 attack in these three days is TCP-based, and the field-removal rules
    only make sense for a TCP header. Non-TCP packets are skipped uniformly for both
    benign and malicious traffic.
  * Labeling uses the attack table in agentic_ids.features.attack_windows, printed and
    interactively confirmed before any pcap is touched (see that module's docstring
    for why: it can't be verified against the live site from this sandbox).
  * Balancing is per day, independently: keep every forward-direction malicious packet
    found that day, then reservoir-sample round(n * --balance-ratio) benign packets
    from that same day's benign traffic. Each day is read from its pcap in two passes
    (first to count n, second to extract + sample) and written out before the next
    day is touched, so memory stays bounded regardless of pcap size.

Example:
    python scripts/build_packet_dataset.py \\
        --tuesday-pcap data/raw/Tuesday-WorkingHours.pcap \\
        --wednesday-pcap data/raw/Wednesday-WorkingHours.pcap \\
        --friday-pcap data/raw/Friday-WorkingHours.pcap \\
        --out-dir data/processed
"""

import argparse
import json
import logging
import random
import socket
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import dpkt

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agentic_ids.features.attack_windows import (  # noqa: E402
    REFERENCE_ATTACK_WINDOWS,
    AttackWindow,
    confirm_attack_table,
    fetch_attack_table,
)
from agentic_ids.features.packet_labeler import TCP_PROTOCOL, label_packet  # noqa: E402
from agentic_ids.features.packet_vector import UnsupportedPacket, strip_ethernet, vectorize_ip_tcp_packet  # noqa: E402

logger = logging.getLogger("build_packet_dataset")

DAYS = ("Tuesday", "Wednesday", "Friday")


@dataclass(frozen=True)
class _RawPacket:
    ts_utc: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ip_bytes: bytes


def _ip_to_str(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def _iter_tcp_ip_packets(pcap_path: Path) -> Iterator[_RawPacket]:
    """Stream a pcap and yield every IPv4/TCP packet; everything else (other
    protocols, malformed frames) is silently skipped, with a summary logged at the
    end of the pass."""
    n_total = 0
    n_kept = 0
    with open(pcap_path, "rb") as f:
        reader = dpkt.pcap.Reader(f)
        for ts, buf in reader:
            n_total += 1
            try:
                ip_bytes = strip_ethernet(buf)
                ip = dpkt.ip.IP(ip_bytes)
                if ip.v != 4 or ip.p != dpkt.ip.IP_PROTO_TCP:
                    raise UnsupportedPacket("not ipv4/tcp")
                tcp = dpkt.tcp.TCP(ip_bytes[ip.hl * 4 :])
            except Exception:
                continue
            n_kept += 1
            yield _RawPacket(
                ts_utc=datetime.fromtimestamp(ts, tz=timezone.utc),
                src_ip=_ip_to_str(ip.src),
                dst_ip=_ip_to_str(ip.dst),
                src_port=tcp.sport,
                dst_port=tcp.dport,
                ip_bytes=ip_bytes,
            )
    logger.info("%s: %d/%d packets were IPv4/TCP (%d skipped)", pcap_path, n_kept, n_total, n_total - n_kept)


def _record(pkt: _RawPacket, label: str, attack_family: str | None, features: list[float]) -> dict:
    return {
        "timestamp": pkt.ts_utc.isoformat(),
        "features": [round(x, 6) for x in features],
        "label": label,
        "attack_family": attack_family,
    }


def _count_forward_malicious(pcap_path: Path, windows: list[AttackWindow]) -> int:
    n = 0
    for pkt in _iter_tcp_ip_packets(pcap_path):
        result = label_packet(pkt.ts_utc, pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, TCP_PROTOCOL, windows)
        if result.label == "malicious" and result.is_attacker_forward:
            n += 1
    return n


def _extract_day(pcap_path: Path, windows: list[AttackWindow], balance_ratio: float, rng: random.Random) -> list[dict]:
    n_malicious = _count_forward_malicious(pcap_path, windows)
    target_benign = round(n_malicious * balance_ratio)
    logger.info(
        "%s: %d forward-direction malicious packets found; targeting %d benign samples (ratio %.2f)",
        pcap_path,
        n_malicious,
        target_benign,
        balance_ratio,
    )

    malicious_records: list[dict] = []
    benign_reservoir: list[dict] = []
    n_benign_seen = 0

    for pkt in _iter_tcp_ip_packets(pcap_path):
        result = label_packet(pkt.ts_utc, pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, TCP_PROTOCOL, windows)

        if result.label == "malicious":
            if not result.is_attacker_forward:
                continue  # victim's response packet in an attack flow -- excluded, not benign
            try:
                features = vectorize_ip_tcp_packet(pkt.ip_bytes)
            except UnsupportedPacket:
                continue
            malicious_records.append(_record(pkt, "malicious", result.attack_family, features))
            continue

        # benign: reservoir-sample so we never need to hold more than target_benign
        # samples (or the malicious count that drives it) in memory at once.
        if target_benign <= 0:
            continue
        n_benign_seen += 1
        if len(benign_reservoir) < target_benign:
            try:
                features = vectorize_ip_tcp_packet(pkt.ip_bytes)
            except UnsupportedPacket:
                continue
            benign_reservoir.append(_record(pkt, "benign", None, features))
        else:
            j = rng.randrange(n_benign_seen)
            if j < target_benign:
                try:
                    features = vectorize_ip_tcp_packet(pkt.ip_bytes)
                except UnsupportedPacket:
                    continue
                benign_reservoir[j] = _record(pkt, "benign", None, features)

    logger.info(
        "%s: kept %d malicious + %d benign (of %d target) samples",
        pcap_path,
        len(malicious_records),
        len(benign_reservoir),
        target_benign,
    )
    records = malicious_records + benign_reservoir
    rng.shuffle(records)  # avoid an all-malicious-then-all-benign ordering in the output file
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tuesday-pcap", required=True, type=Path)
    parser.add_argument("--wednesday-pcap", required=True, type=Path)
    parser.add_argument("--friday-pcap", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument(
        "--attack-table",
        choices=["reference", "fetch"],
        default="reference",
        help="'reference' (default, recommended) uses the hardcoded table in "
        "attack_windows.py. 'fetch' attempts a live scrape of unb.ca first and "
        "falls back to 'reference' on any failure -- see attack_windows.py's "
        "docstring for why that path is unverified from a network-restricted "
        "environment.",
    )
    parser.add_argument("--balance-ratio", type=float, default=1.5, help="benign samples kept = round(n_malicious * ratio), per day")
    parser.add_argument("--seed", type=int, default=0, help="reservoir-sampling / shuffle seed, for reproducibility")
    parser.add_argument("-y", "--yes", action="store_true", help="skip the interactive attack-table confirmation prompt")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    windows = fetch_attack_table() if args.attack_table == "fetch" else list(REFERENCE_ATTACK_WINDOWS)
    confirm_attack_table(windows, assume_yes=args.yes)

    rng = random.Random(args.seed)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    day_pcaps = {"Tuesday": args.tuesday_pcap, "Wednesday": args.wednesday_pcap, "Friday": args.friday_pcap}

    for day in DAYS:
        pcap_path = day_pcaps[day]
        day_windows = [w for w in windows if w.day == day]
        logger.info("=== %s: %s (%d attack windows) ===", day, pcap_path, len(day_windows))

        records = _extract_day(pcap_path, day_windows, args.balance_ratio, rng)

        out_path = args.out_dir / f"{day.lower()}_packets.json"
        with open(out_path, "w") as f:
            json.dump(records, f)

        n_malicious = sum(1 for r in records if r["label"] == "malicious")
        logger.info("Wrote %d records (%d malicious, %d benign) to %s", len(records), n_malicious, len(records) - n_malicious, out_path)


if __name__ == "__main__":
    main()
