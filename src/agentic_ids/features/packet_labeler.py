"""Label a single packet against CICIDS2017's published attack windows.

Per the dataset's own documentation, ground truth is only granular to (attacker IP,
victim IP, time window) -- there's no published per-port attack table. Matching is
therefore by IP pair + timestamp, restricted to TCP (the only protocol
`packet_vector.py` builds features for; see its docstring for why).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .attack_windows import AttackWindow

TCP_PROTOCOL = 6


@dataclass(frozen=True)
class LabelResult:
    label: str  # "benign" | "malicious"
    attack_family: str | None
    # Only meaningful when label == "malicious": True if this packet is the
    # attacker -> victim direction, False if it's the victim's response.
    is_attacker_forward: bool


def label_packet(
    ts_utc: datetime,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    windows: list[AttackWindow],
) -> LabelResult:
    """src_port/dst_port are accepted for interface symmetry with the packet's other
    identifying fields but aren't used for matching -- CICIDS2017's published attack
    table doesn't disambiguate by port, only by IP pair and time window."""
    del src_port, dst_port
    if protocol == TCP_PROTOCOL:
        for window in windows:
            if not window.contains(ts_utc):
                continue
            forward = window.is_forward(src_ip, dst_ip)
            if forward is None:
                continue
            return LabelResult(label="malicious", attack_family=window.attack_family, is_attacker_forward=forward)
    return LabelResult(label="benign", attack_family=None, is_attacker_forward=False)
