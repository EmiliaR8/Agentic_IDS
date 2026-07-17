from dataclasses import dataclass


@dataclass(frozen=True)
class Alert:
    """One signature match, normalized from a Suricata eve.json alert event."""

    timestamp: str
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    protocol: str
    signature_id: int
    signature: str
    category: str
    severity: int
    action: str
    app_proto: str | None = None

    @property
    def flow_key(self) -> tuple[str, str, int, int]:
        return (self.src_ip, self.dest_ip, self.src_port, self.dest_port)
