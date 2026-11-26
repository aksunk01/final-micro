"""Plain data records shared by every component. No payload bytes are ever stored."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any

SEVERITIES = ("informational", "low", "medium", "high")

# Detector output is never proof of an attack; it is either context or a behaviour worth reviewing.
CLASSIFICATION_INFORMATIONAL = "informational"
CLASSIFICATION_SUSPICIOUS = "suspicious"


@dataclass(slots=True)
class PacketMeta:
    """Metadata extracted from one captured frame."""

    timestamp: float
    length: int
    protocol: str
    ip_version: int | None = None
    src_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    icmp_type: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PacketMeta":
        """Build from untrusted dict input (helper pipe, tests); raises ValueError when invalid."""
        if not isinstance(data, dict):
            raise ValueError("packet metadata must be an object")
        known = {f.name for f in fields(cls)}
        values = {k: v for k, v in data.items() if k in known}
        try:
            meta = cls(**values)
            meta.timestamp = float(meta.timestamp)
            meta.length = int(meta.length)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid packet metadata: {exc}") from exc
        if meta.length < 0 or not isinstance(meta.protocol, str):
            raise ValueError("invalid packet metadata: bad length or protocol")
        return meta

    @property
    def is_tcp_probe(self) -> bool:
        """TCP segment without ACK: an initial SYN or a NULL/FIN/XMAS probe."""
        return self.protocol == "TCP" and self.tcp_flags is not None and "A" not in self.tcp_flags

    @property
    def is_syn(self) -> bool:
        return self.is_tcp_probe and "S" in (self.tcp_flags or "")


@dataclass(slots=True)
class DetectionEvent:
    timestamp: float
    detection_type: str
    severity: str
    src_ip: str | None
    dst_ip: str | None
    description: str
    packet_count: int
    classification: str = CLASSIFICATION_SUSPICIOUS
    metadata: dict[str, Any] = field(default_factory=dict)
    mode: str = "live"
    id: int | None = None
