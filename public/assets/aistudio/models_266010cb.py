"""Strict metadata-only schema. No packet payloads or credentials are accepted."""
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Optional
from dataclasses import dataclass, asdict

PROTOCOLS = ("TCP", "UDP", "ICMP", "HTTP", "DNS", "TLS", "OTHER")
SOURCES = ("demo", "live")


def number(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label} must be an integer from {low} to {high}")
    return value


@dataclass(frozen=True)
class Packet:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    size: int
    timestamp: str
    source: str

    @classmethod
    def parse(cls, raw, source):
        if not isinstance(raw, dict) or source not in SOURCES:
            raise ValueError("Invalid event or source")
        allowed = {"src_ip", "dst_ip", "protocol", "src_port", "dst_port",
                   "size", "timestamp"}
        if not set(raw) <= allowed:
            raise ValueError("Unknown fields; only packet metadata is accepted")
        try:
            src, dst = [str(ip_address(raw[k])) for k in ("src_ip", "dst_ip")
                        if isinstance(raw[k], str) and "%" not in raw[k]]
            protocol = raw["protocol"]
            if protocol not in PROTOCOLS:
                raise ValueError("Unsupported protocol")
            ports = [None if raw.get(k) is None else number(raw[k], 0, 65535, k)
                     for k in ("src_port", "dst_port")]
            if protocol == "ICMP" and any(p is not None for p in ports):
                raise ValueError("ICMP has no transport ports")
            size = number(raw["size"], 1, 262144, "size")
            stamp = raw.get("timestamp")
            if stamp is None:
                ts = datetime.now(timezone.utc)
            else:
                if not isinstance(stamp, str) or len(stamp) > 40:
                    raise ValueError("Invalid timestamp")
                ts = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    raise ValueError("Timestamp must include timezone")
            return cls(src, dst, protocol, *ports, size,
                       ts.astimezone(timezone.utc).isoformat(timespec="milliseconds"), source)
        except (KeyError, TypeError, OverflowError) as exc:
            raise ValueError("Missing or invalid packet field") from exc

    def to_dict(self):
        return asdict(self)
