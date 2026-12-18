"""Read explicitly named environment values with bounded defaults."""
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def integer(name, default, low, high):
    value = int(os.environ.get(name, default))
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8000
    database: Path = ROOT / "state" / "traffic.sqlite3"
    event_limit: int = 20000
    rate_threshold: int = 30
    scan_threshold: int = 12
    window: int = 10
    cooldown: int = 20
    watched_ports: tuple = (23, 31337)

    @classmethod
    def from_env(cls):
        host = os.environ.get("NTA_HOST", "127.0.0.1")
        if host not in ("127.0.0.1", "0.0.0.0", "::1"):
            raise ValueError("NTA_HOST must be loopback or container bind address")
        ports = tuple(sorted({int(p) for p in os.environ.get(
            "NTA_WATCHED_PORTS", "23,31337").split(",") if p.strip()}))
        if any(not 1 <= p <= 65535 for p in ports) or len(ports) > 100:
            raise ValueError("NTA_WATCHED_PORTS must contain at most 100 valid ports")
        return cls(host, integer("NTA_PORT", 8000, 1024, 65535),
                   Path(os.environ.get("NTA_DB", str(ROOT / "state" / "traffic.sqlite3"))),
                   integer("NTA_EVENT_LIMIT", 20000, 100, 100000),
                   integer("NTA_RATE_THRESHOLD", 30, 2, 1000),
                   integer("NTA_SCAN_THRESHOLD", 12, 2, 1000),
                   integer("NTA_WINDOW", 10, 1, 120),
                   integer("NTA_COOLDOWN", 20, 1, 300), ports)
