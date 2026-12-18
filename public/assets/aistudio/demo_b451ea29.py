"""Load bounded fictional metadata. Never transmits or replays network packets."""
import json
from .config import ROOT

SCENARIOS = ("baseline", "spike", "scan", "watched", "all")


def scenario(name):
    if name not in SCENARIOS:
        raise ValueError("Unknown simulation scenario")
    with (ROOT / "data" / "scenarios.json").open(encoding="utf-8") as file:
        data = json.load(file)
    if name == "all":
        return [packet for group in ("baseline", "spike", "scan", "watched") for packet in data[group]]
    return data[name]
