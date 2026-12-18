"""One command feeds fictional packet metadata, not real network attack traffic."""
import argparse
import time
from client import post


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--scenario", choices=["baseline", "spike", "scan", "watched", "all"], default="all")
    parser.add_argument("--reset", action="store_true", help="Remove synthetic data first")
    args = parser.parse_args()
    if args.reset:
        print("Reset:", post(args.port, "/api/demo/reset", {}))
    scenarios = ["baseline", "spike", "scan", "watched"] if args.scenario == "all" else [args.scenario]
    for name in scenarios:
        print(name, post(args.port, "/api/demo/run", {"scenario": name}), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
