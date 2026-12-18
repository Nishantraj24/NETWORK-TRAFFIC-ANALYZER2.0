export function renderClientScript(defaultUrl: string): string {
  return `"""Shared HTTP/HTTPS client supporting local and remote networks."""
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def post(base_url, path, payload, api_key=None):
    target = (base_url or "${defaultUrl}").rstrip("/") + path
    headers = {
        "Content-Type": "application/json",
        "X-NTA-Client": "collector",
    }
    token = api_key or os.environ.get("NTA_API_KEY", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(target, data=json.dumps(payload).encode("utf-8"), headers=headers)
    try:
        with urlopen(request, timeout=15) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"Server returned {error.code}: {error.read(300).decode(errors='replace')}") from error
`;
}

export function renderDemoSimulatorScript(defaultUrl: string): string {
  return `"""Feed fictional packet metadata to any NetTraffic Analyzer instance."""
import argparse
import time
from client import post


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="${defaultUrl}", help="Analyzer server base URL")
    parser.add_argument("--api-key", default="", help="Optional API key if server requires authentication")
    parser.add_argument("--scenario", choices=["baseline", "spike", "scan", "watched", "all"], default="all")
    parser.add_argument("--reset", action="store_true", help="Remove synthetic data first")
    args = parser.parse_args()

    if args.reset:
        print("Reset:", post(args.url, "/api/demo/reset", {}, args.api_key))

    scenarios = ["baseline", "spike", "scan", "watched"] if args.scenario == "all" else [args.scenario]
    for name in scenarios:
        print(name, post(args.url, "/api/demo/run", {"scenario": name}, args.api_key), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
`;
}

export function renderLiveCaptureScript(defaultUrl: string): string {
  return `"""Authorized host capture via TShark (metadata only, works across all networks)."""
import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
import shutil
import socket
import subprocess
from urllib.parse import urlparse
from client import post

FIELDS = (
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport",
    "frame.len", "frame.protocols",
)


def decode(line, network="live-host", sensor="tshark"):
    cols = line.rstrip("\\r\\n").split("\\t")
    if len(cols) != len(FIELDS):
        return None
    epoch, src4, src6, dst4, dst6, tcp_s, udp_s, tcp_d, udp_d, length, protocols = cols
    if not (src4 or src6) or not (dst4 or dst6):
        return None
    tokens = set(protocols.lower().split(":"))
    proto = next(
        (label for tag, label in (
            ("dns", "DNS"), ("http", "HTTP"), ("tls", "TLS"),
            ("icmp", "ICMP"), ("icmpv6", "ICMP"), ("tcp", "TCP"), ("udp", "UDP"),
        ) if tag in tokens),
        "OTHER",
    )
    sport, dport = tcp_s or udp_s, tcp_d or udp_d
    if proto == "ICMP":
        sport = dport = ""
    try:
        return {
            "src_ip": str(ip_address(src4 or src6)),
            "dst_ip": str(ip_address(dst4 or dst6)),
            "protocol": proto,
            "src_port": int(sport) if sport else None,
            "dst_port": int(dport) if dport else None,
            "size": int(length),
            "timestamp": datetime.fromtimestamp(float(epoch), timezone.utc).isoformat(),
            "network": network,
            "sensor": sensor,
        }
    except (ValueError, OverflowError, OSError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="Authorized interface from tshark -D")
    parser.add_argument("--host-ip", default="", help="Optional host IP filter (omit to capture all interface metadata)")
    parser.add_argument("--url", default="${defaultUrl}", help="Analyzer server base URL")
    parser.add_argument("--network", default="live-lan", help="Logical network name tag")
    parser.add_argument("--sensor", default=socket.gethostname(), help="Sensor node label")
    parser.add_argument("--api-key", default="", help="Optional API key")
    parser.add_argument("--seconds", type=int, default=30, help="Capture duration, 1-300 seconds")
    parser.add_argument("--max-packets", type=int, default=500, help="Maximum captured frames, 1-5000")
    parser.add_argument("--authorized", action="store_true", help="Confirm permission to capture traffic on this network")
    args = parser.parse_args()

    if not args.authorized:
        parser.error("Explicit authorization confirmation (--authorized) is required")

    tshark = shutil.which("tshark")
    if not tshark:
        candidate = Path(r"C:\\Program Files\\Wireshark\\tshark.exe")
        tshark = str(candidate) if candidate.is_file() else None
    if not tshark:
        parser.error("Install Wireshark/TShark and configure capture permission first")

    parsed_url = urlparse(args.url)
    target_port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
    bpf = f"not tcp port {target_port}"
    if args.host_ip:
        host = ip_address(args.host_ip)
        bpf = f"host {host} and not tcp port {target_port}"

    cmd = [
        tshark, "-i", args.interface, "-n", "-l",
        "-a", f"duration:{args.seconds}",
        "-c", str(args.max_packets),
        "-f", bpf, "-T", "fields", "-E", "occurrence=f",
    ]
    for field in FIELDS:
        cmd.extend(["-e", field])

    print(f"Streaming metadata to {args.url} (network={args.network}). Press Ctrl+C to stop.", flush=True)
    accepted = 0
    batch = []
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    try:
        for line in process.stdout:
            packet = decode(line, network=args.network, sensor=args.sensor)
            if packet:
                batch.append(packet)
                if len(batch) >= 10:
                    post(args.url, "/api/ingest", {"packets": batch}, args.api_key)
                    accepted += len(batch)
                    batch = []
                    print(f"Accepted {accepted} records", flush=True)
        if batch:
            post(args.url, "/api/ingest", {"packets": batch}, args.api_key)
            accepted += len(batch)
        process.wait(timeout=5)
    except KeyboardInterrupt:
        if batch:
            post(args.url, "/api/ingest", {"packets": batch}, args.api_key)
            accepted += len(batch)
        print("Interrupted")
    finally:
        if process.poll() is None:
            process.terminate()
    print(f"Complete: {accepted} metadata records")


if __name__ == "__main__":
    main()
`;
}
