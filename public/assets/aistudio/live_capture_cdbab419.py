"""Optional authorized host-only capture via an installed TShark (metadata only)."""
import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
import shutil
import socket
import subprocess
from client import post

FIELDS = ("frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
          "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport",
          "frame.len", "frame.protocols")


def decode(line):
    cols = line.rstrip("\r\n").split("\t")
    if len(cols) != len(FIELDS):
        return None
    epoch, src4, src6, dst4, dst6, tcp_s, udp_s, tcp_d, udp_d, length, protocols = cols
    if not (src4 or src6) or not (dst4 or dst6):
        return None
    tokens = set(protocols.lower().split(":"))
    proto = next((label for tag, label in (("dns", "DNS"), ("http", "HTTP"), ("tls", "TLS"),
                 ("icmp", "ICMP"), ("icmpv6", "ICMP"), ("tcp", "TCP"), ("udp", "UDP")) if tag in tokens), "OTHER")
    sport, dport = tcp_s or udp_s, tcp_d or udp_d
    if proto == "ICMP":
        sport = dport = ""
    try:
        return {"src_ip": str(ip_address(src4 or src6)), "dst_ip": str(ip_address(dst4 or dst6)),
                "protocol": proto, "src_port": int(sport) if sport else None,
                "dst_port": int(dport) if dport else None, "size": int(length),
                "timestamp": datetime.fromtimestamp(float(epoch), timezone.utc).isoformat()}
    except (ValueError, OverflowError, OSError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="Your authorized interface from tshark -D")
    parser.add_argument("--host-ip", required=True, help="IP address assigned to your own host")
    parser.add_argument("--seconds", type=int, default=30, help="Capture duration, 1–120 seconds")
    parser.add_argument("--max-packets", type=int, default=500, help="Maximum captured frames, 1–2000")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--authorized", action="store_true", help="Confirm permission to capture traffic on this host")
    args = parser.parse_args()
    if not args.authorized:
        parser.error("Explicit authorization confirmation is required")
    host = ip_address(args.host_ip)
    if host.is_unspecified or host.is_multicast or "%" in args.host_ip:
        parser.error("Specify a single assigned unicast address")
    family = socket.AF_INET if host.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.bind((str(host), 0))
    except OSError:
        parser.error("Address is not bindable on this host")
    if not 1 <= args.seconds <= 120 or not 1 <= args.max_packets <= 2000 or not 1024 <= args.port <= 65535:
        parser.error("Capture limits exceeded")
    if args.interface.startswith("-") or len(args.interface) > 200 or "\x00" in args.interface:
        parser.error("Invalid interface")
    tshark = shutil.which("tshark")
    if not tshark:
        # Standard Windows Wireshark installation.
        candidate = Path(r"C:\Program Files\Wireshark\tshark.exe")
        tshark = str(candidate) if candidate.is_file() else None
    if not tshark:
        parser.error("Install Wireshark/TShark and configure capture permission first")
    # No promiscuous capture, no pcap output, no name resolution, no shell.
    cmd = [tshark, "-i", args.interface, "-p", "-n", "-l", "-a", f"duration:{args.seconds}",
           "-c", str(args.max_packets), "-f", f"host {host} and not tcp port {args.port}", "-T", "fields", "-E", "occurrence=f"]
    for field in FIELDS:
        cmd.extend(["-e", field])
    print("Capturing authorized host metadata only. Press Ctrl+C to stop.", flush=True)
    accepted = 0
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    try:
        for line in process.stdout:
            packet = decode(line)
            if packet and str(host) in (packet["src_ip"], packet["dst_ip"]):
                post(args.port, "/api/ingest", {"packets": [packet]})
                accepted += 1
                if accepted % 10 == 0:
                    print(f"Accepted {accepted} records", flush=True)
        status = process.wait(timeout=5)
        if status:
            raise RuntimeError(f"TShark exited with status {status}; check capture permissions/interface")
    except KeyboardInterrupt:
        print("Interrupted")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process.stdout.close()
    print(f"Complete: {accepted} metadata records")


if __name__ == "__main__":
    main()
