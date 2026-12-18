"""Explainable heuristics over a short server-observed rolling window."""

RULES = {
    "RATE": ("High", "Traffic spike", "Review approved traffic baselines and service health; investigate before blocking."),
    "SCAN": ("High", "Multiple destination ports", "Check whether the source is an approved scanner or monitoring service."),
    "WATCH": ("Medium", "Watched destination port", "Confirm the service and firewall policy; a port alone does not prove compromise."),
}


def evaluate(config, packet, rate, distinct_ports):
    """Returned evidence measures behavior, not confirmed malicious intent."""
    observations = []
    if rate >= config.rate_threshold:
        observations.append(("RATE", f"{rate} packets from source in {config.window}s (threshold {config.rate_threshold})",
                             packet.src_ip))
    if distinct_ports >= config.scan_threshold and packet.dst_port is not None:
        observations.append(("SCAN", f"{distinct_ports} distinct destination ports in {config.window}s (threshold {config.scan_threshold})",
                             packet.src_ip + "|" + packet.dst_ip))
    if packet.dst_port in config.watched_ports:
        observations.append(("WATCH", f"Destination port {packet.dst_port} matches the configured watch list",
                             packet.src_ip + "|" + str(packet.dst_port)))
    return observations
