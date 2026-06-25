"""
detector.py — Threat detection

Takes parsed packet headers and returns a list of alert strings.
Empty list = clean packet.
"""

SUSPICIOUS_PORTS = {
    4444:  "Metasploit default listener",
    1337:  "Leet/backdoor port",
    31337: "Back Orifice RAT",
    12345: "NetBus RAT",
    6667:  "IRC — botnet C2 channel",
    9001:  "Tor relay default",
    23:    "Telnet — credentials sent in plaintext",
    445:   "SMB — ransomware propagation vector",
    139:   "NetBIOS — legacy Windows file sharing",
    3389:  "RDP — brute-force target",
    5900:  "VNC — remote desktop, often exposed",
}

COMMON_PORTS = {80, 443, 22, 53, 25, 587, 143, 110, 993, 995}


def check(ip_hdr, transport, proto_name):
    alerts = []
    alerts += _check_suspicious_ports(transport)
    if proto_name == "TCP":
        alerts += _check_tcp_flags(transport)
    alerts += _check_ttl(ip_hdr)
    return alerts


def _check_suspicious_ports(transport):
    alerts = []
    for key in ("src_port", "dst_port"):
        port = transport.get(key)
        if port in SUSPICIOUS_PORTS:
            direction = "source" if key == "src_port" else "destination"
            alerts.append(f"Suspicious {direction} port {port} — {SUSPICIOUS_PORTS[port]}")
    return alerts


def _check_tcp_flags(transport):
    alerts = []
    flags    = set(transport.get("flags", []))
    dst_port = transport.get("dst_port", 0)

    if not flags:
        alerts.append("TCP NULL scan — no flags set (stealth scan technique)")
    if {"FIN", "URG", "PSH"}.issubset(flags):
        alerts.append("TCP XMAS scan — FIN+URG+PSH (stealth scan technique)")
    if flags == {"FIN"}:
        alerts.append("TCP FIN scan — lone FIN without established connection")
    if flags == {"RST"}:
        alerts.append("TCP RST — possible scan teardown or connection reset attack")
    if flags == {"SYN"} and dst_port not in COMMON_PORTS and dst_port != 0:
        alerts.append(f"SYN to non-standard port {dst_port} — possible probe or scan")

    return alerts


def _check_ttl(ip_hdr):
    ttl = ip_hdr.get("ttl", 128)
    if ttl <= 5:
        return [f"Very low TTL={ttl} — possible crafted packet or traceroute probe"]
    return []