"""
display.py — Terminal output formatting
"""

from datetime import datetime


class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    CYAN   = "\033[96m"
    PURPLE = "\033[95m"


_PROTO_COLOUR = {"TCP": C.CYAN, "UDP": C.PURPLE, "ICMP": C.YELLOW}


def proto_colour(name):
    return _PROTO_COLOUR.get(name, C.DIM)


def print_banner():
    print(f"\n{C.GREEN}{C.BOLD}"
          "  ╔══════════════════════════════════════════════════════╗\n"
          "  ║         pysniffer.py — Network Packet Monitor        ║\n"
          "  ╚══════════════════════════════════════════════════════╝"
          f"{C.RESET}\n")
    print(f"  {C.DIM}Press Ctrl+C to stop and print summary.{C.RESET}\n")
    col_header = (f"  {'#':<7}{'TIME':<15}{'PROTO':<7}"
                  f"{'SOURCE':<24}{'DESTINATION':<24}{'INFO'}")
    print(f"{C.DIM}{col_header}{C.RESET}")
    print(f"  {'─' * 85}")


def print_packet(ip_hdr, transport, proto_name, alerts, pkt_num, verbose=False):
    ts  = _timestamp()
    pc  = proto_colour(proto_name)
    src = _addr(ip_hdr["src"], transport.get("src_port"))
    dst = _addr(ip_hdr["dst"], transport.get("dst_port"))
    flags_str = _flags(transport.get("flags"))
    size      = ip_hdr["total_len"]
    ttl       = ip_hdr["ttl"]

    print(f"  {C.DIM}#{pkt_num:05d}{C.RESET}  "
          f"{C.DIM}{ts}{C.RESET}  "
          f"{pc}{proto_name:<5}{C.RESET}  "
          f"{C.GREEN}{src:<22}{C.RESET}  "
          f"{C.DIM}→{C.RESET}  "
          f"{C.GREEN}{dst:<22}{C.RESET}  "
          f"{C.DIM}{flags_str}  {size}B  ttl={ttl}{C.RESET}")

    for alert in alerts:
        print(f"  {C.RED}{C.BOLD}  ⚠  ALERT: {alert}{C.RESET}")

    if verbose and transport:
        for key, val in transport.items():
            print(f"  {C.DIM}       {key}: {val}{C.RESET}")


def print_summary(stats):
    print(f"\n{C.GREEN}{'─' * 50}{C.RESET}")
    print(f"  {C.BOLD}Capture Summary{C.RESET}")
    print(f"  Total packets : {C.GREEN}{stats['total']}{C.RESET}")
    print(f"  TCP           : {C.CYAN}{stats['tcp']}{C.RESET}")
    print(f"  UDP           : {C.PURPLE}{stats['udp']}{C.RESET}")
    print(f"  ICMP          : {C.YELLOW}{stats['icmp']}{C.RESET}")
    print(f"  Other         : {C.DIM}{stats['other']}{C.RESET}")
    print(f"  Suspicious    : {C.RED}{C.BOLD}{stats['suspicious']}{C.RESET}")
    print(f"{C.GREEN}{'─' * 50}{C.RESET}\n")


def _timestamp():
    now = datetime.now()
    return now.strftime("%H:%M:%S") + f".{now.microsecond // 1000:03d}"

def _addr(ip, port):
    return f"{ip}:{port}" if port is not None else ip

def _flags(flags):
    if not flags:
        return "[—]"
    return "[" + "|".join(flags) + "]"