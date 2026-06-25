import socket
import argparse
import sys
import os

import parser as pkt_parser
import detector
import display
import csv
from datetime import datetime

stats = {
    "total": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "other": 0,
    "suspicious": 0,
}


def get_windows_host_ip():
    hostname = socket.gethostname()
    return socket.gethostbyname(hostname)


def open_socket(iface=None):
    try:
        if sys.platform == "win32":
            host = get_windows_host_ip()
            print(f"Binding to Windows interface IP: {host}")
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((host, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            ETH_P_ALL = 0x0003
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            if iface:
                s.bind((iface, 0))
    except PermissionError:
        print(f"\n{display.C.RED}  ✖  Permission denied.{display.C.RESET}")
        if sys.platform == "win32":
            print(f"{display.C.YELLOW}     Run PowerShell or Command Prompt as Administrator.{display.C.RESET}\n")
        else:
            print(f"{display.C.YELLOW}     Run with: sudo python3 sniffer.py{display.C.RESET}\n")
        sys.exit(1)
    return s

import csv
import os
from datetime import datetime

def save_packet_row(ip_hdr, transport, proto_name, alerts):
    filename = "packets.csv"
    file_exists = os.path.exists(filename)

    with open(filename, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        if not file_exists or os.path.getsize(filename) == 0:
            writer.writerow([
                "Timestamp",
                "Protocol",
                "Source_ip",
                "Source_port",
                "Destination_ip",
                "Destination_port",
                "Time to Live",
                "Alerts"
            ])

        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            proto_name,
            ip_hdr.get("src", ""),
            transport.get("src_port", ""),
            ip_hdr.get("dst", ""),
            transport.get("dst_port", ""),
            ip_hdr.get("ttl", ""),
            " | ".join(alerts) if alerts else ""
        ])

def sniff(iface, filter_proto, count, verbose):
    s = open_socket(iface)
    print("Sniffer started. Waiting for packets...")
    display.print_banner()
    pkt_num = 0

    try:
        while count == 0 or pkt_num < count:
            raw, _ = s.recvfrom(65535)

            if sys.platform == "win32":
                try:
                    ip_hdr, transport_payload = pkt_parser.parse_ipv4(raw)
                except ValueError:
                    continue
            else:
                try:
                    eth_hdr, ip_payload = pkt_parser.parse_ethernet(raw)
                except ValueError:
                    continue

                if eth_hdr["eth_type"] != 0x0800:
                    stats["other"] += 1
                    continue

                try:
                    ip_hdr, transport_payload = pkt_parser.parse_ipv4(ip_payload)
                except ValueError:
                    continue

            proto_name = ip_hdr["proto_name"]
            transport = {}

            try:
                if ip_hdr["proto"] == 6:
                    transport, _ = pkt_parser.parse_tcp(transport_payload)
                    stats["tcp"] += 1
                elif ip_hdr["proto"] == 17:
                    transport, _ = pkt_parser.parse_udp(transport_payload)
                    stats["udp"] += 1
                elif ip_hdr["proto"] == 1:
                    transport, _ = pkt_parser.parse_icmp(transport_payload)
                    stats["icmp"] += 1
                else:
                    stats["other"] += 1
            except ValueError:
                stats["other"] += 1
                continue

            if filter_proto and proto_name.lower() != filter_proto.lower():
                continue

            pkt_num += 1
            stats["total"] += 1

            alerts = detector.check(ip_hdr, transport, proto_name)
            if alerts:
                stats["suspicious"] += 1
            save_packet_row(ip_hdr, transport, proto_name, alerts)

            display.print_packet(ip_hdr, transport, proto_name, alerts, pkt_num, verbose)

    except KeyboardInterrupt:
        pass
    finally:
        if sys.platform == "win32":
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()
        display.print_summary(stats)


def main():
    cli = argparse.ArgumentParser(
        description="Raw socket packet sniffer with threat detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  python sniffer.py
  python sniffer.py --filter tcp --count 20
  python sniffer.py --verbose
        """
    )
    cli.add_argument("--iface", default=None, help="Linux interface name, e.g. eth0 or wlan0")
    cli.add_argument("--filter", default=None, help="Protocol filter: tcp | udp | icmp")
    cli.add_argument("--count", type=int, default=0, help="Stop after N packets (0 = unlimited)")
    cli.add_argument("--verbose", action="store_true", help="Print extra transport details")
    args = cli.parse_args()

    if sys.platform != "win32" and os.geteuid() != 0:
        print(f"{display.C.YELLOW}  ⚠  Not running as root — socket may fail.{display.C.RESET}")

    sniff(args.iface, args.filter, args.count, args.verbose)


if __name__ == "__main__":
    main()