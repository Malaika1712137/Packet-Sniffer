"""
parser.py — Protocol header parsers

Each function takes raw bytes and returns a dict of fields
plus the remaining payload bytes after the header.
"""

import socket
import struct

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}

TCP_FLAG_BITS = {
    0x01: "FIN", 0x02: "SYN", 0x04: "RST",
    0x08: "PSH", 0x10: "ACK", 0x20: "URG",
}


def parse_ethernet(raw):
    if len(raw) < 14:
        raise ValueError(f"Ethernet frame too short: {len(raw)} bytes")
    dst_mac  = ":".join(f"{b:02x}" for b in raw[0:6])
    src_mac  = ":".join(f"{b:02x}" for b in raw[6:12])
    eth_type = struct.unpack("!H", raw[12:14])[0]
    names    = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
    header   = {"dst_mac": dst_mac, "src_mac": src_mac,
                 "eth_type": eth_type,
                 "eth_type_name": names.get(eth_type, f"0x{eth_type:04x}")}
    return header, raw[14:]


def parse_ipv4(raw):
    if len(raw) < 20:
        raise ValueError(f"IPv4 header too short: {len(raw)} bytes")
    ihl       = (raw[0] & 0x0F) * 4
    total_len = struct.unpack("!H", raw[2:4])[0]
    ttl       = raw[8]
    proto_num = raw[9]
    src_ip    = socket.inet_ntoa(raw[12:16])
    dst_ip    = socket.inet_ntoa(raw[16:20])
    header = {
        "version":    (raw[0] >> 4),
        "ihl":        ihl,
        "total_len":  total_len,
        "ttl":        ttl,
        "proto":      proto_num,
        "proto_name": PROTO_MAP.get(proto_num, f"RAW({proto_num})"),
        "src":        src_ip,
        "dst":        dst_ip,
    }
    return header, raw[ihl:]


def parse_tcp(raw):
    if len(raw) < 20:
        raise ValueError(f"TCP header too short: {len(raw)} bytes")
    src_port, dst_port = struct.unpack("!HH", raw[0:4])
    seq, ack           = struct.unpack("!LL", raw[4:12])
    data_offset        = (raw[12] >> 4) * 4
    raw_flags          = struct.unpack("!H", raw[12:14])[0] & 0x1FF
    window             = struct.unpack("!H", raw[14:16])[0]
    flags = [name for bit, name in TCP_FLAG_BITS.items() if raw_flags & bit]
    header = {"src_port": src_port, "dst_port": dst_port,
              "seq": seq, "ack": ack, "flags": flags, "window": window}
    return header, raw[data_offset:]


def parse_udp(raw):
    if len(raw) < 8:
        raise ValueError(f"UDP header too short: {len(raw)} bytes")
    src_port, dst_port, length = struct.unpack("!HHH", raw[0:6])
    return {"src_port": src_port, "dst_port": dst_port, "length": length}, raw[8:]


def parse_icmp(raw):
    if len(raw) < 4:
        raise ValueError(f"ICMP header too short: {len(raw)} bytes")
    icmp_type, code = raw[0], raw[1]
    checksum = struct.unpack("!H", raw[2:4])[0]
    names = {
        (0, 0): "Echo reply", (8, 0): "Echo request (ping)",
        (3, 0): "Dest unreachable — net", (3, 1): "Dest unreachable — host",
        (3, 3): "Dest unreachable — port", (11, 0): "Time exceeded (traceroute)",
    }
    header = {"type": icmp_type, "code": code, "checksum": hex(checksum),
              "type_name": names.get((icmp_type, code), f"Type {icmp_type} Code {code}")}
    return header, raw[4:]