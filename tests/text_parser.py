import unittest
import struct
import socket
import parser as pkt_parser

class TestParser(unittest.TestCase):
    def test_parse_ethernet(self):
        raw = (
            b"\xaa\xbb\xcc\xdd\xee\xff"
            b"\x11\x22\x33\x44\x55\x66"
            + struct.pack("!H", 0x0800)
            + b"payload"
        )
        hdr, payload = pkt_parser.parse_ethernet(raw)
        self.assertEqual(hdr["dst_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(hdr["src_mac"], "11:22:33:44:55:66")
        self.assertEqual(hdr["eth_type"], 0x0800)
        self.assertEqual(payload, b"payload")

    def test_parse_ipv4(self):
        version_ihl = (4 << 4) | 5
        total_len = 40
        ttl = 64
        proto = 6
        src = socket.inet_aton("192.168.1.10")
        dst = socket.inet_aton("8.8.8.8")
        raw = bytes([
            version_ihl, 0, 0, total_len,
            0, 0, 0, 0, ttl, proto, 0, 0
        ]) + src + dst + b"rest"
        hdr, payload = pkt_parser.parse_ipv4(raw)
        self.assertEqual(hdr["version"], 4)
        self.assertEqual(hdr["ihl"], 20)
        self.assertEqual(hdr["ttl"], 64)
        self.assertEqual(hdr["proto"], 6)
        self.assertEqual(hdr["src"], "192.168.1.10")
        self.assertEqual(hdr["dst"], "8.8.8.8")
        self.assertEqual(payload, b"rest")

if __name__ == "__main__":
    unittest.main()