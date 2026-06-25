import unittest
import detector

class TestDetector(unittest.TestCase):
    def test_suspicious_port(self):
        ip_hdr = {"ttl": 64}
        transport = {"src_port": 1234, "dst_port": 4444, "flags": []}
        alerts = detector.check(ip_hdr, transport, "TCP")
        self.assertTrue(any("4444" in a for a in alerts))

    def test_null_scan(self):
        ip_hdr = {"ttl": 64}
        transport = {"src_port": 1234, "dst_port": 80, "flags": []}
        alerts = detector.check(ip_hdr, transport, "TCP")
        self.assertTrue(any("NULL scan" in a for a in alerts))

    def test_low_ttl(self):
        ip_hdr = {"ttl": 3}
        transport = {"src_port": 1234, "dst_port": 80, "flags": ["SYN"]}
        alerts = detector.check(ip_hdr, transport, "TCP")
        self.assertTrue(any("TTL" in a for a in alerts))

if __name__ == "__main__":
    unittest.main()