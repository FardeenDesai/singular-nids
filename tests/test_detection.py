"""Run from the project folder with: python -m unittest discover tests"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scapy.all import ARP, ICMP, IP, TCP, Raw

import singular_nids as nids


def analyze(packet, when=1000.0):
    packet.time = when
    return " | ".join(nids.analyze_packet(packet)["reason"])


def http(text, sport=50000, dport=80):
    return analyze(IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=sport, dport=dport, flags="PA") / Raw(text.encode()))


def syn(port, when, src="192.0.2.1"):
    return analyze(IP(src=src, dst="192.0.2.2") / TCP(sport=50000, dport=port, flags="S"), when)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        nids.reset_state()

    def test_attack_patterns_are_detected(self):
        cases = {
            "sql_injection": ["GET /?id=1+UNION+SELECT+a+FROM+b", "GET /?id=1%27%20OR%20%271%27=%271", "GET /?id=1 or 1=1", "GET /?id=1;DROP TABLE users"],
            "xss_attack": ["GET /?q=%3Cscript%3Ealert(1)", "GET /?q=<img src=x onerror=alert(1)>"],
            "path_traversal": ["GET /../../etc/passwd", "GET /?f=..%2f..%2fetc%2fpasswd"],
            "command_injection": ["GET /?h=1;whoami HTTP/1.1", "GET /?h=1|cat /etc/hosts"],
            "default_credentials": ["user=admin&password=admin"],
        }
        for name, requests in cases.items():
            for request in requests:
                with self.subTest(request=request):
                    self.assertIn(name, http(request))

    def test_normal_text_is_not_flagged(self):
        for text in ["it's fine", "GET /#section-2 -- hello", "Please select a table from the list",
                     "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nCookie: a=1; sh=2; theme=dark",
                     "GET /style.css?v=1&nc=5 HTTP/1.1", "password=Tr0ub4dor&next=/home", "GET /a/../b.css"]:
            with self.subTest(text=text):
                self.assertEqual("", http(text))

    def test_encrypted_looking_data_is_not_flagged(self):
        for port in (443, 80, 9000):
            for _ in range(200):
                packet = IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=50000, dport=port, flags="PA") / Raw(os.urandom(1200))
                self.assertEqual("", analyze(packet))

    def test_web_page_reply_is_not_flagged(self):
        self.assertEqual("", http("HTTP/1.1 200 OK\r\n\r\n<script>menu()</script>", sport=80, dport=50000))

    def test_port_scan_needs_different_ports(self):
        self.assertFalse(any("port scan" in syn(443, 1000 + i / 100) for i in range(100)))
        nids.reset_state()
        alerts = [syn(port, 1000 + port / 100) for port in range(1, 31)]
        self.assertEqual(1, sum("port scan" in a for a in alerts))

    def test_slow_connections_are_not_a_port_scan(self):
        self.assertFalse(any("port scan" in syn(port, 1000 + port * 5) for port in range(1, 60)))

    def test_floods(self):
        self.assertTrue(any("SYN flood" in syn(80, 1000 + i / 1000) for i in range(250)))
        pings = [analyze(IP(src="192.0.2.1", dst="192.0.2.2") / ICMP(), 1000 + i / 1000) for i in range(250)]
        self.assertTrue(any("ICMP flood" in a for a in pings))

    def test_arp_spoofing(self):
        def reply(mac):
            return analyze(ARP(op=2, psrc="192.0.2.1", pdst="192.0.2.5", hwsrc=mac))
        self.assertEqual("", reply("02:00:00:00:00:01"))
        self.assertEqual("", reply("02:00:00:00:00:01"))
        self.assertIn("ARP spoofing", reply("02:00:00:00:00:02"))


if __name__ == "__main__":
    unittest.main()
