"""Create demo.pcap: made-up traffic for showing SingularNIDS safely.

Nothing is sent over the network. All addresses are reserved example addresses.
"""

import os

from scapy.all import ARP, IP, TCP, UDP, Ether, Raw, wrpcap

CLIENT, SERVER, ATTACKER = "192.0.2.10", "198.51.100.20", "203.0.113.66"
ETHER = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")


def build_packets(start=1735725600.0):
    packets = []

    def add(packet, gap=0.05):
        packet.time = packets[-1].time + gap if packets else start
        packets.append(packet)

    def http(src, request):
        add(ETHER / IP(src=src, dst=SERVER) / TCP(sport=50000, dport=80, flags="PA") / Raw(request.encode()))

    # Normal traffic
    for i in range(60):
        add(ETHER / IP(src=CLIENT, dst=SERVER) / TCP(sport=51000, dport=443, flags="PA") / Raw(os.urandom(600)))
        add(ETHER / IP(src=SERVER, dst=CLIENT) / UDP(sport=443, dport=52000) / Raw(os.urandom(600)))
    http(CLIENT, "GET /news?title=it's+fine HTTP/1.1\r\nHost: example.com\r\n\r\n")

    # Attack patterns
    http(ATTACKER, "GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http(ATTACKER, "GET /item?id=1+UNION+SELECT+name+FROM+users HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http(ATTACKER, "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http(ATTACKER, "GET /download?file=../../etc/passwd HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http(ATTACKER, "GET /ping?host=127.0.0.1;whoami HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http(ATTACKER, "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&password=admin")

    # Port scan, SYN flood and ARP spoofing
    for port in range(20, 45):
        add(ETHER / IP(src=ATTACKER, dst=SERVER) / TCP(sport=40000, dport=port, flags="S"))
    for i in range(220):
        add(ETHER / IP(src=ATTACKER, dst=SERVER) / TCP(sport=1024 + i, dport=80, flags="S"), gap=0.005)
    for mac in ("02:00:00:00:00:01", "02:00:00:00:00:66"):
        add(ETHER / ARP(op=2, psrc="192.0.2.1", pdst=CLIENT, hwsrc=mac))
    return packets


if __name__ == "__main__":
    wrpcap("demo.pcap", build_packets())
    print("Created demo.pcap")
