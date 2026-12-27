#!/usr/bin/env python3
"""
SingularNIDS - A Hybrid Network Intrusion Detection System

Combines signature-based detection (known attack patterns) with behaviour-based
detection (traffic rates and port activity). It can monitor live traffic or read a
saved .pcap file, and it logs each packet as suspicious or normal.
"""

import argparse
import csv
import datetime
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from urllib.parse import unquote_plus

from tabulate import tabulate

try:
    import scapy.all as scapy
except ImportError:
    print("Error: Scapy library not found. Please install it using 'pip install scapy'")
    sys.exit(1)

try:
    from colorama import Fore, Style, init
    init()  # Initialize colorama
except ImportError:
    print("Warning: colorama library not found. Color output will be disabled.")
    # Define dummy color codes if colorama is not available
    class Dummy:
        def __getattr__(self, name):
            return ""
    Fore = Style = Dummy()

# Global variables
VERSION = "2.0.0"
DEFAULT_LOG_FILE = "singular_nids_log.txt"
DEFAULT_REPORT_FILE = "singular_nids_report.csv"
CSV_HEADER = ["Timestamp", "Classification", "Source IP", "Destination IP", "Protocol", "Reason"]
MAX_STORED = 5000  # Most recent packets kept in memory for the summary
suspicious_traffic = deque(maxlen=MAX_STORED)
normal_traffic = deque(maxlen=MAX_STORED)
packet_counts = Counter()
source_counts = Counter()
last_status_update = 0.0
args = None

# Known attack patterns. The payload is URL-decoded before these are checked.
SIGNATURES = {
    'sql_injection': [
        re.compile(r"\bunion\b\s+(?:all\s+)?\bselect\b", re.IGNORECASE),
        re.compile(r"['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+", re.IGNORECASE),
        re.compile(r"\bor\s+(\d+)\s*=\s*\1\b", re.IGNORECASE),
        re.compile(r";\s*(?:drop|truncate)\s+table\b", re.IGNORECASE),
        re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+", re.IGNORECASE),
    ],
    'xss_attack': [
        re.compile(r"<\s*script\b", re.IGNORECASE),
        re.compile(r"=\s*['\"]?\s*javascript\s*:", re.IGNORECASE),
        re.compile(r"<[^>]+\bon(?:load|error|click|focus|mouseover)\s*=", re.IGNORECASE),
    ],
    'command_injection': [
        re.compile(r"(?:[;|`]|&&|\$\()\s*(?:/bin/)?(?:ping|nc|curl|wget|bash|sh|chmod|whoami|cat)(?![\w=./-])", re.IGNORECASE),
    ],
    'path_traversal': [
        re.compile(r"(?:\.\.[/\\]){2,}"),
        re.compile(r"\.\.[/\\]+etc[/\\]+(?:passwd|shadow)\b", re.IGNORECASE),
    ],
    'default_credentials': [
        re.compile(r"\b(?:password|passwd|pass|pwd)=(?:admin|administrator|root|guest|password|1234)(?![\w])", re.IGNORECASE),
    ],
}

# Add IP addresses here to always flag them, for example from a threat feed
SUSPICIOUS_IPS = set()

# Ports often used by malware or attack tools
SUSPICIOUS_PORTS = {
    4444,  # Metasploit default
    5554,  # Sasser worm
    9996,  # Sasser worm
}

# Encrypted services: the contents cannot be read, so signatures are skipped
ENCRYPTED_PORTS = {22, 443, 465, 636, 853, 989, 990, 993, 995, 8443}

# Replies from these ports are web pages, which normally contain <script> tags
WEB_PORTS = {80, 8000, 8080}

# Behaviour thresholds
PORT_SCAN_PORTS = 15       # different ports on one host...
PORT_SCAN_WINDOW = 10      # ...within this many seconds
FLOOD_PACKETS = 200        # SYN or ICMP packets to one target...
FLOOD_WINDOW = 5           # ...within this many seconds
ALERT_COOLDOWN = 10        # seconds before repeating the same behaviour alert

# Detector memory
scan_tracker = defaultdict(deque)
flood_tracker = defaultdict(deque)
last_alert = {}
arp_table = {}


def reset_state():
    """Clear everything the detector remembers, ready for a new capture"""
    for store in (suspicious_traffic, normal_traffic, packet_counts, source_counts,
                  scan_tracker, flood_tracker, last_alert, arp_table):
        store.clear()


class ConsoleColors:
    """Console color constants"""
    HEADER = Fore.MAGENTA
    NORMAL = Fore.GREEN
    WARNING = Fore.YELLOW
    ALERT = Fore.RED
    RESET = Style.RESET_ALL


def print_banner():
    """Print the tool banner"""
    banner = f"""
{ConsoleColors.HEADER}
 ███████╗██╗███╗   ██╗ ██████╗ ██╗   ██╗██╗      █████╗ ██████╗     ███╗   ██╗██╗██████╗ ███████╗
 ██╔════╝██║████╗  ██║██╔════╝ ██║   ██║██║     ██╔══██╗██╔══██╗    ████╗  ██║██║██╔══██╗██╔════╝
 ███████╗██║██╔██╗ ██║██║  ███╗██║   ██║██║     ███████║██████╔╝    ██╔██╗ ██║██║██║  ██║███████╗
 ╚════██║██║██║╚██╗██║██║   ██║██║   ██║██║     ██╔══██║██╔══██╗    ██║╚██╗██║██║██║  ██║╚════██║
 ███████║██║██║ ╚████║╚██████╔╝╚██████╔╝███████╗██║  ██║██║  ██║    ██║ ╚████║██║██████╔╝███████║
 ╚══════╝╚═╝╚═╝  ╚═══╝ ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝  ╚═══╝╚═╝╚═════╝ ╚══════╝
                                                                                    v{VERSION}
{ConsoleColors.RESET}
{ConsoleColors.HEADER}[*] Hybrid Network Intrusion Detection System{ConsoleColors.RESET}
{ConsoleColors.WARNING}[*] Monitoring and analyzing network traffic in real-time{ConsoleColors.RESET}
"""
    print(banner)


def check_requirements():
    """Check for required tools and permissions"""
    # Check for root privileges on Linux/Mac or Admin on Windows
    if os.name == 'posix' and os.geteuid() != 0:
        print(f"{ConsoleColors.ALERT}[!] Error: This program requires root privileges to capture packets{ConsoleColors.RESET}")
        print("    Please run with sudo or as root")
        return False
    elif os.name == 'nt':
        try:
            # Check for admin rights on Windows
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                print(f"{ConsoleColors.ALERT}[!] Warning: This program may require Administrator privileges on Windows{ConsoleColors.RESET}")
                print("    Some features might not work correctly")
        except:
            print(f"{ConsoleColors.WARNING}[!] Could not determine administrator status{ConsoleColors.RESET}")

    # Check for tcpdump/windump presence
    if os.name == 'posix':
        try:
            subprocess.check_output(['which', 'tcpdump'])
        except:
            print(f"{ConsoleColors.WARNING}[!] Warning: tcpdump not found, some features may be limited{ConsoleColors.RESET}")

    return True


def should_alert(key, now):
    """Avoid repeating the same behaviour alert for every packet"""
    if key in last_alert and now - last_alert[key] < ALERT_COOLDOWN:
        return False
    last_alert[key] = now
    return True


def detect_port_scan(src_ip, dst_ip, dst_port, now):
    """True when one source tries many different ports on one host in a short time"""
    seen = scan_tracker[(src_ip, dst_ip)]
    seen.append((now, dst_port))
    while seen and now - seen[0][0] > PORT_SCAN_WINDOW:
        seen.popleft()
    if len({port for _, port in seen}) >= PORT_SCAN_PORTS:
        return should_alert(('scan', src_ip, dst_ip), now)
    return False


def detect_flood(kind, target, now):
    """True when one target receives too many SYN or ICMP packets in a short time"""
    times = flood_tracker[(kind, target)]
    times.append(now)
    while times and now - times[0] > FLOOD_WINDOW:
        times.popleft()
    if len(times) >= FLOOD_PACKETS:
        return should_alert(('flood', kind, target), now)
    return False


def detect_arp_spoofing(ip, mac):
    """True when an IP address suddenly claims a different MAC address"""
    known = arp_table.get(ip)
    arp_table[ip] = mac
    return known is not None and known != mac


def readable_text(data):
    """Return the payload as text, or None if it looks encrypted or binary"""
    text = data.decode('latin-1')
    printable = sum(1 for c in text if 32 <= ord(c) < 127 or c in '\r\n\t')
    if not text or printable / len(text) < 0.9:
        return None
    return text


def match_signatures(data, src_port, dst_port):
    """Return the attack types whose patterns appear in the payload"""
    if src_port in ENCRYPTED_PORTS or dst_port in ENCRYPTED_PORTS or src_port in WEB_PORTS:
        return []
    text = readable_text(data)
    if text is None:
        return []
    text = unquote_plus(text)
    return [name for name, patterns in SIGNATURES.items()
            if any(p.search(text) for p in patterns)]


def analyze_packet(packet):
    """Analyze one packet and return a result dictionary"""
    if not packet:
        return None

    now = float(packet.time)
    result = {
        'timestamp': datetime.datetime.fromtimestamp(now).strftime('%Y-%m-%d %H:%M:%S'),
        'suspicious': False,
        'reason': [],
        'src_ip': None,
        'dst_ip': None,
        'protocol': None,
        'length': len(packet),
    }
    reasons = result['reason']

    if packet.haslayer(scapy.IP) or packet.haslayer(scapy.IPv6):
        ip = packet[scapy.IP] if packet.haslayer(scapy.IP) else packet[scapy.IPv6]
        result['src_ip'], result['dst_ip'], result['protocol'] = ip.src, ip.dst, 'IP'
        for address in (ip.src, ip.dst):
            if address in SUSPICIOUS_IPS:
                reasons.append(f"Known suspicious IP: {address}")
    elif packet.haslayer(scapy.ARP):
        arp = packet[scapy.ARP]
        result['src_ip'], result['dst_ip'], result['protocol'] = arp.psrc, arp.pdst, 'ARP'
        if arp.op == 2 and detect_arp_spoofing(arp.psrc, arp.hwsrc):
            reasons.append(f"Possible ARP spoofing: {arp.psrc} changed MAC address")

    src, dst = result['src_ip'], result['dst_ip']

    if src and packet.haslayer(scapy.TCP):
        tcp = packet[scapy.TCP]
        result['protocol'] = 'TCP'
        for port in {tcp.sport, tcp.dport} & SUSPICIOUS_PORTS:
            reasons.append(f"Known suspicious port: {port}")

        # A SYN without an ACK is an attempt to open a new connection
        if int(tcp.flags) & 0x12 == 0x02:
            if detect_port_scan(src, dst, tcp.dport, now):
                reasons.append(f"Possible port scan from {src}")
            if detect_flood('SYN', (dst, tcp.dport), now):
                reasons.append(f"Possible SYN flood against {dst}:{tcp.dport}")

        if packet.haslayer(scapy.Raw):
            for name in match_signatures(bytes(packet[scapy.Raw].load), tcp.sport, tcp.dport):
                reasons.append(f"Signature match: {name}")

    elif src and packet.haslayer(scapy.UDP):
        udp = packet[scapy.UDP]
        result['protocol'] = 'UDP'
        for port in {udp.sport, udp.dport} & SUSPICIOUS_PORTS:
            reasons.append(f"Known suspicious port: {port}")

    elif src and packet.haslayer(scapy.ICMP):
        result['protocol'] = 'ICMP'
        if detect_flood('ICMP', dst, now):
            reasons.append(f"Possible ICMP flood against {dst}")

    result['suspicious'] = bool(reasons)
    packet_counts['total'] += 1
    packet_counts['suspicious' if reasons else 'normal'] += 1
    if src:
        source_counts[src] += 1
    return result


def packet_callback(packet):
    """Callback function to process each captured packet"""
    global last_status_update
    result = analyze_packet(packet)
    if not result:
        return

    log_packet(result)
    if result['suspicious']:
        suspicious_traffic.append(result)
        print_packet(result, suspicious=True)
    else:
        normal_traffic.append(result)
        if args.verbose:
            print_packet(result, suspicious=False)

    if time.time() - last_status_update > 5:
        last_status_update = time.time()
        update_status()


def print_packet(packet_data, suspicious=False):
    """Print packet information to console"""
    if suspicious:
        status = f"{ConsoleColors.ALERT}[ALERT]{ConsoleColors.RESET}"
        reason = f" - {', '.join(packet_data['reason'])}"
    else:
        status = f"{ConsoleColors.NORMAL}[NORMAL]{ConsoleColors.RESET}"
        reason = ""

    src = packet_data['src_ip'] or 'Unknown'
    dst = packet_data['dst_ip'] or 'Unknown'
    protocol = packet_data['protocol'] or 'Unknown'

    sys.stdout.write('\r' + ' ' * 80 + '\r')  # Clear the status line
    print(f"{packet_data['timestamp']} {status} {src} → {dst} ({protocol}){reason}")


def csv_row(packet_data):
    """Format one result as a list of CSV values"""
    return [
        packet_data['timestamp'],
        "SUSPICIOUS" if packet_data['suspicious'] else "NORMAL",
        packet_data['src_ip'] or 'Unknown',
        packet_data['dst_ip'] or 'Unknown',
        packet_data['protocol'] or 'Unknown',
        '; '.join(packet_data['reason']) or 'N/A',
    ]


def log_packet(packet_data, path=None):
    """Append one packet to the log file"""
    with open(path or args.log, 'a', newline='', encoding='utf-8') as log_file:
        csv.writer(log_file).writerow(csv_row(packet_data))


def start_log(path):
    """Create an empty log file with a header row"""
    with open(path, 'w', newline='', encoding='utf-8') as log_file:
        csv.writer(log_file).writerow(CSV_HEADER)


def update_status():
    """Update and display current status information"""
    total = packet_counts['total']
    suspicious = packet_counts['suspicious']
    normal = packet_counts['normal']

    # Clear previous line
    sys.stdout.write('\r' + ' ' * 80 + '\r')

    # Print status
    sys.stdout.write(f"Total packets: {total} | Suspicious: {suspicious} | Normal: {normal}")
    sys.stdout.flush()


def display_summary():
    """Display traffic summary and statistics"""
    print("\n\n" + "=" * 80)
    print(f"{ConsoleColors.HEADER}SINGULAR NIDS TRAFFIC SUMMARY{ConsoleColors.RESET}")
    print("=" * 80)

    total = packet_counts['total']
    suspicious = packet_counts['suspicious']
    normal = packet_counts['normal']

    print(f"\n{ConsoleColors.HEADER}Traffic Statistics:{ConsoleColors.RESET}")
    print(f"  Total packets captured: {total}")
    print(f"  Suspicious packets:     {suspicious} ({(suspicious/total*100) if total > 0 else 0:.2f}%)")
    print(f"  Normal packets:         {normal} ({(normal/total*100) if total > 0 else 0:.2f}%)")

    # Top 5 source IPs
    print(f"\n{ConsoleColors.HEADER}Top 5 Source IP Addresses:{ConsoleColors.RESET}")
    for ip, count in source_counts.most_common(5):
        print(f"  {ip}: {count} packets")

    # Display suspicious vs normal traffic table
    print(f"\n{ConsoleColors.HEADER}Traffic Classification Summary:{ConsoleColors.RESET}")
    print_traffic_table()


def print_traffic_table():
    """Print a formatted table of suspicious vs normal traffic"""
    # Prepare suspicious traffic table
    suspicious_table = []
    for packet in list(suspicious_traffic)[-10:]:  # Show only the last 10 entries
        suspicious_table.append([
            packet['timestamp'],
            packet['src_ip'] or 'Unknown',
            packet['dst_ip'] or 'Unknown',
            packet['protocol'] or 'Unknown',
            ', '.join(packet['reason']) if packet['reason'] else "Unknown"
        ])

    # Prepare normal traffic table
    normal_table = []
    for packet in list(normal_traffic)[-10:]:  # Show only the last 10 entries
        normal_table.append([
            packet['timestamp'],
            packet['src_ip'] or 'Unknown',
            packet['dst_ip'] or 'Unknown',
            packet['protocol'] or 'Unknown'
        ])

    # Print suspicious traffic table
    print(f"\n{ConsoleColors.ALERT}SUSPICIOUS TRAFFIC (Last 10 Entries):{ConsoleColors.RESET}")
    headers = ["Timestamp", "Source IP", "Destination IP", "Protocol", "Reason"]
    print(tabulate(suspicious_table, headers=headers, tablefmt="grid"))

    # Print normal traffic table if in verbose mode
    if args.verbose:
        print(f"\n{ConsoleColors.NORMAL}NORMAL TRAFFIC (Last 10 Entries):{ConsoleColors.RESET}")
        headers = ["Timestamp", "Source IP", "Destination IP", "Protocol"]
        print(tabulate(normal_table, headers=headers, tablefmt="grid"))


def save_report():
    """Save a report containing only the alerts"""
    with open(args.report, 'w', newline='', encoding='utf-8') as report_file:
        writer = csv.writer(report_file)
        writer.writerow(CSV_HEADER)
        for packet in suspicious_traffic:
            writer.writerow(csv_row(packet))
    print(f"\n{ConsoleColors.HEADER}[*] Report saved to {args.report}{ConsoleColors.RESET}")


def capture_traffic(interface=None, pcap_file=None):
    """Analyze live traffic, or packets from a saved capture file"""
    reset_state()
    start_log(args.log)
    source = f"file: {pcap_file}" if pcap_file else f"interface: {interface or 'default'}"
    print(f"{ConsoleColors.HEADER}[*] Analyzing {source} (Ctrl+C to stop){ConsoleColors.RESET}")

    try:
        if pcap_file:
            scapy.sniff(offline=pcap_file, prn=packet_callback, store=0)
        else:
            scapy.sniff(iface=interface, prn=packet_callback, store=0)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"\n{ConsoleColors.ALERT}[!] Error during capture: {e}{ConsoleColors.RESET}")
        return False

    display_summary()
    save_report()
    return True


def list_interfaces():
    """List available network interfaces"""
    print(f"{ConsoleColors.HEADER}Available Network Interfaces:{ConsoleColors.RESET}")
    for i, iface in enumerate(scapy.get_if_list(), 1):
        print(f"{i}. {iface}")
    print()


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description="SingularNIDS - A Hybrid Network Intrusion Detection System",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )

    parser.add_argument("-i", "--interface",
                        help="Network interface to capture traffic from")
    parser.add_argument("-f", "--file",
                        help="Read packets from a saved .pcap file instead of live traffic")
    parser.add_argument("-l", "--log", default=DEFAULT_LOG_FILE,
                        help="Log file to save all traffic")
    parser.add_argument("-r", "--report", default=DEFAULT_REPORT_FILE,
                        help="Report file to save the alerts")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable verbose output (show normal traffic)")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="List available network interfaces and exit")

    return parser.parse_args()


def main():
    """Main function"""
    global args

    # Print banner
    print_banner()

    # Parse arguments
    args = parse_arguments()

    # List interfaces if requested
    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    # Live capture needs administrator rights; reading a file does not
    if not args.file and not check_requirements():
        sys.exit(1)

    # Create output directory if it doesn't exist
    log_dir = os.path.dirname(args.log)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir)

    report_dir = os.path.dirname(args.report)
    if report_dir and not os.path.exists(report_dir):
        os.makedirs(report_dir)

    if not capture_traffic(args.interface, args.file):
        sys.exit(1)


if __name__ == "__main__":
    main()