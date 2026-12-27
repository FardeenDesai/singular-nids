# SingularNIDS

A network intrusion detection system in Python that analyzes live traffic or
saved capture files, and explains why each alert was raised.

![SingularNIDS showing alerts from the demo traffic](screenshots/log.png)

*The screenshot uses made-up demo traffic with reserved example addresses.*

## What it detects

| Method | Detects |
|---|---|
| Signatures | SQL injection, XSS, command injection, path traversal, default credentials |
| Behaviour | Port scans, SYN floods, ICMP floods, ARP spoofing |
| Lists | Suspicious ports, and any IP addresses you add |

## Quick demo

This works without administrator rights and sends nothing over the network.

    pip install -r requirements.txt
    python make_demo.py
    python singular_nids.py -f demo.pcap

For the window, run `python singular_nids_gui.py` and choose
**File > Open Capture File**. On Kali, install `python3-tk` first.

## Live monitoring

Linux:

    sudo python3 singular_nids.py -i eth0

Windows: install Npcap (https://npcap.com), open the terminal as Administrator, then run:

    python singular_nids.py

Useful options: `--list-interfaces`, `-v` to show normal traffic, `-f` to read a
capture file. Press Ctrl+C to stop.

## What changed in version 2

The first version was my Semester 2 minor project. In one real capture it marked
197 of 481 packets (41%) as suspicious, because the SQL injection rule matched
single characters such as `'` and `#`. Version 2:

- uses stricter patterns and decodes URLs before checking them
- skips payloads that are encrypted or look binary
- counts different destination ports within 10 seconds to find port scans
- counts SYN and ICMP packets sent to one target to find floods
- reads saved capture files and has a working graphical window
- includes automated tests

## Tests

    python -m unittest discover tests

The tests use generated packets. They are not a measure of real-world accuracy.

## Limitations

- Encrypted traffic cannot be inspected for attack patterns
- Each packet is checked separately, so an attack split across packets can be missed
- Slow or distributed scans can stay below the thresholds
- Pattern matching can still cause false alarms and miss new attacks
- It is a learning project, not for production use

## Responsible use

Use this only on networks you own or have permission to monitor. Do not share
log files or captures, because they contain real network activity.

## Credits

Original project: Fardeen Desai. Version 2 was developed with AI assistance (Claude).
