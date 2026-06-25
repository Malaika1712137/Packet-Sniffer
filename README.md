# Python Packet Sniffer

A Python-based packet sniffer that captures live network traffic, parses IPv4/TCP/UDP/ICMP headers, flags suspicious behavior, and saves packet logs to a CSV file.

## Features

- Captures live packets using raw sockets
- Parses IPv4, TCP, UDP, and ICMP traffic
- Detects suspicious activity such as:
  - suspicious ports
  - unusual TCP flag combinations
  - very low TTL values
- Displays packets in the terminal
- Saves captured packets to `packets.csv`

## Project Structure

- `sniffer.py` - main entry point, socket setup, capture loop, CSV logging
- `parser.py` - parses Ethernet, IPv4, TCP, UDP, and ICMP headers
- `detector.py` - suspicious traffic detection logic
- `display.py` - terminal formatting and packet display
- `tests/test_parser.py` - unit tests for header parsing
- `tests/test_detector.py` - unit tests for detection rules

## How to Run

### Run tests

```bash
python -m unittest discover -s tests -p "test*.py" -v
```

### Run the sniffer

#### Windows
Open PowerShell or Command Prompt as **Administrator**:

```bash
python sniffer.py
```

#### Linux
Run with root privileges:

```bash
sudo python3 sniffer.py
```

### Optional flags

```bash
python sniffer.py --count 20
python sniffer.py --filter tcp
python sniffer.py --verbose
```

## CSV Output

Captured packets are saved to `packets.csv` with these columns:

- `timestamp` - when the packet was captured
- `protocol` - packet protocol such as TCP, UDP, ICMP, or RAW
- `source_ip` - sender IP address
- `source_port` - sender port
- `destination_ip` - receiver IP address
- `destination_port` - receiver port
- `ttl` - time to live value from the IP header
- `alerts` - detection messages for suspicious traffic

## Notes

- Raw sockets require Administrator or root privileges.
- On Linux, the sniffer captures Ethernet frames first.
- On Windows, the sniffer captures IP packets directly, so parsing starts at IPv4.
- Some traffic may appear as `RAW(...)` if it does not match TCP, UDP, or ICMP parsing rules.

## Learning Goals

This project was built to practice:

- low-level networking
- protocol parsing
- packet inspection
- basic threat detection
- Python modular design and testing
