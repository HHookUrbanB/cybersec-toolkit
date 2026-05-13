# 🔍 Advanced Network Packet Sniffer

A professional-grade, real-time network packet capture and analysis tool built with Scapy.

## Features

- **Multi-Protocol Capture**: HTTP, HTTPS/TLS, DNS, ARP, ICMP, FTP, Telnet, SMTP, and more
- **Credential Extraction**: Automatically detects and logs HTTP Basic Auth, FTP USER/PASS, Telnet sessions, and HTTP form POSTs
- **PCAP Recording**: Save all captured packets for offline analysis with Wireshark
- **Protocol Filtering**: BPF-based filtering by protocol, host, and port
- **IP Geolocation**: Real-time IP-to-location lookup using ip-api.com with caching
- **Colored Display**: Color-coded real-time terminal output with protocol-specific colors
- **Session Statistics**: Protocol breakdown, packet rates, and credential summary
- **DNS Tracking**: Automatic hostname resolution from observed DNS traffic

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                     NetworkSniffer                            │
│  ┌────────────┐  ┌──────────────────┐  ┌──────────────────┐ │
│  │  Scapy      │  │ Protocol         │  │ PCAP             │ │
│  │  Sniffing   │──│ Detection        │──│ Writer           │ │
│  │  Engine     │  │ (HTTP/DNS/ARP/..)│  │ (wrpcap)         │ │
│  └────────────┘  └──────────────────┘  └──────────────────┘ │
│        │                │                      │             │
│        ▼                ▼                      ▼             │
│  ┌────────────┐  ┌──────────────────┐  ┌──────────────────┐ │
│  │ BPF Filter │  │ Credential       │  │ GeoLocator       │ │
│  │ Builder    │  │ Extractor        │  │ (ip-api.com)     │ │
│  └────────────┘  └──────────────────┘  └──────────────────┘ │
│        │                │                      │             │
│        ▼                ▼                      ▼             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │              PacketDisplay (Colored Output)            │   │
│  └──────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────┘
```

## Installation

```bash
# Install dependencies
pip install scapy requests colorama

# On Linux, ensure libpcap is available
sudo apt install libpcap-dev   # Debian/Ubuntu
sudo yum install libpcap-devel # CentOS/RHEL
```

## Usage

### Basic Sniffing

```bash
# Capture all traffic on default interface
sudo python3 sniffer.py

# Capture on specific interface
sudo python3 sniffer.py -i eth0
```

### Protocol Filtering

```bash
# HTTP and DNS only
sudo python3 sniffer.py -p http dns

# FTP and Telnet (credential harvesting)
sudo python3 sniffer.py -p ftp telnet

# ARP and ICMP (network recon)
sudo python3 sniffer.py -p arp icmp
```

### Advanced Filtering

```bash
# Filter by host
sudo python3 sniffer.py --host 192.168.1.100

# Filter by port
sudo python3 sniffer.py --port 443

# Combine filters
sudo python3 sniffer.py -p http --host 10.0.0.5 --port 80
```

### PCAP Recording

```bash
# Save all captured packets
sudo python3 sniffer.py -w output.pcap

# Capture 1000 HTTP packets and save
sudo python3 sniffer.py -p http -c 1000 -w http_capture.pcap

# Open in Wireshark later
wireshark output.pcap
```

### Geolocation

```bash
# Enable IP geolocation
sudo python3 sniffer.py --geo

# Quiet mode with geolocation (only key protocols)
sudo python3 sniffer.py --geo -q
```

### Credential Harvesting

```bash
# Default credential log
sudo python3 sniffer.py -p http ftp telnet

# Custom credential log
sudo python3 sniffer.py --cred-log stolen_creds.log

# Credentials are logged to credentials.log automatically
cat credentials.log
```

### Output Options

```bash
# Quiet mode (only HTTP, FTP, Telnet, DNS)
sudo python3 sniffer.py -q

# Debug logging
sudo python3 sniffer.py --debug

# Log to file
sudo python3 sniffer.py --log-file sniffer.log

# List available interfaces
python3 sniffer.py --list-ifaces
```

## Command Reference

| Flag | Description |
|------|-------------|
| `-i, --interface` | Network interface (default: scapy default) |
| `-p, --protocols` | Protocols: http, https, dns, ftp, telnet, smtp, icmp, arp |
| `--host` | Filter by IP address |
| `--port` | Filter by port number |
| `-w, --pcap` | Save packets to PCAP file |
| `-c, --count` | Packet count limit (0=unlimited) |
| `--geo` | Enable IP geolocation |
| `-v, --verbose` | Verbose output (default) |
| `-q, --quiet` | Quiet mode (credentials + key protocols only) |
| `--debug` | Debug logging |
| `--log-file` | Application log file path |
| `--cred-log` | Credential log file path |
| `--list-ifaces` | List interfaces and exit |

## Output Example

```
  ╔═══════════════════════════════════════════════════════╗
  ║          Advanced Network Packet Sniffer v2.1.0       ║
  ╚═══════════════════════════════════════════════════════╝

  14:23:01.123 [  DNS] 192.168.1.100 → 8.8.8.8  Query: example.com
  14:23:01.145 [  DNS] 8.8.8.8 → 192.168.1.100  Response: 93.184.216.34
  14:23:01.200 [ HTTP] 192.168.1.100 → 93.184.216.34 [United States]  SYN → port 80
  14:23:01.210 [ HTTP] 93.184.216.34 → 192.168.1.100  SYN-ACK
  14:23:01.350 [  ARP] 192.168.1.1 → 192.168.1.100  192.168.1.1 is at aa:bb:cc:dd:ee:ff

  ⚠  CREDENTIAL FOUND: HTTP Basic Auth
     src: 192.168.1.100
     dst: 93.184.216.34
     username: admin
     password: hunter2
```

## Credential Extraction

The sniffer automatically detects credentials in:

| Protocol | Method | Detection |
|----------|--------|-----------|
| HTTP | Basic Auth | `Authorization: Basic <base64>` header |
| HTTP | Form POST | POST body with user/pass parameters |
| FTP | USER/PASS | FTP protocol commands |
| Telnet | Session | Telnet payload data (heuristic) |
| HTTP | Proxy Auth | `Proxy-Authorization` header |

## Security Notes

⚠️ **This tool is for authorized security testing and educational purposes only.**

- Only use on networks you own or have explicit written permission to test
- Capturing network traffic may be illegal without authorization
- Credential harvesting is strictly for authorized penetration testing
- Always follow responsible disclosure practices
- Review your local laws before use

## License

MIT License - For authorized testing only.
