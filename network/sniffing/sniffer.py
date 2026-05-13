#!/usr/bin/env python3
"""
Advanced Network Packet Sniffer
================================
Real-time network packet capture and analysis tool using Scapy.

Features:
  - Captures HTTP, HTTPS (TLS), DNS, ARP, ICMP, TCP, UDP packets
  - Credential extraction (HTTP Basic Auth, FTP, Telnet)
  - PCAP file saving for offline analysis
  - Protocol-based filtering
  - IP geolocation (via ip-api.com)
  - Colored real-time terminal display
  - Session statistics and traffic summary

Dependencies:
  pip install scapy requests colorama

Usage:
  sudo python3 sniffer.py [options]

Author: CyberSec Toolkit
License: MIT (for authorized testing only)
"""

import argparse
import base64
import datetime
import json
import logging
import os
import signal
import sys
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

try:
    from scapy.all import (
        ARP, DNS, DNSQR, DNSRR, ICMP, IP, Raw, TCP, UDP,
        conf, get_if_list, sniff, wrpcap, Ether
    )
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    # Fallback: no colors
    class Fore:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = RESET = ""
    class Back:
        RED = BLACK = ""
    class Style:
        BRIGHT = DIM = RESET = ""

# ─── Constants ────────────────────────────────────────────────────────────────

VERSION = "2.1.0"
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
CREDENTIAL_LOG = "credentials.log"
MAX_GEO_CACHE = 500
PCAP_DEFAULT = "capture.pcap"

# Known sensitive ports
SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
}

# HTTP auth-related headers
AUTH_KEYWORDS = ["authorization", "proxy-authorization", "www-authenticate"]


# ─── Geolocation Cache ────────────────────────────────────────────────────────

class GeoLocator:
    """IP geolocation with in-memory caching to avoid API abuse."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and HAS_REQUESTS
        self.cache: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def lookup(self, ip: str) -> str:
        if not self.enabled or ip.startswith(("10.", "172.16.", "172.17.",
                                               "172.18.", "172.19.", "172.2",
                                               "172.3", "192.168.", "127.")):
            return "LAN/Private"

        with self._lock:
            if ip in self.cache:
                return self._format(self.cache[ip])

        try:
            resp = requests.get(f"http://ip-api.com/json/{ip}",
                                timeout=2, params={"fields": "status,country,city,isp"})
            data = resp.json()
            if data.get("status") == "success":
                with self._lock:
                    if len(self.cache) < MAX_GEO_CACHE:
                        self.cache[ip] = data
                return self._format(data)
        except Exception:
            pass
        return "Unknown"

    @staticmethod
    def _format(data: dict) -> str:
        parts = [data.get("country", "?")]
        if data.get("city"):
            parts.insert(0, data["city"])
        if data.get("isp"):
            parts.append(f"({data['isp']})")
        return ", ".join(parts)


# ─── Credential Extractor ─────────────────────────────────────────────────────

class CredentialExtractor:
    """Extracts credentials from captured packet payloads."""

    def __init__(self, log_file: str = CREDENTIAL_LOG):
        self.logger = logging.getLogger("credentials")
        handler = logging.FileHandler(log_file, encoding="utf-8")
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)
        self.found: List[dict] = []

    def check_http(self, pkt) -> Optional[dict]:
        """Extract HTTP Basic Auth and form-based credentials."""
        if not pkt.haslayer(Raw):
            return None
        try:
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
        except Exception:
            return None

        result = None
        src = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
        dport = pkt[TCP].dport if pkt.haslayer(TCP) else 0

        # HTTP Basic Auth
        for line in payload.split("\r\n"):
            lower = line.lower()
            if lower.startswith("authorization: basic "):
                try:
                    decoded = base64.b64decode(line.split(" ", 2)[2].strip()).decode()
                    user, _, passwd = decoded.partition(":")
                    result = {
                        "type": "HTTP Basic Auth",
                        "src": src, "dst": dst, "port": dport,
                        "username": user, "password": passwd,
                    }
                except Exception:
                    pass
            elif lower.startswith("proxy-authorization: basic "):
                try:
                    decoded = base64.b64decode(line.split(" ", 2)[2].strip()).decode()
                    user, _, passwd = decoded.partition(":")
                    result = {
                        "type": "Proxy Basic Auth",
                        "src": src, "dst": dst, "port": dport,
                        "username": user, "password": passwd,
                    }
                except Exception:
                    pass

        # Form-based POST credentials
        if result is None and payload.startswith("POST "):
            body = payload.split("\r\n\r\n", 1)
            if len(body) == 2:
                for param in body[1].split("&"):
                    key_val = param.split("=", 1)
                    if len(key_val) == 2:
                        key_lower = key_val[0].lower()
                        if any(k in key_lower for k in ("user", "login", "email", "pass")):
                            result = {
                                "type": "HTTP Form POST",
                                "src": src, "dst": dst, "port": dport,
                                "data": body[1][:200],
                            }
                            break

        if result:
            self._log(result)
        return result

    def check_ftp(self, pkt) -> Optional[dict]:
        """Extract FTP USER/PASS commands."""
        if not pkt.haslayer(Raw) or not pkt.haslayer(TCP):
            return None
        try:
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
        except Exception:
            return None

        src = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst = pkt[IP].dst if pkt.haslayer(IP) else "?"

        result = None
        if payload.upper().startswith("USER "):
            result = {
                "type": "FTP Username",
                "src": src, "dst": dst,
                "username": payload[5:].strip(),
            }
        elif payload.upper().startswith("PASS "):
            result = {
                "type": "FTP Password",
                "src": src, "dst": dst,
                "password": payload[5:].strip(),
            }

        if result:
            self._log(result)
        return result

    def check_telnet(self, pkt) -> Optional[dict]:
        """Extract Telnet login data (username/password patterns)."""
        if not pkt.haslayer(Raw) or not pkt.haslayer(TCP):
            return None
        try:
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
        except Exception:
            return None

        if not payload or len(payload) > 100:
            return None

        src = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst = pkt[IP].dst if pkt.haslayer(IP) else "?"

        # Telnet negotiation bytes start with 0xFF
        if payload and ord(payload[0]) == 0xFF:
            return None

        result = {
            "type": "Telnet Data",
            "src": src, "dst": dst,
            "data": repr(payload[:80]),
        }
        self._log(result)
        return result

    def _log(self, data: dict):
        data["timestamp"] = datetime.datetime.now().isoformat()
        self.found.append(data)
        self.logger.warning("CREDENTIAL FOUND: %s", json.dumps(data))


# ─── Packet Display ───────────────────────────────────────────────────────────

class PacketDisplay:
    """Colored real-time packet display with statistics."""

    PROTO_COLORS = {
        "HTTP": Fore.GREEN,
        "HTTPS": Fore.YELLOW,
        "DNS": Fore.CYAN,
        "ARP": Fore.MAGENTA,
        "ICMP": Fore.BLUE,
        "TCP": Fore.WHITE,
        "UDP": Fore.WHITE,
        "FTP": Fore.RED,
        "TELNET": Fore.RED,
        "SMTP": Fore.YELLOW,
        "OTHER": Fore.WHITE,
    }

    CRED_COLOR = Fore.RED + Style.BRIGHT

    def __init__(self, verbose: bool = True, quiet: bool = False):
        self.verbose = verbose
        self.quiet = quiet
        self.stats: Dict[str, int] = defaultdict(int)
        self.packet_count = 0
        self.start_time = time.time()
        self._lock = threading.Lock()
        self.credentials_found = 0

    def print_banner(self):
        banner = f"""{Fore.CYAN}{Style.BRIGHT}
  ╔═══════════════════════════════════════════════════════╗
  ║          Advanced Network Packet Sniffer v{VERSION}       ║
  ║                  CyberSec Toolkit                     ║
  ╚═══════════════════════════════════════════════════════╝{Style.RESET}
"""
        print(banner)

    def display_packet(self, proto: str, src: str, dst: str,
                       info: str = "", geo_src: str = "", geo_dst: str = ""):
        with self._lock:
            self.packet_count += 1
            self.stats[proto] += 1

            if self.quiet and proto not in ("HTTP", "FTP", "TELNET", "DNS"):
                return

            color = self.PROTO_COLORS.get(proto, Fore.WHITE)
            ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
            count = self.packet_count

            geo_s = f" [{geo_src}]" if geo_src and self.verbose else ""
            geo_d = f" [{geo_dst}]" if geo_dst and self.verbose else ""

            line = (f"  {Style.DIM}{ts}{Style.RESET} "
                    f"{color}{Style.BRIGHT}[{proto:>5}]{Style.RESET} "
                    f"{src}{geo_s} → {dst}{geo_d}  "
                    f"{info}")

            print(line)

    def display_credential(self, cred: dict):
        with self._lock:
            self.credentials_found += 1
        print(f"\n  {self.CRED_COLOR}⚠  CREDENTIAL FOUND: {cred.get('type', 'Unknown')}{Style.RESET}")
        for k, v in cred.items():
            if k not in ("type", "timestamp"):
                print(f"     {Fore.YELLOW}{k}: {Fore.WHITE}{v}")
        print()

    def display_stats(self):
        elapsed = time.time() - self.start_time
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'═' * 55}")
        print(f"  Session Statistics")
        print(f"{'═' * 55}{Style.RESET}")
        print(f"  Duration:     {elapsed:.1f}s")
        print(f"  Total pkts:   {self.packet_count}")
        print(f"  Credentials:  {Fore.RED}{self.credentials_found}{Style.RESET}")
        print(f"  Pkt/sec:      {self.packet_count / max(elapsed, 1):.1f}")
        print()
        for proto, count in sorted(self.stats.items(), key=lambda x: -x[1]):
            color = self.PROTO_COLORS.get(proto, Fore.WHITE)
            bar_len = min(count * 30 // max(self.packet_count, 1), 40)
            bar = "█" * bar_len
            print(f"  {color}{proto:>6}{Style.RESET}: {count:>6}  {color}{bar}{Style.RESET}")
        print(f"{Fore.CYAN}{'═' * 55}{Style.RESET}\n")


# ─── Main Sniffer Engine ──────────────────────────────────────────────────────

class NetworkSniffer:
    """
    Core packet sniffer engine with protocol analysis,
    credential extraction, and PCAP recording.
    """

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.display = PacketDisplay(verbose=args.verbose, quiet=args.quiet)
        self.credentials = CredentialExtractor(args.cred_log)
        self.geo = GeoLocator(enabled=args.geolocation)
        self.running = False
        self.packets: list = []
        self._lock = threading.Lock()
        self._seen_tcp: Set[Tuple] = set()
        self.dns_cache: Dict[str, str] = {}

        # Set up logging
        logging.basicConfig(
            level=logging.DEBUG if args.debug else logging.INFO,
            format=LOG_FORMAT,
            filename=args.log_file if args.log_file else None,
        )
        self.logger = logging.getLogger("sniffer")

    def _build_filter(self) -> str:
        """Build BPF filter string from arguments."""
        filters = []
        if self.args.protocols:
            proto_map = {
                "http": "tcp port 80",
                "https": "tcp port 443",
                "dns": "udp port 53",
                "ftp": "tcp port 21",
                "telnet": "tcp port 23",
                "smtp": "tcp port 25",
                "icmp": "icmp",
                "arp": "arp",
            }
            for p in self.args.protocols:
                if p.lower() in proto_map:
                    filters.append(proto_map[p.lower()])
        if self.args.host:
            filters.append(f"host {self.args.host}")
        if self.args.port:
            filters.append(f"port {self.args.port}")
        return " or ".join(filters) if filters else ""

    def _resolve_dns(self, pkt) -> str:
        """Track DNS responses for IP → hostname resolution."""
        if pkt.haslayer(DNS) and pkt[DNS].qr == 1:  # Response
            for i in range(pkt[DNS].ancount):
                try:
                    rr = pkt[DNS].an[i]
                    if hasattr(rr, 'rdata') and hasattr(rr, 'rrname'):
                        name = rr.rrname.decode() if isinstance(rr.rrname, bytes) else str(rr.rrname)
                        rdata = rr.rdata if isinstance(rr.rdata, str) else str(rr.rdata)
                        self.dns_cache[rdata.rstrip(".")] = name.rstrip(".")
                except Exception:
                    pass
        return ""

    def _get_hostname(self, ip: str) -> str:
        return self.dns_cache.get(ip, "")

    def _process_packet(self, pkt):
        """Main packet processing callback."""
        with self._lock:
            self.packets.append(pkt)

        # DNS tracking (always, for name resolution)
        self._resolve_dns(pkt)

        proto = "OTHER"
        src = dst = "?"
        info = ""
        geo_src = geo_dst = ""

        # ── ARP ────────────────────────────────────────────
        if pkt.haslayer(ARP):
            proto = "ARP"
            a = pkt[ARP]
            if a.op == 1:  # Request
                src = a.psrc
                dst = a.pdst
                info = "Who has {dst}? Tell {src}".format(dst=a.pdst, src=a.psrc)
            elif a.op == 2:  # Reply
                src = a.psrc
                dst = a.pdst
                host = self._get_hostname(a.psrc)
                info = f"{a.psrc} is at {a.hwsrc}"
                if host:
                    info += f" ({host})"

        # ── DNS ────────────────────────────────────────────
        elif pkt.haslayer(DNS):
            proto = "DNS"
            dns = pkt[DNS]
            if dns.qr == 0:  # Query
                src = pkt[IP].src
                dst = pkt[IP].dst
                try:
                    qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
                    info = f"Query: {qname}"
                except Exception:
                    info = "Query: (parse error)"
            else:  # Response
                src = pkt[IP].src
                dst = pkt[IP].dst
                answers = []
                for i in range(dns.ancount):
                    try:
                        rr = dns.an[i]
                        rdata = rr.rdata if isinstance(rr.rdata, str) else str(rr.rdata)
                        answers.append(rdata)
                    except Exception:
                        pass
                info = f"Response: {', '.join(answers[:3])}" if answers else "Response: (empty)"

        # ── ICMP ───────────────────────────────────────────
        elif pkt.haslayer(ICMP) and pkt.haslayer(IP):
            proto = "ICMP"
            src = pkt[IP].src
            dst = pkt[IP].dst
            icmp_type = pkt[ICMP].type
            type_names = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
            info = type_names.get(icmp_type, f"Type {icmp_type}")

        # ── TCP/UDP with port-based protocol detection ─────
        elif pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst

            if pkt.haslayer(TCP):
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                flags = pkt[TCP].flags
                flag_str = str(flags)

                # Determine application protocol
                port = dport if dport in SENSITIVE_PORTS else sport
                proto = SENSITIVE_PORTS.get(port, "TCP")

                # Credential checks
                cred = None
                if dport == 80 or sport == 80:
                    proto = "HTTP"
                    cred = self.credentials.check_http(pkt)
                elif dport == 21 or sport == 21:
                    proto = "FTP"
                    cred = self.credentials.check_ftp(pkt)
                elif dport == 23 or sport == 23:
                    proto = "TELNET"
                    cred = self.credentials.check_telnet(pkt)

                if cred:
                    self.display.display_credential(cred)

                # Track new connections
                if flags == "S":  # SYN
                    host = self._get_hostname(dst)
                    info = f"SYN → port {dport}"
                    if host:
                        info += f" ({host})"
                elif flags == "SA":
                    info = "SYN-ACK"
                elif pkt.haslayer(Raw):
                    try:
                        payload_preview = pkt[Raw].load[:60].decode("utf-8", errors="replace")
                        info = payload_preview.replace("\r\n", " | ").replace("\n", " ")
                    except Exception:
                        info = "encrypted/payload"
                else:
                    info = f"Flags: {flag_str}"

            elif pkt.haslayer(UDP):
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
                port = dport if dport in SENSITIVE_PORTS else sport
                proto = SENSITIVE_PORTS.get(port, "UDP")
                info = f"{sport} → {dport}"

        else:
            return  # Skip non-IP, non-ARP

        # Geolocation
        if self.args.geolocation and src != "?" and dst != "?":
            geo_src = self.geo.lookup(src)
            geo_dst = self.geo.lookup(dst)

        self.display.display_packet(proto, src, dst, info, geo_src, geo_dst)

    def start(self):
        """Start the sniffer."""
        self.display.print_banner()
        self.running = True

        bpf = self._build_filter()
        iface = self.args.interface

        print(f"  {Fore.GREEN}Interface:{Style.RESET}  {iface or 'default'}")
        print(f"  {Fore.GREEN}Filter:{Style.RESET}     {bpf or 'none (all traffic)'}")
        print(f"  {Fore.GREEN}PCAP:{Style.RESET}       {self.args.pcap or 'disabled'}")
        print(f"  {Fore.GREEN}Geolocation:{Style.RESET} {'enabled' if self.args.geolocation else 'disabled'}")
        print(f"  {Fore.GREEN}Count:{Style.RESET}      {self.args.count or 'unlimited'}")
        print(f"\n  {Fore.YELLOW}Press Ctrl+C to stop...{Style.RESET}\n")

        # Signal handler
        def _stop(sig, frame):
            self.running = False
            print(f"\n  {Fore.YELLOW}Stopping sniffer...{Style.RESET}")
        signal.signal(signal.SIGINT, _stop)

        try:
            sniff(
                iface=iface,
                filter=bpf if bpf else None,
                prn=self._process_packet,
                store=False,
                count=self.args.count if self.args.count else 0,
                stop_filter=lambda _: not self.running,
            )
        except PermissionError:
            print(f"\n  {Fore.RED}[!] Permission denied. Run with sudo/root.{Style.RESET}")
            sys.exit(1)
        except Exception as e:
            print(f"\n  {Fore.RED}[!] Error: {e}{Style.RESET}")
            self.logger.error("Sniffing error: %s", e, exc_info=True)

        # Save PCAP
        if self.args.pcap and self.packets:
            pcap_path = self.args.pcap
            print(f"\n  {Fore.GREEN}Saving {len(self.packets)} packets to {pcap_path}...{Style.RESET}")
            try:
                wrpcap(pcap_path, self.packets)
                print(f"  {Fore.GREEN}✓ PCAP saved successfully.{Style.RESET}")
            except Exception as e:
                print(f"  {Fore.RED}[!] PCAP save error: {e}{Style.RESET}")

        self.display.display_stats()

        if self.credentials.found:
            print(f"  {Fore.RED}{Style.BRIGHT}⚠  {len(self.credentials.found)} credential(s) captured!{Style.RESET}")
            print(f"  {Fore.RED}   See: {self.args.cred_log}{Style.RESET}\n")


# ─── CLI Argument Parsing ─────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"Advanced Network Packet Sniffer v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Sniff all traffic on default interface
  sudo python3 sniffer.py

  # Sniff HTTP and DNS traffic only
  sudo python3 sniffer.py -p http dns

  # Sniff with PCAP output and geolocation
  sudo python3 sniffer.py -w capture.pcap --geo

  # Filter by host and port
  sudo python3 sniffer.py --host 192.168.1.100 --port 80

  # Capture 500 packets quietly (credentials only)
  sudo python3 sniffer.py -c 500 -q --geo

  # List available interfaces
  python3 sniffer.py --list-ifaces
"""
    )

    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface (default: scapy default)")
    parser.add_argument("-p", "--protocols", nargs="+",
                        choices=["http", "https", "dns", "ftp", "telnet", "smtp", "icmp", "arp"],
                        help="Protocols to capture")
    parser.add_argument("--host", help="Filter by IP address")
    parser.add_argument("--port", type=int, help="Filter by port number")
    parser.add_argument("-w", "--pcap", default=None, metavar="FILE",
                        help=f"Save packets to PCAP file")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0=unlimited)")
    parser.add_argument("--geo", dest="geolocation", action="store_true",
                        help="Enable IP geolocation (requires requests)")
    parser.add_argument("-v", "--verbose", action="store_true", default=True,
                        help="Verbose output (default)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Quiet mode: only show credentials and key protocols")
    parser.add_argument("--debug", action="store_true",
                        help="Enable debug logging")
    parser.add_argument("--log-file", metavar="FILE",
                        help="Write log to file")
    parser.add_argument("--cred-log", default=CREDENTIAL_LOG, metavar="FILE",
                        help=f"Credential log file (default: {CREDENTIAL_LOG})")
    parser.add_argument("--list-ifaces", action="store_true",
                        help="List available network interfaces and exit")

    return parser.parse_args()


# ─── Entry Point ──────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    if args.list_ifaces:
        print("\nAvailable interfaces:")
        for iface in get_if_list():
            print(f"  - {iface}")
        print()
        sys.exit(0)

    if os.geteuid() != 0 if hasattr(os, 'geteuid') else False:
        print(f"  {Fore.YELLOW}[!] Warning: May require root/admin privileges for raw sockets.{Style.RESET}")

    sniffer = NetworkSniffer(args)
    sniffer.start()


if __name__ == "__main__":
    main()
