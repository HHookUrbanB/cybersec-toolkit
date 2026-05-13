#!/usr/bin/env python3
"""
🛡️ Lightweight IDS | 轻量级入侵检测系统
Author: Henry
Real-time network monitoring with threat detection
"""

import socket
import struct
import threading
import time
import json
import os
from collections import defaultdict
from datetime import datetime, timedelta

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''

# ─────────────────────────────────────────────────────────────
# Threat Database
# ─────────────────────────────────────────────────────────────

class ThreatDB:
    """In-memory threat database with persistence"""

    def __init__(self, db_file=None):
        self.db_file = db_file
        self.lock = threading.Lock()
        self.alerts = []
        self.blocked_ips = set()
        self.stats = {
            'total_packets': 0,
            'alerts': 0,
            'blocked': 0,
            'start_time': datetime.now().isoformat(),
        }
        if db_file and os.path.exists(db_file):
            self._load()

    def _load(self):
        try:
            with open(self.db_file, 'r') as f:
                data = json.load(f)
                self.alerts = data.get('alerts', [])
                self.blocked_ips = set(data.get('blocked_ips', []))
        except:
            pass

    def save(self):
        if self.db_file:
            with open(self.db_file, 'w') as f:
                json.dump({
                    'alerts': self.alerts[-1000:],  # Keep last 1000
                    'blocked_ips': list(self.blocked_ips),
                    'stats': self.stats,
                }, f, indent=2)

    def add_alert(self, alert):
        with self.lock:
            alert['timestamp'] = datetime.now().isoformat()
            self.alerts.append(alert)
            self.stats['alerts'] += 1

    def block_ip(self, ip):
        with self.lock:
            self.blocked_ips.add(ip)
            self.stats['blocked'] += 1

    def is_blocked(self, ip):
        return ip in self.blocked_ips


# ─────────────────────────────────────────────────────────────
# Packet Parser
# ─────────────────────────────────────────────────────────────

class PacketParser:
    """Parse raw network packets"""

    @staticmethod
    def parse_ethernet(data):
        if len(data) < 14:
            return None
        dest_mac = ':'.join(f'{b:02x}' for b in data[0:6])
        src_mac = ':'.join(f'{b:02x}' for b in data[6:12])
        proto = struct.unpack('!H', data[12:14])[0]
        return {
            'dest_mac': dest_mac,
            'src_mac': src_mac,
            'protocol': proto,
            'data': data[14:],
        }

    @staticmethod
    def parse_ip(data):
        if len(data) < 20:
            return None
        version_ihl = data[0]
        ihl = (version_ihl & 15) * 4
        ttl = data[8]
        protocol = data[9]
        src_ip = socket.inet_ntoa(data[12:16])
        dest_ip = socket.inet_ntoa(data[16:20])
        total_length = struct.unpack('!H', data[2:4])[0]
        return {
            'version': version_ihl >> 4,
            'ihl': ihl,
            'ttl': ttl,
            'protocol': protocol,
            'src_ip': src_ip,
            'dest_ip': dest_ip,
            'total_length': total_length,
            'data': data[ihl:],
        }

    @staticmethod
    def parse_tcp(data):
        if len(data) < 20:
            return None
        src_port = struct.unpack('!H', data[0:2])[0]
        dest_port = struct.unpack('!H', data[2:4])[0]
        seq = struct.unpack('!I', data[4:8])[0]
        ack = struct.unpack('!I', data[8:12])[0]
        offset = (data[12] >> 4) * 4
        flags = data[13]
        window = struct.unpack('!H', data[14:16])[0]
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'seq': seq,
            'ack': ack,
            'flags': flags,
            'syn': bool(flags & 0x02),
            'ack_flag': bool(flags & 0x10),
            'fin': bool(flags & 0x01),
            'rst': bool(flags & 0x04),
            'psh': bool(flags & 0x08),
            'window': window,
            'data': data[offset:],
        }

    @staticmethod
    def parse_udp(data):
        if len(data) < 8:
            return None
        src_port = struct.unpack('!H', data[0:2])[0]
        dest_port = struct.unpack('!H', data[2:4])[0]
        length = struct.unpack('!H', data[4:6])[0]
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'length': length,
            'data': data[8:],
        }

    @staticmethod
    def parse_dns(data):
        if len(data) < 12:
            return None
        try:
            transaction_id = struct.unpack('!H', data[0:2])[0]
            flags = struct.unpack('!H', data[2:4])[0]
            questions = struct.unpack('!H', data[4:6])[0]
            is_response = bool(flags & 0x8000)

            # Parse query name
            offset = 12
            name_parts = []
            while offset < len(data):
                length = data[offset]
                if length == 0:
                    offset += 1
                    break
                if length >= 192:  # Compression pointer
                    offset += 2
                    break
                offset += 1
                name_parts.append(data[offset:offset + length].decode('utf-8', errors='ignore'))
                offset += length

            return {
                'transaction_id': transaction_id,
                'is_response': is_response,
                'questions': questions,
                'query': '.'.join(name_parts),
            }
        except:
            return None


# ─────────────────────────────────────────────────────────────
# Detection Engines
# ─────────────────────────────────────────────────────────────

class DetectionEngine:
    """Core detection algorithms"""

    def __init__(self, db, config):
        self.db = db
        self.config = config
        self.lock = threading.Lock()

        # Tracking structures
        self.syn_tracker = defaultdict(list)        # IP -> [timestamps]
        self.port_scan_tracker = defaultdict(set)   # IP -> {ports}
        self.dns_tracker = defaultdict(list)         # IP -> [query lengths]
        self.arp_table = {}                          # IP -> MAC
        self.connection_tracker = defaultdict(int)   # IP -> count
        self.alert_cooldown = {}                     # (type, IP) -> last_alert_time

    def _should_alert(self, alert_type, ip, cooldown=60):
        key = (alert_type, ip)
        now = datetime.now()
        last = self.alert_cooldown.get(key)
        if last and (now - last).seconds < cooldown:
            return False
        self.alert_cooldown[key] = now
        return True

    def check_syn_flood(self, src_ip, tcp):
        """Detect SYN flood attacks"""
        if not tcp['syn'] or tcp['ack_flag']:
            return False

        now = time.time()
        with self.lock:
            self.syn_tracker[src_ip].append(now)
            # Clean old entries (keep last 10 seconds)
            self.syn_tracker[src_ip] = [
                t for t in self.syn_tracker[src_ip] if now - t < 10
            ]
            count = len(self.syn_tracker[src_ip])

        threshold = self.config.get('syn_flood_threshold', 100)
        if count > threshold and self._should_alert('SYN_FLOOD', src_ip):
            alert = {
                'type': 'SYN FLOOD',
                'severity': 'HIGH',
                'src_ip': src_ip,
                'detail': f'{count} SYN packets in 10 seconds (threshold: {threshold})',
            }
            self.db.add_alert(alert)
            return True
        return False

    def check_port_scan(self, src_ip, dest_port):
        """Detect port scanning"""
        with self.lock:
            self.port_scan_tracker[src_ip].add(dest_port)
            ports = len(self.port_scan_tracker[src_ip])

        threshold = self.config.get('port_scan_threshold', 20)
        if ports > threshold and self._should_alert('PORT_SCAN', src_ip):
            alert = {
                'type': 'PORT SCAN',
                'severity': 'MEDIUM',
                'src_ip': src_ip,
                'detail': f'Scanned {ports} different ports (threshold: {threshold})',
            }
            self.db.add_alert(alert)
            return True
        return False

    def check_arp_spoof(self, src_ip, src_mac):
        """Detect ARP spoofing"""
        with self.lock:
            if src_ip in self.arp_table:
                if self.arp_table[src_ip] != src_mac:
                    if self._should_alert('ARP_SPOOF', src_ip):
                        alert = {
                            'type': 'ARP SPOOFING',
                            'severity': 'CRITICAL',
                            'src_ip': src_ip,
                            'detail': f'IP {src_ip} changed MAC: {self.arp_table[src_ip]} -> {src_mac}',
                        }
                        self.db.add_alert(alert)
                        self.arp_table[src_ip] = src_mac
                        return True
            else:
                self.arp_table[src_ip] = src_mac
        return False

    def check_dns_tunnel(self, src_ip, dns_data):
        """Detect potential DNS tunneling"""
        if not dns_data or not dns_data.get('query'):
            return False

        query = dns_data['query']
        query_len = len(query)

        with self.lock:
            self.dns_tracker[src_ip].append(query_len)
            # Keep last 50 queries
            self.dns_tracker[src_ip] = self.dns_tracker[src_ip][-50:]
            avg_len = sum(self.dns_tracker[src_ip]) / len(self.dns_tracker[src_ip])

        # DNS tunnel indicators: long subdomains, high entropy, many queries
        threshold = self.config.get('dns_tunnel_threshold', 50)
        if avg_len > threshold and len(self.dns_tracker[src_ip]) > 10:
            if self._should_alert('DNS_TUNNEL', src_ip):
                alert = {
                    'type': 'DNS TUNNELING',
                    'severity': 'HIGH',
                    'src_ip': src_ip,
                    'detail': f'Avg query length: {avg_len:.1f} chars, {len(self.dns_tracker[src_ip])} recent queries',
                }
                self.db.add_alert(alert)
                return True

        # Check for hex/encoded subdomains
        parts = query.split('.')
        for part in parts[:-1]:  # Skip TLD
            if len(part) > 20 and all(c in '0123456789abcdef' for c in part.lower()):
                if self._should_alert('DNS_TUNNEL', src_ip):
                    alert = {
                        'type': 'DNS TUNNELING (Hex)',
                        'severity': 'HIGH',
                        'src_ip': src_ip,
                        'detail': f'Suspicious hex subdomain: {query}',
                    }
                    self.db.add_alert(alert)
                    return True

        return False

    def check_connection_flood(self, src_ip):
        """Detect connection flooding"""
        with self.lock:
            self.connection_tracker[src_ip] += 1
            count = self.connection_tracker[src_ip]

        threshold = self.config.get('connection_threshold', 200)
        if count > threshold and self._should_alert('CONN_FLOOD', src_ip):
            alert = {
                'type': 'CONNECTION FLOOD',
                'severity': 'HIGH',
                'src_ip': src_ip,
                'detail': f'{count} connections (threshold: {threshold})',
            }
            self.db.add_alert(alert)
            return True
        return False

    def check_suspicious_port(self, dest_port):
        """Check for traffic to suspicious ports"""
        suspicious_ports = {
            4444: 'Metasploit default',
            5555: 'Android debug',
            31337: 'Back Orifice',
            12345: 'NetBus',
            27374: 'Sub7',
            6667: 'IRC (C2 common)',
            8080: 'Proxy (often misused)',
            9999: 'Common backdoor',
        }
        if dest_port in suspicious_ports:
            return suspicious_ports[dest_port]
        return None


# ─────────────────────────────────────────────────────────────
# Main IDS Class
# ─────────────────────────────────────────────────────────────

class IntrusionDetectionSystem:
    """Lightweight Intrusion Detection System"""

    PROTOCOL_MAP = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}

    def __init__(self, interface=None, config=None, db_file='ids_threats.json'):
        self.interface = interface
        self.config = config or {
            'syn_flood_threshold': 100,
            'port_scan_threshold': 20,
            'dns_tunnel_threshold': 50,
            'connection_threshold': 200,
            'auto_block': False,
        }
        self.db = ThreatDB(db_file)
        self.engine = DetectionEngine(self.db, self.config)
        self.parser = PacketParser()
        self.running = False
        self.stats = defaultdict(int)
        self.lock = threading.Lock()

    def _log(self, msg, color='WHITE'):
        timestamp = datetime.now().strftime('%H:%M:%S')
        if HAS_COLOR:
            c = getattr(Fore, color, '')
            print(f"{Fore.WHITE}[{timestamp}] {c}{msg}{Style.RESET_ALL}")
        else:
            print(f"[{timestamp}] {msg}")

    def _alert_log(self, alert):
        severity_colors = {
            'LOW': 'GREEN',
            'MEDIUM': 'YELLOW',
            'HIGH': 'RED',
            'CRITICAL': 'MAGENTA',
        }
        color = severity_colors.get(alert.get('severity', 'MEDIUM'), 'RED')
        self._log(f"🚨 ALERT [{alert['severity']}] {alert['type']}", color)
        self._log(f"   Source: {alert.get('src_ip', 'N/A')}", 'YELLOW')
        self._log(f"   Detail: {alert.get('detail', 'N/A')}", 'WHITE')

    def _process_packet(self, data):
        """Process a single packet"""
        with self.lock:
            self.stats['total_packets'] += 1

        # Parse Ethernet
        eth = self.parser.parse_ethernet(data)
        if not eth or eth['protocol'] != 0x0800:  # IPv4 only
            # Check ARP
            if eth and eth['protocol'] == 0x0806:
                self._process_arp(eth['data'])
            return

        # Parse IP
        ip = self.parser.parse_ip(eth['data'])
        if not ip:
            return

        src_ip = ip['src_ip']
        dest_ip = ip['dest_ip']
        proto = ip['protocol']

        with self.lock:
            self.stats[f'proto_{proto}'] += 1

        # Skip if blocked
        if self.db.is_blocked(src_ip):
            with self.lock:
                self.stats['blocked_packets'] += 1
            return

        # Check connection flood
        self.engine.check_connection_flood(src_ip)

        # TCP processing
        if proto == 6:  # TCP
            tcp = self.parser.parse_tcp(ip['data'])
            if tcp:
                self._process_tcp(src_ip, dest_ip, tcp, ip)

        # UDP processing
        elif proto == 17:  # UDP
            udp = self.parser.parse_udp(ip['data'])
            if udp:
                self._process_udp(src_ip, dest_ip, udp)

    def _process_arp(self, data):
        """Process ARP packets"""
        if len(data) < 28:
            return
        try:
            src_mac = ':'.join(f'{b:02x}' for b in data[8:14])
            src_ip = socket.inet_ntoa(data[14:18])
            self.engine.check_arp_spoof(src_ip, src_mac)
        except:
            pass

    def _process_tcp(self, src_ip, dest_ip, tcp, ip):
        """Process TCP packets"""
        dest_port = tcp['dest_port']
        src_port = tcp['src_port']

        # SYN flood detection
        if self.engine.check_syn_flood(src_ip, tcp):
            self._log(f"⚡ SYN Flood detected from {src_ip}", 'RED')

        # Port scan detection
        if tcp['syn'] and not tcp['ack_flag']:
            if self.engine.check_port_scan(src_ip, dest_port):
                self._log(f"🔍 Port scan detected from {src_ip}", 'YELLOW')

        # Suspicious port
        suspicious = self.engine.check_suspicious_port(dest_port)
        if suspicious:
            self._log(f"⚠️  Suspicious port {dest_port} ({suspicious}) from {src_ip}", 'YELLOW')

        # Count by service
        service_ports = {80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 21: 'FTP',
                        23: 'TELNET', 25: 'SMTP', 53: 'DNS', 3306: 'MySQL',
                        3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis'}
        service = service_ports.get(dest_port, 'OTHER')
        with self.lock:
            self.stats[f'service_{service}'] += 1

    def _process_udp(self, src_ip, dest_ip, udp):
        """Process UDP packets"""
        # DNS analysis
        if udp['dest_port'] == 53 and len(udp['data']) > 12:
            dns = self.parser.parse_dns(udp['data'])
            if dns and not dns['is_response']:
                if self.engine.check_dns_tunnel(src_ip, dns):
                    self._log(f"🕳️  DNS tunneling detected from {src_ip}: {dns.get('query', 'N/A')}", 'RED')

    def start(self):
        """Start the IDS"""
        print(f"\n{'='*60}")
        print(f"🛡️  Intrusion Detection System")
        print(f"{'='*60}")
        print(f"  Interface : {self.interface or 'Default'}")
        print(f"  Auto Block: {'ON' if self.config.get('auto_block') else 'OFF'}")
        print(f"  DB File   : {self.db.db_file}")
        print(f"  Started   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}\n")
        print(f"[*] Monitoring network traffic... Press Ctrl+C to stop\n")

        self.running = True

        try:
            # Create raw socket
            if os.name == 'nt':  # Windows
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((socket.gethostbyname(socket.gethostname()), 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:  # Linux
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))

            while self.running:
                data, addr = s.recvfrom(65535)
                self._process_packet(data)

                # Periodic stats
                if self.stats['total_packets'] % 1000 == 0:
                    self._print_stats()

        except KeyboardInterrupt:
            self._log("\n[*] Stopping IDS...", 'YELLOW')
        except PermissionError:
            self._log("[-] Permission denied. Run as Administrator/root.", 'RED')
        except Exception as e:
            self._log(f"[-] Error: {e}", 'RED')
        finally:
            self.running = False
            self._print_stats()
            self.db.save()
            self._log("[+] Threat database saved.", 'GREEN')

    def _print_stats(self):
        print(f"\n{'─'*40}")
        print(f"📊 Statistics:")
        print(f"  Total Packets : {self.stats['total_packets']}")
        print(f"  TCP           : {self.stats.get('proto_6', 0)}")
        print(f"  UDP           : {self.stats.get('proto_17', 0)}")
        print(f"  ICMP          : {self.stats.get('proto_1', 0)}")
        print(f"  Alerts        : {self.db.stats['alerts']}")
        print(f"  Blocked IPs   : {len(self.db.blocked_ips)}")
        print(f"{'─'*40}\n")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="🛡️ Lightweight IDS")
    parser.add_argument("-i", "--interface", help="Network interface")
    parser.add_argument("--syn-threshold", type=int, default=100, help="SYN flood threshold")
    parser.add_argument("--port-threshold", type=int, default=20, help="Port scan threshold")
    parser.add_argument("--dns-threshold", type=int, default=50, help="DNS tunnel threshold")
    parser.add_argument("--auto-block", action="store_true", help="Auto block malicious IPs")
    parser.add_argument("--db", default="ids_threats.json", help="Threat database file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    config = {
        'syn_flood_threshold': args.syn_threshold,
        'port_scan_threshold': args.port_threshold,
        'dns_tunnel_threshold': args.dns_threshold,
        'auto_block': args.auto_block,
    }

    ids = IntrusionDetectionSystem(
        interface=args.interface,
        config=config,
        db_file=args.db,
    )
    ids.start()


if __name__ == "__main__":
    main()
