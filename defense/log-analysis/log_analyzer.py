#!/usr/bin/env python3
"""
📊 Log Analyzer | 高级日志分析工具
Author: Henry
Detects brute force, port scans, SQLi attempts from server logs
"""

import re
import json
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


class LogAnalyzer:
    """Advanced server log analyzer"""

    # Log patterns
    PATTERNS = {
        'apache': r'(?P<ip>\d+\.\d+\.\d+\.\d+) - - \[(?P<time>[^\]]+)\] "(?P<method>\w+) (?P<url>[^\s]+) [^"]*" (?P<status>\d+) (?P<size>\d+)',
        'nginx': r'(?P<ip>\d+\.\d+\.\d+\.\d+) - - \[(?P<time>[^\]]+)\] "(?P<method>\w+) (?P<url>[^\s]+) [^"]*" (?P<status>\d+) (?P<size>\d+)',
        'ssh': r'(?P<time>\w+ +\d+ \d+:\d+:\d+) \S+ sshd\[\d+\]: (?P<message>.*)',
    }

    # Attack signatures
    SQLI_PATTERNS = [
        r"(?i)(union\s+select|or\s+1\s*=\s*1|and\s+1\s*=\s*1|'\s*or\s*')",
        r"(?i)(select\s+.*from\s+|insert\s+into|drop\s+table|update\s+.*set\s+)",
        r"(?i)(benchmark\s*\(|sleep\s*\(|waitfor\s+delay|pg_sleep)",
        r"(?i)(\/\*.*\*\/|--\s|#\s|;\s*--)",
        r"(?i)(load_file\s*\(|into\s+outfile|into\s+dumpfile)",
        r"(?i)(char\s*\(|concat\s*\(|group_concat\s*\(|hex\s*\()",
    ]

    XSS_PATTERNS = [
        r"(?i)(<script[^>]*>|javascript:|on\w+\s*=)",
        r"(?i)(alert\s*\(|confirm\s*\(|prompt\s*\(|document\.cookie)",
        r"(?i)(<img[^>]+onerror|<svg[^>]+onload|<iframe)",
    ]

    PATH_TRAVERSAL_PATTERNS = [
        r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)",
        r"(/etc/passwd|/etc/shadow|/proc/self|c:\\windows)",
    ]

    SUSPICIOUS_EXTENSIONS = [
        '.php', '.asp', '.aspx', '.jsp', '.cgi', '.pl',
        '.env', '.bak', '.sql', '.tar.gz', '.zip', '.log',
        '.git', '.svn', '.htaccess', '.htpasswd',
    ]

    BAD_UA_PATTERNS = [
        r'(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|burp)',
        r'(?i)(python-requests|curl|wget|go-http-client)',
        r'(?i)(scanner|exploit|hack|attack|injection)',
    ]

    def __init__(self, log_file, log_type='auto'):
        self.log_file = log_file
        self.log_type = log_type
        self.entries = []
        self.alerts = []
        self.stats = defaultdict(int)
        self.ip_stats = defaultdict(lambda: {
            'requests': 0, 'errors': 0, '404s': 0,
            'methods': Counter(), 'urls': Counter(),
            'first_seen': None, 'last_seen': None,
        })

    def _log(self, msg, color='WHITE'):
        if HAS_COLOR:
            c = getattr(Fore, color, '')
            print(f"{c}{msg}{Style.RESET_ALL}")
        else:
            print(msg)

    def detect_log_type(self, first_lines):
        """Auto-detect log format"""
        for line in first_lines[:10]:
            if 'sshd' in line or 'pam_unix' in line:
                return 'ssh'
            if re.match(r'\d+\.\d+\.\d+\.\d+ - - \[', line):
                if 'nginx' in line.lower():
                    return 'nginx'
                return 'apache'
        return 'apache'

    def parse_time(self, time_str):
        """Parse various time formats"""
        formats = [
            '%d/%b/%Y:%H:%M:%S %z',
            '%d/%b/%Y:%H:%M:%S',
            '%b %d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S',
        ]
        for fmt in formats:
            try:
                return datetime.strptime(time_str.strip(), fmt)
            except:
                continue
        return None

    def parse_logs(self):
        """Parse log file"""
        self._log(f"\n[*] Parsing log file: {self.log_file}", 'CYAN')

        with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()

        if self.log_type == 'auto':
            self.log_type = self.detect_log_type(lines)

        pattern = self.PATTERNS.get(self.log_type, self.PATTERNS['apache'])
        self._log(f"[*] Log type: {self.log_type}", 'CYAN')
        self._log(f"[*] Total lines: {len(lines)}", 'CYAN')

        for line_num, line in enumerate(lines, 1):
            match = re.match(pattern, line)
            if not match:
                continue

            entry = match.groupdict()
            entry['line'] = line_num
            entry['raw'] = line.strip()

            if 'time' in entry:
                entry['parsed_time'] = self.parse_time(entry['time'])

            self.entries.append(entry)

            # Update stats
            ip = entry.get('ip', 'unknown')
            self.ip_stats[ip]['requests'] += 1

            if 'status' in entry:
                status = int(entry['status'])
                if status >= 400:
                    self.ip_stats[ip]['errors'] += 1
                if status == 404:
                    self.ip_stats[ip]['404s'] += 1
                self.stats[f'status_{status}'] += 1

            if 'method' in entry:
                self.ip_stats[ip]['methods'][entry['method']] += 1

            if 'url' in entry:
                self.ip_stats[ip]['urls'][entry['url']] += 1

            if entry.get('parsed_time'):
                if not self.ip_stats[ip]['first_seen']:
                    self.ip_stats[ip]['first_seen'] = entry['parsed_time']
                self.ip_stats[ip]['last_seen'] = entry['parsed_time']

        self._log(f"[+] Parsed {len(self.entries)} entries", 'GREEN')

    def detect_brute_force(self, threshold=10, window=300):
        """Detect brute force login attempts"""
        self._log("\n[*] Detecting brute force attempts...", 'CYAN')

        failed_logins = defaultdict(list)  # IP -> [timestamps]

        for entry in self.entries:
            raw = entry.get('raw', '').lower()

            # SSH failed logins
            if 'failed' in raw or 'invalid user' in raw or 'authentication failure' in raw:
                ip = entry.get('ip')
                if not ip:
                    # Try to extract IP from SSH log
                    ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', raw)
                    if ip_match:
                        ip = ip_match.group(1)
                if ip and entry.get('parsed_time'):
                    failed_logins[ip].append(entry['parsed_time'])

            # HTTP 401/403
            if entry.get('status') in ['401', '403']:
                ip = entry.get('ip')
                if ip and entry.get('parsed_time'):
                    failed_logins[ip].append(entry['parsed_time'])

        for ip, timestamps in failed_logins.items():
            # Count failures within window
            timestamps.sort()
            for i, t in enumerate(timestamps):
                window_end = t + timedelta(seconds=window)
                count = sum(1 for ts in timestamps[i:] if ts <= window_end)
                if count >= threshold:
                    alert = {
                        'type': 'BRUTE FORCE',
                        'severity': 'HIGH',
                        'ip': ip,
                        'count': count,
                        'window': window,
                        'first_attempt': str(timestamps[0]),
                        'last_attempt': str(timestamps[-1]),
                    }
                    self.alerts.append(alert)
                    self._log(f"  🔴 Brute force from {ip}: {count} attempts in {window}s", 'RED')
                    break

    def detect_scanning(self, threshold=20):
        """Detect directory/path scanning"""
        self._log("\n[*] Detecting scanning activity...", 'CYAN')

        ip_urls = defaultdict(set)
        ip_404 = defaultdict(int)

        for entry in self.entries:
            ip = entry.get('ip')
            url = entry.get('url', '')
            status = entry.get('status', '')

            if ip:
                ip_urls[ip].add(url)
                if status == '404':
                    ip_404[ip] += 1

        for ip, urls in ip_urls.items():
            if len(urls) > threshold:
                alert = {
                    'type': 'DIRECTORY SCANNING',
                    'severity': 'MEDIUM',
                    'ip': ip,
                    'unique_urls': len(urls),
                    'total_404s': ip_404.get(ip, 0),
                }
                self.alerts.append(alert)
                self._log(f"  🟡 Scanning from {ip}: {len(urls)} unique URLs, {ip_404.get(ip, 0)} 404s", 'YELLOW')

    def detect_attack_patterns(self):
        """Detect SQL injection, XSS, path traversal"""
        self._log("\n[*] Detecting attack patterns...", 'CYAN')

        for entry in self.entries:
            url = entry.get('url', '') + entry.get('raw', '')
            ip = entry.get('ip', 'unknown')

            # SQL Injection
            for pattern in self.SQLI_PATTERNS:
                if re.search(pattern, url):
                    self.alerts.append({
                        'type': 'SQL INJECTION ATTEMPT',
                        'severity': 'CRITICAL',
                        'ip': ip,
                        'url': entry.get('url', ''),
                        'pattern': pattern,
                    })
                    self._log(f"  🔴 SQLi attempt from {ip}: {entry.get('url', '')[:80]}", 'RED')
                    break

            # XSS
            for pattern in self.XSS_PATTERNS:
                if re.search(pattern, url):
                    self.alerts.append({
                        'type': 'XSS ATTEMPT',
                        'severity': 'HIGH',
                        'ip': ip,
                        'url': entry.get('url', ''),
                    })
                    self._log(f"  🔴 XSS attempt from {ip}", 'RED')
                    break

            # Path Traversal
            for pattern in self.PATH_TRAVERSAL_PATTERNS:
                if re.search(pattern, url):
                    self.alerts.append({
                        'type': 'PATH TRAVERSAL',
                        'severity': 'HIGH',
                        'ip': ip,
                        'url': entry.get('url', ''),
                    })
                    self._log(f"  🔴 Path traversal from {ip}", 'RED')
                    break

    def detect_bad_user_agents(self):
        """Detect suspicious user agents"""
        self._log("\n[*] Checking User-Agents...", 'CYAN')

        for entry in self.entries:
            raw = entry.get('raw', '')
            ip = entry.get('ip', 'unknown')

            for pattern in self.BAD_UA_PATTERNS:
                if re.search(pattern, raw):
                    self.alerts.append({
                        'type': 'SUSPICIOUS USER-AGENT',
                        'severity': 'LOW',
                        'ip': ip,
                        'raw': raw[:200],
                    })
                    break

    def get_top_ips(self, n=10):
        """Get top IPs by request count"""
        sorted_ips = sorted(
            self.ip_stats.items(),
            key=lambda x: x[1]['requests'],
            reverse=True
        )
        return sorted_ips[:n]

    def generate_report(self, output_file=None):
        """Generate analysis report"""
        print(f"\n{'='*60}")
        print(f"📊 Log Analysis Report")
        print(f"{'='*60}")
        print(f"  Log File   : {self.log_file}")
        print(f"  Log Type   : {self.log_type}")
        print(f"  Total Lines: {len(self.entries)}")
        print(f"  Unique IPs : {len(self.ip_stats)}")
        print(f"  Alerts     : {len(self.alerts)}")
        print(f"{'='*60}")

        # Status code distribution
        print(f"\n📈 Status Code Distribution:")
        status_counts = {}
        for k, v in self.stats.items():
            if k.startswith('status_'):
                code = k.replace('status_', '')
                status_counts[code] = v
        for code in sorted(status_counts.keys()):
            bar = '█' * min(40, status_counts[code] // max(1, len(self.entries) // 40))
            print(f"  {code}: {status_counts[code]:>6} {bar}")

        # Top IPs
        print(f"\n🌐 Top 10 IPs:")
        for ip, stats in self.get_top_ips(10):
            print(f"  {ip:<20} {stats['requests']:>6} reqs, {stats['errors']:>4} errors, {stats['404s']:>4} 404s")

        # Alerts summary
        if self.alerts:
            print(f"\n🚨 Alerts Summary:")
            alert_types = Counter(a['type'] for a in self.alerts)
            for alert_type, count in alert_types.most_common():
                print(f"  {alert_type}: {count}")

            # Top attacking IPs
            print(f"\n🔴 Top Attacking IPs:")
            attack_ips = Counter(a.get('ip', 'N/A') for a in self.alerts)
            for ip, count in attack_ips.most_common(10):
                print(f"  {ip}: {count} alerts")

        print(f"\n{'='*60}\n")

        # Save report
        if output_file:
            report = {
                'file': self.log_file,
                'type': self.log_type,
                'total_entries': len(self.entries),
                'unique_ips': len(self.ip_stats),
                'alerts': self.alerts,
                'status_distribution': status_counts,
                'top_ips': [
                    {'ip': ip, **stats}
                    for ip, stats in self.get_top_ips(20)
                ],
            }

            if output_file.endswith('.json'):
                with open(output_file, 'w') as f:
                    json.dump(report, f, indent=2, default=str)
            elif output_file.endswith('.csv'):
                with open(output_file, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(['Type', 'Severity', 'IP', 'Detail'])
                    for a in self.alerts:
                        writer.writerow([a['type'], a['severity'], a.get('ip', ''), a.get('url', a.get('detail', ''))])

            self._log(f"[+] Report saved to {output_file}", 'GREEN')

    def run(self):
        """Run full analysis"""
        self.parse_logs()
        self.detect_brute_force()
        self.detect_scanning()
        self.detect_attack_patterns()
        self.detect_bad_user_agents()


def main():
    parser = argparse.ArgumentParser(description="📊 Advanced Log Analyzer")
    parser.add_argument("logfile", help="Log file path")
    parser.add_argument("-t", "--type", default="auto",
                       choices=["auto", "apache", "nginx", "ssh"],
                       help="Log format type")
    parser.add_argument("-o", "--output", help="Output report file (JSON/CSV)")
    parser.add_argument("--brute-threshold", type=int, default=10,
                       help="Brute force threshold")
    parser.add_argument("--scan-threshold", type=int, default=20,
                       help="Scanning threshold")
    args = parser.parse_args()

    analyzer = LogAnalyzer(args.logfile, args.type)
    analyzer.run()
    analyzer.generate_report(args.output)


if __name__ == "__main__":
    main()
