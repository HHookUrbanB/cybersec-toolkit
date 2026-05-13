#!/usr/bin/env python3
"""
🔍 Vuln Scanner | Web漏洞综合扫描器
Author: Henry
Checks: Directory Traversal, Open Redirect, SSRF, Sensitive Files, CORS, Clickjacking
"""

import requests
import re
import argparse
import json
import threading
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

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


class VulnScanner:
    """Multi-module web vulnerability scanner"""

    SENSITIVE_FILES = [
        '.git/config', '.git/HEAD', '.env', '.env.local', '.env.production',
        '.htaccess', '.htpasswd', 'web.config', 'crossdomain.xml',
        'robots.txt', 'sitemap.xml', 'sitemap.xml.gz',
        'wp-config.php', 'config.php', 'configuration.php',
        '.DS_Store', 'Thumbs.db', 'backup.zip', 'backup.tar.gz',
        'db.sql', 'dump.sql', 'database.sql', 'backup.sql',
        '.svn/entries', '.hg/dirstate',
        'phpinfo.php', 'info.php', 'test.php',
        'admin/', 'administrator/', 'wp-admin/', 'phpmyadmin/',
        '.well-known/security.txt', 'README.md', 'CHANGELOG.md',
        'package.json', 'composer.json', 'Gemfile',
        'Dockerfile', 'docker-compose.yml',
        '.bash_history', '.ssh/id_rsa',
        'debug.log', 'error.log', 'access.log',
        'server-status', 'server-info',
    ]

    TRAVERSAL_PAYLOADS = [
        ('../../../etc/passwd', 'root:'),
        ('..\\..\\..\\windows\\win.ini', '[fonts]'),
        ('../../../etc/shadow', 'root:'),
        ('../../../proc/self/environ', 'PATH='),
        ('../../../proc/version', 'Linux version'),
        ('..%2f..%2f..%2fetc%2fpasswd', 'root:'),
        ('..%252f..%252f..%252fetc%252fpasswd', 'root:'),
        ('....//....//....//etc/passwd', 'root:'),
        ('..%c0%af..%c0%af..%c0%afetc/passwd', 'root:'),
        ('%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'root:'),
    ]

    OPEN_REDIRECT_PAYLOADS = [
        ('https://evil.com', 'evil.com'),
        ('//evil.com', 'evil.com'),
        ('///evil.com', 'evil.com'),
        ('https:evil.com', 'evil.com'),
        ('https://evil.com%00.target.com', 'evil.com'),
        ('javascript:alert(1)', 'alert'),
        ('data:text/html,<script>alert(1)</script>', 'alert'),
        ('https://evil.com#target.com', 'evil.com'),
        ('https://evil.com?target.com', 'evil.com'),
        ('https://evil.com\\@target.com', 'evil.com'),
    ]

    def __init__(self, url, cookies=None, headers=None, timeout=10, threads=10, verbose=False):
        self.url = url if url.startswith('http') else f'http://{url}'
        self.base_url = f"{urlparse(self.url).scheme}://{urlparse(self.url).netloc}"
        self.cookies = self._parse_cookies(cookies)
        self.headers = headers or {}
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.findings = []
        self.lock = threading.Lock()
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        })
        if self.cookies:
            self.session.cookies.update(self.cookies)
        self.session.headers.update(self.headers)

    def _parse_cookies(self, cookie_str):
        if not cookie_str:
            return {}
        cookies = {}
        for item in cookie_str.split(';'):
            if '=' in item:
                k, v = item.strip().split('=', 1)
                cookies[k] = v
        return cookies

    def _log(self, msg, color='WHITE'):
        if HAS_COLOR:
            c = getattr(Fore, color, '')
            print(f"{c}{msg}{Style.RESET_ALL}")
        else:
            print(msg)

    def _add_finding(self, vuln_type, severity, detail, evidence=""):
        with self.lock:
            finding = {
                'type': vuln_type,
                'severity': severity,
                'detail': detail,
                'evidence': evidence[:200] if evidence else '',
                'url': self.url,
                'timestamp': datetime.now().isoformat(),
            }
            self.findings.append(finding)

    # ─── Sensitive File Detection ─────────────────────────────

    def check_sensitive_files(self):
        """Check for exposed sensitive files"""
        self._log("\n[*] Checking sensitive files...", 'CYAN')

        def check_file(path):
            url = urljoin(self.base_url, path)
            try:
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 0:
                    # Verify it's not a generic error page
                    if not any(x in resp.text.lower() for x in ['not found', '404', 'error page', 'page not found']):
                        self._add_finding(
                            'Sensitive File Exposed',
                            'HIGH',
                            f'Found: {path} (Status: {resp.status_code}, Size: {len(resp.text)})',
                            resp.text[:200]
                        )
                        self._log(f"  🔴 Found: {path} ({resp.status_code}, {len(resp.text)} bytes)", 'RED')
            except:
                pass

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            executor.map(check_file, self.SENSITIVE_FILES)

    # ─── Directory Traversal ──────────────────────────────────

    def check_directory_traversal(self):
        """Test for directory traversal vulnerabilities"""
        self._log("\n[*] Testing directory traversal...", 'CYAN')

        parsed = urlparse(self.url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if not params:
            self._log("  [-] No parameters to test", 'YELLOW')
            return

        for param_name, values in params.items():
            for payload, marker in self.TRAVERSAL_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout)
                    if marker in resp.text:
                        self._add_finding(
                            'Directory Traversal',
                            'CRITICAL',
                            f'Parameter: {param_name}, Payload: {payload}',
                            resp.text[:200]
                        )
                        self._log(f"  🔴 Traversal in '{param_name}': {payload}", 'RED')
                        return True
                except:
                    continue

        return False

    # ─── Open Redirect ────────────────────────────────────────

    def check_open_redirect(self):
        """Test for open redirect vulnerabilities"""
        self._log("\n[*] Testing open redirect...", 'CYAN')

        parsed = urlparse(self.url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        redirect_params = [p for p in params if any(x in p.lower() for x in
                          ['url', 'redirect', 'next', 'return', 'goto', 'to', 'link',
                           'target', 'dest', 'destination', 'redir', 'forward', 'ref'])]

        if not redirect_params:
            # Test all params
            redirect_params = list(params.keys())

        for param_name in redirect_params:
            for payload, marker in self.OPEN_REDIRECT_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, allow_redirects=False)
                    if resp.status_code in [301, 302, 303, 307, 308]:
                        location = resp.headers.get('Location', '')
                        if marker in location:
                            self._add_finding(
                                'Open Redirect',
                                'MEDIUM',
                                f'Parameter: {param_name}, Redirect to: {location}',
                                f'Payload: {payload}'
                            )
                            self._log(f"  🟡 Open redirect in '{param_name}': {location}", 'YELLOW')
                            return True
                except:
                    continue

        return False

    # ─── SSRF Indicators ──────────────────────────────────────

    def check_ssrf_indicators(self):
        """Check for potential SSRF injection points"""
        self._log("\n[*] Checking SSRF indicators...", 'CYAN')

        parsed = urlparse(self.url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        ssrf_params = [p for p in params if any(x in p.lower() for x in
                      ['url', 'uri', 'link', 'src', 'href', 'file', 'page',
                       'feed', 'host', 'server', 'proxy', 'dest', 'path'])]

        for param in ssrf_params:
            self._add_finding(
                'Potential SSRF Point',
                'INFO',
                f'Parameter "{param}" may be vulnerable to SSRF. Test manually with: {param}=http://127.0.0.1/',
            )
            self._log(f"  🟡 Potential SSRF param: '{param}'", 'YELLOW')

    # ─── CORS Misconfiguration ────────────────────────────────

    def check_cors(self):
        """Check for CORS misconfiguration"""
        self._log("\n[*] Checking CORS configuration...", 'CYAN')

        test_origins = [
            'https://evil.com',
            'https://attacker.com',
            'null',
            self.base_url + '.evil.com',
        ]

        for origin in test_origins:
            try:
                headers = {'Origin': origin}
                resp = self.session.get(self.url, headers=headers, timeout=self.timeout)

                acao = resp.headers.get('Access-Control-Allow-Origin', '')
                acac = resp.headers.get('Access-Control-Allow-Credentials', '')

                if acao:
                    if acao == '*':
                        if acac.lower() == 'true':
                            self._add_finding(
                                'CORS Misconfiguration',
                                'HIGH',
                                'Access-Control-Allow-Origin: * with credentials',
                                f'ACAO: {acao}, ACAC: {acac}'
                            )
                            self._log(f"  🔴 CORS: * with credentials!", 'RED')
                        else:
                            self._add_finding(
                                'CORS Warning',
                                'LOW',
                                'Access-Control-Allow-Origin: *',
                            )
                            self._log(f"  🟡 CORS: wildcard origin", 'YELLOW')
                    elif origin in acao and origin != self.base_url:
                        if acac.lower() == 'true':
                            self._add_finding(
                                'CORS Misconfiguration',
                                'HIGH',
                                f'Reflected origin with credentials: {origin}',
                                f'ACAO: {acao}, ACAC: {acac}'
                            )
                            self._log(f"  🔴 CORS: reflected origin with credentials!", 'RED')
            except:
                continue

    # ─── Clickjacking ─────────────────────────────────────────

    def check_clickjacking(self):
        """Check for clickjacking protection"""
        self._log("\n[*] Checking clickjacking protection...", 'CYAN')

        try:
            resp = self.session.get(self.url, timeout=self.timeout)
            xfo = resp.headers.get('X-Frame-Options', '').upper()
            csp = resp.headers.get('Content-Security-Policy', '')

            has_protection = False

            if xfo:
                if xfo in ['DENY', 'SAMEORIGIN']:
                    has_protection = True
                    self._log(f"  🟢 X-Frame-Options: {xfo}", 'GREEN')
                else:
                    self._log(f"  🟡 X-Frame-Options: {xfo} (weak)", 'YELLOW')

            if 'frame-ancestors' in csp:
                has_protection = True
                self._log(f"  🟢 CSP frame-ancestors found", 'GREEN')

            if not has_protection:
                self._add_finding(
                    'Clickjacking',
                    'MEDIUM',
                    'No X-Frame-Options or CSP frame-ancestors header. Page may be vulnerable to clickjacking.',
                )
                self._log(f"  🟡 No clickjacking protection!", 'YELLOW')

        except:
            pass

    # ─── Security Headers ─────────────────────────────────────

    def check_security_headers(self):
        """Check for missing security headers"""
        self._log("\n[*] Checking security headers...", 'CYAN')

        try:
            resp = self.session.get(self.url, timeout=self.timeout)

            checks = {
                'Strict-Transport-Security': ('HSTS', 'MEDIUM'),
                'Content-Security-Policy': ('CSP', 'MEDIUM'),
                'X-Content-Type-Options': ('MIME Sniffing', 'LOW'),
                'X-Frame-Options': ('Clickjacking', 'MEDIUM'),
                'X-XSS-Protection': ('XSS Filter', 'LOW'),
                'Referrer-Policy': ('Referrer', 'LOW'),
                'Permissions-Policy': ('Permissions', 'LOW'),
            }

            for header, (name, severity) in checks.items():
                value = resp.headers.get(header)
                if value:
                    self._log(f"  🟢 {header}: {value[:50]}", 'GREEN')
                else:
                    self._add_finding(
                        f'Missing Header: {header}',
                        severity,
                        f'{name} header not set',
                    )
                    self._log(f"  🟡 Missing: {header}", 'YELLOW')

        except:
            pass

    # ─── Information Disclosure ───────────────────────────────

    def check_info_disclosure(self):
        """Check for information disclosure in headers/responses"""
        self._log("\n[*] Checking information disclosure...", 'CYAN')

        try:
            resp = self.session.get(self.url, timeout=self.timeout)

            # Server header
            server = resp.headers.get('Server', '')
            if server:
                self._add_finding('Info Disclosure', 'LOW', f'Server header: {server}')
                self._log(f"  🟡 Server: {server}", 'YELLOW')

            # X-Powered-By
            powered = resp.headers.get('X-Powered-By', '')
            if powered:
                self._add_finding('Info Disclosure', 'LOW', f'X-Powered-By: {powered}')
                self._log(f"  🟡 X-Powered-By: {powered}", 'YELLOW')

            # Check for version in HTML
            version_patterns = [
                r'WordPress\s+[\d.]+',
                r'Joomla!\s+[\d.]+',
                r'Drupal\s+[\d.]+',
                r'Apache/[\d.]+',
                r'nginx/[\d.]+',
                r'PHP/[\d.]+',
            ]
            for pattern in version_patterns:
                match = re.search(pattern, resp.text, re.IGNORECASE)
                if match:
                    self._add_finding('Info Disclosure', 'LOW', f'Version in page: {match.group()}')
                    self._log(f"  🟡 Version: {match.group()}", 'YELLOW')

        except:
            pass

    # ─── Main Scan ────────────────────────────────────────────

    def scan(self):
        """Run all vulnerability checks"""
        print(f"\n{'='*60}")
        print(f"🔍 Web Vulnerability Scanner")
        print(f"{'='*60}")
        print(f"  Target  : {self.url}")
        print(f"  Threads : {self.threads}")
        print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")

        # Run all checks
        self.check_sensitive_files()
        self.check_directory_traversal()
        self.check_open_redirect()
        self.check_ssrf_indicators()
        self.check_cors()
        self.check_clickjacking()
        self.check_security_headers()
        self.check_info_disclosure()

        self._print_report()

    def _print_report(self):
        print(f"\n{'='*60}")
        print(f"📊 Vulnerability Report")
        print(f"{'='*60}")

        if not self.findings:
            print(f"\n  🟢 No vulnerabilities found.")
        else:
            # Group by severity
            by_severity = {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'LOW': [], 'INFO': []}
            for f in self.findings:
                by_severity.get(f['severity'], []).append(f)

            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                items = by_severity[severity]
                if items:
                    color = {'CRITICAL': 'RED', 'HIGH': 'RED', 'MEDIUM': 'YELLOW', 'LOW': 'YELLOW', 'INFO': 'CYAN'}
                    print(f"\n  [{severity}] {len(items)} finding(s):")
                    for i, f in enumerate(items, 1):
                        self._log(f"    {i}. {f['type']}: {f['detail'][:80]}", color.get(severity, 'WHITE'))

        print(f"\n  Total: {len(self.findings)} findings")
        print(f"{'='*60}\n")

    def save_report(self, filename):
        report = {
            'url': self.url,
            'timestamp': datetime.now().isoformat(),
            'total_findings': len(self.findings),
            'findings': self.findings,
        }
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        self._log(f"[+] Report saved to {filename}", 'GREEN')


def main():
    parser = argparse.ArgumentParser(description="🔍 Web Vulnerability Scanner")
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-c", "--cookies", help="Cookies")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout")
    parser.add_argument("--threads", type=int, default=10, help="Thread count")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--report", help="Save JSON report")
    args = parser.parse_args()

    scanner = VulnScanner(
        url=args.url,
        cookies=args.cookies,
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
    )
    scanner.scan()

    if args.report:
        scanner.save_report(args.report)


if __name__ == "__main__":
    main()
