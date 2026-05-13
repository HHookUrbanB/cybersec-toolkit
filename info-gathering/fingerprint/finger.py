#!/usr/bin/env python3
"""
🌐 Web指纹识别工具 | Web Fingerprint Scanner
Author: Henry
"""

import requests
import argparse
from datetime import datetime

class WebFingerprint:
    def __init__(self, url):
        self.url = url if url.startswith('http') else f'http://{url}'
        self.info = {}

    def detect_server(self, headers):
        """Detect web server"""
        server = headers.get('Server', 'Unknown')
        self.info['Server'] = server
        return server

    def detect_technologies(self, headers, body):
        """Detect technologies"""
        techs = []

        # X-Powered-By
        powered_by = headers.get('X-Powered-By', '')
        if powered_by:
            techs.append(powered_by)

        # Content-Type
        content_type = headers.get('Content-Type', '')

        # Check body for common technologies
        checks = {
            'WordPress': ['wp-content', 'wp-includes', 'wordpress'],
            'Joomla': ['joomla', '/media/system/'],
            'Drupal': ['drupal', 'sites/all/'],
            'Laravel': ['laravel', 'csrf-token'],
            'Django': ['csrfmiddlewaretoken', 'django'],
            'React': ['react', '_reactRoot', '__NEXT_DATA__'],
            'Vue.js': ['vue.js', 'v-cloak', 'Vue.'],
            'Angular': ['ng-', 'angular', 'ng-version'],
            'jQuery': ['jquery', 'jQuery'],
            'Bootstrap': ['bootstrap', 'btn-primary'],
            'Nginx': ['nginx'],
            'Apache': ['apache'],
            'IIS': ['iis', 'aspx'],
            'PHP': ['.php', 'PHPSESSID'],
            'ASP.NET': ['aspnet', '__VIEWSTATE', '.aspx'],
            'Express': ['express', 'X-Powered-By: Express'],
        }

        combined = (headers.__str__() + body).lower()
        for tech, patterns in checks.items():
            for pattern in patterns:
                if pattern.lower() in combined:
                    techs.append(tech)
                    break

        self.info['Technologies'] = list(set(techs))
        return techs

    def detect_security_headers(self, headers):
        """Check security headers"""
        security = {}
        checks = {
            'X-Frame-Options': 'Clickjacking Protection',
            'X-XSS-Protection': 'XSS Protection',
            'X-Content-Type-Options': 'MIME Sniffing Protection',
            'Strict-Transport-Security': 'HSTS',
            'Content-Security-Policy': 'CSP',
            'X-Permitted-Cross-Domain-Policies': 'Cross Domain Policy',
            'Referrer-Policy': 'Referrer Policy',
            'Permissions-Policy': 'Permissions Policy',
        }

        for header, name in checks.items():
            value = headers.get(header)
            if value:
                security[name] = '✓ ' + value[:50]
            else:
                security[name] = '✗ Missing'

        self.info['Security Headers'] = security
        return security

    def detect_cookies(self, headers):
        """Analyze cookies"""
        cookies = headers.get('Set-Cookie', '')
        cookie_info = []

        if cookies:
            flags = {
                'HttpOnly': 'httpOnly' in cookies.lower(),
                'Secure': 'secure' in cookies.lower(),
                'SameSite': 'samesite' in cookies.lower(),
            }
            cookie_info.append(cookies[:100])
            cookie_info.append(flags)

        self.info['Cookies'] = cookie_info
        return cookie_info

    def scan(self):
        """Perform full scan"""
        print(f"\n{'='*60}")
        print(f"🌐 Web Fingerprint Scanner")
        print(f"{'='*60}")
        print(f"  Target: {self.url}")
        print(f"  Time  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}\n")

        try:
            response = requests.get(self.url, timeout=10, verify=False, allow_redirects=True)
            headers = response.headers
            body = response.text

            print(f"[*] Status Code: {response.status_code}")
            print(f"[*] Final URL: {response.url}\n")

            # Run detections
            print("[*] Detecting server...")
            self.detect_server(headers)

            print("[*] Detecting technologies...")
            self.detect_technologies(headers, body)

            print("[*] Checking security headers...")
            self.detect_security_headers(headers)

            print("[*] Analyzing cookies...")
            self.detect_cookies(headers)

            # Print results
            print(f"\n{'='*60}")
            print("📋 Results:")
            print(f"{'='*60}\n")

            print(f"🖥️  Server: {self.info.get('Server', 'Unknown')}")

            if self.info.get('Technologies'):
                print(f"\n⚙️  Technologies:")
                for tech in self.info['Technologies']:
                    print(f"    • {tech}")

            if self.info.get('Security Headers'):
                print(f"\n🔒 Security Headers:")
                for name, status in self.info['Security Headers'].items():
                    print(f"    {name}: {status}")

            print(f"\n{'='*60}\n")

        except requests.exceptions.RequestException as e:
            print(f"[-] Error: {e}")

def main():
    parser = argparse.ArgumentParser(description="🌐 Web Fingerprint Scanner")
    parser.add_argument("url", help="Target URL")
    args = parser.parse_args()

    scanner = WebFingerprint(args.url)
    scanner.scan()

if __name__ == "__main__":
    main()
