#!/usr/bin/env python3
"""
🔍 子域名枚举工具 | Subdomain Enumerator
Author: Henry
"""

import requests
import argparse
import threading
from queue import Queue
from datetime import datetime

print_lock = threading.Lock()

class SubdomainEnumerator:
    def __init__(self, domain, threads=50):
        self.domain = domain
        self.threads = threads
        self.found = []
        self.queue = Queue()

    def load_wordlist(self, wordlist_path=None):
        """Load subdomain wordlist"""
        if wordlist_path:
            with open(wordlist_path, 'r') as f:
                words = [line.strip() for line in f if line.strip()]
        else:
            # Default common subdomains
            words = [
                'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
                'dns', 'dns1', 'dns2', 'mx', 'mx1', 'mx2', 'news', 'blog', 'forum',
                'shop', 'api', 'dev', 'staging', 'test', 'admin', 'portal', 'vpn',
                'm', 'mobile', 'app', 'apps', 'secure', 'ssl', 'cdn', 'media',
                'img', 'images', 'static', 'assets', 'docs', 'wiki', 'help',
                'support', 'status', 'monitor', 'git', 'gitlab', 'jenkins',
                'ci', 'jira', 'confluence', 'bitbucket', 'svn', 'backup',
                'old', 'new', 'beta', 'alpha', 'demo', 'sandbox', 'lab',
                'login', 'sso', 'auth', 'oauth', 'id', 'accounts', 'my',
                'pay', 'payment', 'billing', 'invoice', 'crm', 'erp',
                'hr', 'recruit', 'jobs', 'careers', 'oa', 'mail2',
                'exchange', 'outlook', 'imap', 'pop3', 'smtp2',
                'proxy', 'gateway', 'firewall', 'lb', 'load',
                'db', 'database', 'mysql', 'postgres', 'redis', 'mongo',
                'elastic', 'search', 'solr', 'ldap', 'ad', 'dc',
                'ntp', 'time', 'log', 'logs', 'syslog', 'kibana',
                'grafana', 'prometheus', 'zabbix', 'nagios', 'puppet',
                'ansible', 'salt', 'consul', 'etcd', 'zookeeper', 'kafka',
                'rabbit', 'mq', 'queue', 'cache', 'memcached',
                's3', 'aws', 'gcp', 'azure', 'cloud', 'k8s', 'kubernetes',
                'docker', 'registry', 'harbor', 'rancher', 'mesos',
                'swarm', 'service', 'microservice', 'graphql', 'rest',
                'ws', 'websocket', 'socket', 'push', 'notify', 'notification',
                'email', 'newsletter', 'campaign', 'marketing', 'ads',
                'ad', 'track', 'analytics', 'stats', 'metric', 'dashboard',
                'report', 'reports', 'data', 'bigdata', 'hadoop', 'spark',
                'hdfs', 'yarn', 'mapreduce', 'hive', 'hbase', 'cassandra',
                'dynamo', 'table', 'sql', 'nosql', 'graph', 'neo4j',
                'arango', 'orient', 'titan', 'dgraph', 'neptune',
            ]
        for word in words:
            self.queue.put(word)

    def check_subdomain(self, subdomain):
        """Check if subdomain exists"""
        url = f"http://{subdomain}.{self.domain}"
        try:
            response = requests.get(url, timeout=3, allow_redirects=False)
            with print_lock:
                print(f"  [+] {subdomain}.{self.domain} | {response.status_code}")
                self.found.append(subdomain)
        except requests.ConnectionError:
            pass
        except:
            pass

    def worker(self):
        """Thread worker"""
        while not self.queue.empty():
            subdomain = self.queue.get()
            self.check_subdomain(subdomain)
            self.queue.task_done()

    def enumerate(self, wordlist_path=None):
        """Start enumeration"""
        self.load_wordlist(wordlist_path)

        print(f"\n{'='*60}")
        print(f"🔍 Subdomain Enumerator")
        print(f"{'='*60}")
        print(f"  Domain : {self.domain}")
        print(f"  Threads: {self.threads}")
        print(f"  Words  : {self.queue.qsize()}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}\n")

        print("[*] Enumerating...\n")

        for _ in range(min(self.threads, self.queue.qsize())):
            t = threading.Thread(target=self.worker)
            t.daemon = True
            t.start()

        self.queue.join()

        print(f"\n{'='*60}")
        print(f"[✓] Done! Found {len(self.found)} subdomains")
        print(f"{'='*60}\n")

        return self.found

def main():
    parser = argparse.ArgumentParser(description="🔍 Subdomain Enumerator")
    parser.add_argument("-d", "--domain", required=True, help="Target domain")
    parser.add_argument("-w", "--wordlist", help="Custom wordlist path")
    parser.add_argument("-T", "--threads", type=int, default=50, help="Thread count")
    args = parser.parse_args()

    enumerator = SubdomainEnumerator(args.domain, args.threads)
    results = enumerator.enumerate(args.wordlist)

    if results:
        print("[*] Found subdomains:")
        for sub in sorted(results):
            print(f"    → {sub}.{args.domain}")

if __name__ == "__main__":
    main()
