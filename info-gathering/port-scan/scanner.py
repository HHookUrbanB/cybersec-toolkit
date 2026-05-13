#!/usr/bin/env python3
"""
🔍 多线程端口扫描器 | Multi-threaded Port Scanner
Author: Henry
"""

import socket
import threading
from queue import Queue
import argparse
from datetime import datetime

# Thread lock for printing
print_lock = threading.Lock()

def scan_port(target, port, open_ports):
    """Scan a single port"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((target, port))
        if result == 0:
            with print_lock:
                try:
                    service = socket.getservbyport(port)
                except:
                    service = "unknown"
                print(f"  [+] Port {port:>5} | OPEN | {service}")
                open_ports.append(port)
        sock.close()
    except:
        pass

def worker(target, queue, open_ports):
    """Thread worker"""
    while not queue.empty():
        port = queue.get()
        scan_port(target, port, open_ports)
        queue.task_done()

def main():
    parser = argparse.ArgumentParser(description="🔍 Multi-threaded Port Scanner")
    parser.add_argument("-t", "--target", required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports", default="1-1000", help="Port range (e.g., 1-1000)")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of threads")
    args = parser.parse_args()

    # Resolve target
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[-] Cannot resolve: {args.target}")
        return

    # Parse port range
    if "-" in args.ports:
        start, end = map(int, args.ports.split("-"))
    else:
        start = end = int(args.ports)

    print(f"\n{'='*50}")
    print(f"🔍 Port Scanner")
    print(f"{'='*50}")
    print(f"  Target : {args.target} ({target_ip})")
    print(f"  Ports  : {start}-{end}")
    print(f"  Threads: {args.threads}")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*50}\n")

    # Create queue and add ports
    queue = Queue()
    for port in range(start, end + 1):
        queue.put(port)

    open_ports = []

    # Start threads
    print("[*] Scanning...\n")
    for _ in range(min(args.threads, queue.qsize())):
        t = threading.Thread(target=worker, args=(target_ip, queue, open_ports))
        t.daemon = True
        t.start()

    queue.join()

    # Summary
    print(f"\n{'='*50}")
    print(f"[✓] Scan complete! Found {len(open_ports)} open ports")
    print(f"{'='*50}\n")

if __name__ == "__main__":
    main()
