#!/usr/bin/env python3
"""
🔑 多算法哈希破解工具 | Multi-algorithm Hash Cracker
Author: Henry
"""

import hashlib
import argparse
import itertools
import string
from datetime import datetime

class HashCracker:
    def __init__(self, target_hash, algorithm='md5'):
        self.target_hash = target_hash.lower()
        self.algorithm = algorithm
        self.found = None

    def hash_text(self, text):
        """Hash text with specified algorithm"""
        h = hashlib.new(self.algorithm)
        h.update(text.encode('utf-8'))
        return h.hexdigest()

    def dictionary_attack(self, wordlist_path):
        """Dictionary attack"""
        print(f"[*] Loading wordlist: {wordlist_path}")
        try:
            with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                words = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"[-] File not found: {wordlist_path}")
            return None

        print(f"[*] Loaded {len(words)} words")
        print(f"[*] Cracking...\n")

        for i, word in enumerate(words):
            if i % 10000 == 0 and i > 0:
                print(f"  [*] Progress: {i}/{len(words)}")

            if self.hash_text(word) == self.target_hash:
                self.found = word
                return word

        return None

    def brute_force(self, charset, max_length):
        """Brute force attack"""
        print(f"[*] Brute force: charset={charset}, max_length={max_length}")
        print(f"[*] Cracking...\n")

        count = 0
        for length in range(1, max_length + 1):
            for combo in itertools.product(charset, repeat=length):
                word = ''.join(combo)
                count += 1

                if count % 100000 == 0:
                    print(f"  [*] Tried {count} combinations...")

                if self.hash_text(word) == self.target_hash:
                    self.found = word
                    return word

        return None

def main():
    parser = argparse.ArgumentParser(description="🔑 Multi-algorithm Hash Cracker")
    parser.add_argument("hash", help="Target hash to crack")
    parser.add_argument("-a", "--algorithm", default="md5",
                       choices=['md5', 'sha1', 'sha256', 'sha512', 'sha3_256', 'sha3_512'],
                       help="Hash algorithm")
    parser.add_argument("-w", "--wordlist", help="Dictionary file path")
    parser.add_argument("-b", "--bruteforce", action="store_true", help="Enable brute force")
    parser.add_argument("-c", "--charset", default="abcdefghijklmnopqrstuvwxyz0123456789",
                       help="Brute force charset")
    parser.add_argument("-m", "--max-length", type=int, default=6, help="Max brute force length")
    args = parser.parse_args()

    cracker = HashCracker(args.hash, args.algorithm)

    print(f"\n{'='*50}")
    print(f"🔑 Hash Cracker")
    print(f"{'='*50}")
    print(f"  Hash     : {args.hash}")
    print(f"  Algorithm: {args.algorithm}")
    print(f"{'='*50}\n")

    start_time = datetime.now()

    if args.wordlist:
        result = cracker.dictionary_attack(args.wordlist)
    elif args.bruteforce:
        result = cracker.brute_force(args.charset, args.max_length)
    else:
        print("[-] Please specify -w (wordlist) or -b (brute force)")
        return

    elapsed = (datetime.now() - start_time).total_seconds()

    print(f"\n{'='*50}")
    if result:
        print(f"[✓] CRACKED! Password: {result}")
    else:
        print(f"[✗] Failed to crack hash")
    print(f"  Time: {elapsed:.2f}s")
    print(f"{'='*50}\n")

if __name__ == "__main__":
    main()
