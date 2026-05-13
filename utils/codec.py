#!/usr/bin/env python3
"""
🛠️ Base64/Hex/URL 编解码工具 | Encoder/Decoder Utility
Author: Henry
"""

import base64
import urllib.parse
import binascii
import argparse

class CodecTool:
    @staticmethod
    def base64_encode(text):
        return base64.b64encode(text.encode()).decode()

    @staticmethod
    def base64_decode(encoded):
        return base64.b64decode(encoded.encode()).decode()

    @staticmethod
    def hex_encode(text):
        return text.encode().hex()

    @staticmethod
    def hex_decode(encoded):
        return bytes.fromhex(encoded).decode()

    @staticmethod
    def url_encode(text):
        return urllib.parse.quote(text)

    @staticmethod
    def url_decode(encoded):
        return urllib.parse.unquote(encoded)

    @staticmethod
    def unicode_encode(text):
        return text.encode('unicode_escape').decode()

    @staticmethod
    def unicode_decode(encoded):
        return encoded.encode().decode('unicode_escape')

def main():
    parser = argparse.ArgumentParser(description="🛠️ Encoder/Decoder Utility")
    parser.add_argument("text", help="Input text")
    parser.add_argument("-m", "--mode", required=True,
                       choices=['b64e', 'b64d', 'hexe', 'hexd', 'urle', 'urld', 'unie', 'unid'],
                       help="Mode: b64e/d, hexe/d, urle/d, unie/d")
    args = parser.parse_args()

    codec = CodecTool()
    modes = {
        'b64e': ('Base64 Encode', codec.base64_encode),
        'b64d': ('Base64 Decode', codec.base64_decode),
        'hexe': ('Hex Encode', codec.hex_encode),
        'hexd': ('Hex Decode', codec.hex_decode),
        'urle': ('URL Encode', codec.url_encode),
        'urld': ('URL Decode', codec.url_decode),
        'unie': ('Unicode Encode', codec.unicode_encode),
        'unid': ('Unicode Decode', codec.unicode_decode),
    }

    name, func = modes[args.mode]
    result = func(args.text)

    print(f"\n{'='*50}")
    print(f"🛠️ {name}")
    print(f"{'='*50}")
    print(f"  Input : {args.text}")
    print(f"  Output: {result}")
    print(f"{'='*50}\n")

if __name__ == "__main__":
    main()
