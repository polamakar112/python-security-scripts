#!/usr/bin/env python3
"""Guess what kind of hash a string is, from its length, prefix and character set.

This tells you the family (MD5, SHA-1, SHA-256, bcrypt, and so on). It does not
crack anything and cannot tell you the original value.

This is a learning tool.

Examples:
    python3 hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99
    python3 hash_identifier.py '$2b$12$KIXQJ8Q0lBf9Yq3fQ7lJ9uK6v3wQ1b2c3d4e5f6g7h8i9j0k1l2m3'
    echo "5f4dcc3b5aa765d61d8327deb882cf99" | python3 hash_identifier.py
"""
import argparse
import re
import sys

PREFIXED = [
    ("bcrypt", re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$")),
    ("Argon2", re.compile(r"^\$argon2(id|i|d)\$")),
    ("scrypt", re.compile(r"^\$scrypt\$")),
    ("SHA-512 crypt (Unix)", re.compile(r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$")),
    ("SHA-256 crypt (Unix)", re.compile(r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$")),
    ("MD5 crypt (Unix)", re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$")),
    ("phpass (WordPress, phpBB)", re.compile(r"^\$[PH]\$[./A-Za-z0-9]{31}$")),
    ("MySQL 4.1+ password hash", re.compile(r"^\*[A-F0-9]{40}$")),
    ("Django salted SHA-1", re.compile(r"^sha1\$[A-Za-z0-9]+\$[0-9a-f]{40}$")),
]

HEX_LENGTHS = {
    32: "MD5, or an NTLM hash",
    40: "SHA-1",
    56: "SHA-224",
    64: "SHA-256",
    96: "SHA-384",
    128: "SHA-512",
}

BASE64_LENGTHS = {
    24: "16-byte value in base64 (MD5-sized)",
    28: "20-byte value in base64 (SHA-1-sized)",
    44: "32-byte value in base64 (SHA-256-sized)",
}


def identify(value):
    value = value.strip()
    if not value:
        return "empty"
    for name, pattern in PREFIXED:
        if pattern.match(value):
            return name
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        kind = HEX_LENGTHS.get(len(value))
        if kind:
            return "hex, %d characters: %s" % (len(value), kind)
        return "hex, %d characters: no common hash length" % len(value)
    if len(value) >= 20 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
        kind = BASE64_LENGTHS.get(len(value))
        if kind:
            return "base64, %d characters: %s" % (len(value), kind)
        return "base64, %d characters: no common hash length" % len(value)
    return "not recognised as a hash"


def main():
    parser = argparse.ArgumentParser(description="Guess a hash type (learning tool).")
    parser.add_argument("hashes", nargs="*", help="hash strings; omit to read them from stdin")
    args = parser.parse_args()

    values = args.hashes if args.hashes else [line.rstrip("\n") for line in sys.stdin]
    for value in values:
        if not value.strip():
            continue
        print("%s\n    %s" % (value.strip()[:80], identify(value)))


if __name__ == "__main__":
    main()
