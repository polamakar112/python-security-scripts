#!/usr/bin/env python3
"""Check which common HTTP security headers a site sends back.

It makes one GET request and reports which of the usual defensive headers are
present and which are missing. A missing header is not automatically a
vulnerability; it is a thing to look at.

This is a learning tool. Only point it at sites you own or have permission to
test.

Examples:
    python3 security_headers.py https://example.com
    python3 security_headers.py http://127.0.0.1:8099
"""
import argparse
import urllib.error
import urllib.request

CHECKS = [
    ("Strict-Transport-Security", "tells the browser to stay on HTTPS"),
    ("Content-Security-Policy", "limits which scripts and resources may load"),
    ("X-Content-Type-Options", "stops the browser guessing content types"),
    ("X-Frame-Options", "stops other sites framing this page"),
    ("Referrer-Policy", "controls how much referrer data is sent"),
    ("Permissions-Policy", "restricts features like camera and location"),
]

USER_AGENT = "security-headers-check/1.0 (learning tool)"


def fetch_headers(url, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers)
    except urllib.error.URLError as error:
        raise SystemExit("could not reach %s: %s" % (url, error.reason))


def main():
    parser = argparse.ArgumentParser(description="Report missing HTTP security headers (learning tool).")
    parser.add_argument("url", help="http:// or https:// URL to check")
    parser.add_argument("-t", "--timeout", type=float, default=10.0, help="request timeout in seconds")
    args = parser.parse_args()

    status, headers = fetch_headers(args.url, args.timeout)
    lowered = {name.lower(): value for name, value in headers.items()}

    print("url           %s" % args.url)
    print("status        %s" % status)
    print("server        %s" % headers.get("Server", "not sent"))

    missing = 0
    print("\nsecurity headers")
    for name, purpose in CHECKS:
        value = lowered.get(name.lower())
        if value:
            print("  present  %-30s %s" % (name, value[:60]))
        else:
            missing += 1
            print("  MISSING  %-30s %s" % (name, purpose))
    print("\n%d of %d checked headers missing" % (missing, len(CHECKS)))


if __name__ == "__main__":
    main()
