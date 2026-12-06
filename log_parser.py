#!/usr/bin/env python3
"""Summarise a web server access log.

Reads Apache or nginx access logs (common or combined format) and prints how
many requests there were, the busiest client addresses, the spread of status
codes, and which paths returned errors. Useful when you open a log file and
want the shape of it before reading line by line.

This is a learning tool.

Examples:
    python3 log_parser.py samples/access.log
    python3 log_parser.py /var/log/nginx/access.log -n 10
"""
import argparse
import re
from collections import Counter

LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+[^"]*)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
)


def read_records(paths):
    records = []
    skipped = 0
    for path in paths:
        with open(path, "r", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                match = LINE.match(line)
                if match:
                    records.append(match.groupdict())
                else:
                    skipped += 1
    return records, skipped


def main():
    parser = argparse.ArgumentParser(description="Summarise a web server access log (learning tool).")
    parser.add_argument("logfile", nargs="+", help="one or more access log files")
    parser.add_argument("-n", "--top", type=int, default=5, help="how many rows per table (default 5)")
    args = parser.parse_args()

    records, skipped = read_records(args.logfile)
    if not records:
        print("no lines matched the expected access log format")
        return

    ips = Counter(record["ip"] for record in records)
    statuses = Counter(record["status"] for record in records)
    errors = Counter(record["path"] for record in records if record["status"][0] in "45")
    methods = Counter(record["method"] for record in records)

    print("requests      %d" % len(records))
    print("unique IPs    %d" % len(ips))
    print("skipped lines %d" % skipped)

    print("\nbusiest client addresses")
    for ip, count in ips.most_common(args.top):
        print("  %6d  %s" % (count, ip))

    print("\nstatus codes")
    for status, count in sorted(statuses.items(), key=lambda item: (-item[1], item[0])):
        print("  %6d  %s" % (count, status))

    print("\nmethods")
    for method, count in methods.most_common():
        print("  %6d  %s" % (count, method))

    if errors:
        print("\npaths that returned 4xx or 5xx")
        for path, count in errors.most_common(args.top):
            print("  %6d  %s" % (count, path))
    else:
        print("\nno 4xx or 5xx responses")


if __name__ == "__main__":
    main()
