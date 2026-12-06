#!/usr/bin/env python3
"""Simple TCP port scanner.

It tries a normal TCP connection to each port you give it and prints the ones
that accepted the connection. No raw sockets, no packets crafted by hand: just
connect() and see what happens.

This is a learning tool. Only run it against a machine you own or one you have
written permission to test.

Examples:
    python3 port_scanner.py 127.0.0.1
    python3 port_scanner.py 192.168.1.1 -p 1-1024 -t 0.3
    python3 port_scanner.py example.com -p 22,80,443
"""
import argparse
import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = "21,22,23,25,53,80,110,143,443,445,587,993,995,3306,3389,5432,8080,8443"


def parse_ports(text):
    """Turn "22,80,443" or "1-1024" (or a mix) into a sorted list of ports."""
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(port for port in ports if 0 < port < 65536)


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_port(host, port, timeout):
    """Return the port number if the connection was accepted, else None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            return port if sock.connect_ex((host, port)) == 0 else None
        except OSError:
            return None


def main():
    parser = argparse.ArgumentParser(
        description="Simple TCP connect port scanner (learning tool).")
    parser.add_argument("host", help="hostname or IP address to scan")
    parser.add_argument("-p", "--ports", default=COMMON_PORTS,
                        help="ports to scan: 22,80,443 or 1-1024 (default: a short common list)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5,
                        help="seconds to wait per port (default 0.5)")
    parser.add_argument("-w", "--workers", type=int, default=64,
                        help="parallel connections (default 64)")
    args = parser.parse_args()

    try:
        target = socket.gethostbyname(args.host)
    except socket.gaierror:
        raise SystemExit("could not resolve host: %s" % args.host)

    ports = parse_ports(args.ports)
    if not ports:
        raise SystemExit("no valid ports given")
    print("scanning %s (%s), %d port(s), %.2fs timeout each"
          % (args.host, target, len(ports), args.timeout))

    open_ports = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        results = pool.map(lambda port: scan_port(target, port, args.timeout), ports)
        for port, result in zip(ports, results):
            if result is not None:
                open_ports.append(port)

    if not open_ports:
        print("no open ports found")
        return
    for port in open_ports:
        print("open  %5d/tcp  %s" % (port, service_name(port)))
    print("%d open port(s)" % len(open_ports))


if __name__ == "__main__":
    main()
