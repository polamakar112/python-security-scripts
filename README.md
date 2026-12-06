# python-security-scripts

Small Python scripts I wrote to practise the basics of security work. Each one is a single file, uses only the Python standard library, and does one job.

These are learning tools. They are not production tools, they have only been run against my own machine and test data, and nothing here comes from a real assessment or a client.

## The scripts

| Script | What it does |
|--------|--------------|
| `port_scanner.py` | Tries a TCP connection to each port in a range and lists the ones that accept it. |
| `hash_identifier.py` | Guesses what kind of hash a string is, from its length, prefix and character set. |
| `log_parser.py` | Reads an Apache or nginx access log and summarises the traffic in it. |
| `security_headers.py` | Requests a URL once and reports which common HTTP security headers are present and which are missing. |

## Requirements

Python 3.8 or newer. No third-party packages.

## How to run

**Port scanner** - connect-scan a host. Default port list is a short common set; `-p` takes a list or a range, `-t` is the timeout per port.

```
python3 port_scanner.py 127.0.0.1
python3 port_scanner.py 192.168.1.1 -p 1-1024 -t 0.3
python3 port_scanner.py example.com -p 22,80,443
```

**Hash identifier** - give it a hash, or pipe in a list.

```
python3 hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99
python3 hash_identifier.py '$2b$12$KIXQJ8Q0lBf9Yq3fQ7lJ9uK6v3wQ1b2c3d4e5f6g7h8i9j0k1l2m3'
cat hashes.txt | python3 hash_identifier.py
```

It reports the family only. It does not crack anything.

**Log parser** - point it at one or more access log files.

```
python3 log_parser.py samples/access.log
python3 log_parser.py /var/log/nginx/access.log -n 10
```

It prints request count, unique addresses, the busiest clients, the spread of status codes, and the paths that returned 4xx or 5xx. `samples/access.log` is made-up sample data I wrote to test the parser, not a real log.

**Security headers** - check one URL.

```
python3 security_headers.py https://example.com
python3 security_headers.py http://127.0.0.1:8099
```

A missing header is a thing to look at, not proof of a vulnerability. The script says so in its output.

## Using these safely

The port scanner and the header checker both send traffic to a host you name. Only point them at a machine you own or one you have written permission to test. Scanning systems you do not own is illegal in most countries, including Egypt.

## Why they are here

I am learning, and writing the tool is how the concept sticks: a connect scan makes the three-way handshake concrete, a hash identifier makes the difference between MD5 and bcrypt visible, and a log parser makes you read logs the way an analyst does. They are here as practice, not as a toolkit.
