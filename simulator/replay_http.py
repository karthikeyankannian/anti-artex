#!/usr/bin/env python3
"""Send harmless HTTP requests that LOOK like ARTEX to a lab web server you own.

No exploit is sent. Every request is a plain GET for a path that should not
exist, with a user agent or URL string taken from the published indicators.
The point is to test the real chain: web server log -> forwarder -> CIM Web ->
ES detection.

The target must be loopback or a private (RFC 1918) address. Public addresses
are refused. Run it only against a server you own or are authorised to test.

  python3 simulator/replay_http.py http://127.0.0.1:8080
  python3 simulator/replay_http.py http://10.0.0.15 --burst 150
"""
import argparse
import ipaddress
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

# (label, path, user agent)
SCENARIOS = [
    ("signal 1 - reported file name", "/uploads/cl1217.jsp", BROWSER),
    ("signal 1 - reported file name", "/uploads/f1219a.jsp", BROWSER),
    ("signal 1 - probe file", "/static/artex-probe-48213.txt", BROWSER),
    ("signal 2 - ARTEX user agent", "/", "artex-readonly/1.0"),
    ("signal 2 - ARTEX user agent", "/api/health", "artex-auth-pentest"),
    ("signal 2 - ARTEX user agent", "/", "Mozilla/5.0 (spa-api-recon)"),
    ("signal 3 - canary path", "/zzz-nonexistent-xyz123", BROWSER),
    ("signal 3 - canary state", "/oauth/callback?state=notvalidb64", BROWSER),
    ("signal 3 - unsigned JWT", "/api/me?token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.", BROWSER),
    ("signal 4 - callback domain (string only, never contacted)", "/redirect?u=https%3A%2F%2Fwebhook.site%2Ftest", BROWSER),
    ("signal 5 - weak user agent", "/", "norma/0.4"),
    ("decoy path", "/internal-api/v0/keys.json", "python-requests/2.32.3"),
]


def check_target(base):
    u = urllib.parse.urlparse(base)
    if u.scheme not in ("http", "https") or not u.hostname:
        sys.exit("target must look like http://host[:port]")
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(u.hostname, None)}
    except socket.gaierror as e:
        sys.exit("cannot resolve %s: %s" % (u.hostname, e))
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if not (ip.is_loopback or ip.is_private):
            sys.exit("refusing %s (%s): only loopback and private lab addresses are allowed" % (u.hostname, a))
    return base.rstrip("/")


def get(base, path, ua):
    req = urllib.request.Request(base + path, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:  # connection refused, timeout
        return "error: %s" % e


def main():
    ap = argparse.ArgumentParser(description="Replay ARTEX-looking requests against your own lab web server.")
    ap.add_argument("target", help="base URL of a lab server you own, e.g. http://127.0.0.1:8080")
    ap.add_argument("--burst", type=int, default=150, help="distinct URLs in the request burst (0 to skip)")
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between burst requests")
    a = ap.parse_args()
    base = check_target(a.target)

    print("target:", base)
    for label, path, ua in SCENARIOS:
        print("%-58s %-45s -> %s" % (label, path[:45], get(base, path, ua)))
        time.sleep(0.5)

    if a.burst:
        print("request burst: %d distinct URLs" % a.burst)
        codes = {}
        for i in range(a.burst):
            c = get(base, "/sim-burst/path-%04d" % i, "curl/8.4.0")
            codes[c] = codes.get(c, 0) + 1
            time.sleep(a.delay)
        print("burst status codes:", codes)
    print("done. Give the logs a few minutes to index, then run the hunt.")


if __name__ == "__main__":
    main()
