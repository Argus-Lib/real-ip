"""Replay ../spec/vectors/realip-v1.json against argus_realip. Usage: python3 conformance.py <vectors.json>"""

import json
import sys

from argus_realip import real_ip


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "../spec/vectors/realip-v1.json"
    with open(path) as f:
        doc = json.load(f)
    fail = 0
    for c in doc["cases"]:
        k = c.get("config") or {}
        got = real_ip(
            c["remoteAddr"],
            c["headers"],
            trusted_proxies=k.get("trusted_proxies"),
            header_order=k.get("header_order"),
            demap_ipv4=k.get("demap_ipv4", True),
        )
        if got != c["expect"]:
            print("FAIL %s: got %r want %r" % (c["name"], got, c["expect"]))
            fail += 1
        else:
            print("PASS %s" % c["name"])
    if fail:
        sys.exit("PYTHON: %d failed" % fail)
    print("PYTHON: all %d vectors passed" % len(doc["cases"]))


if __name__ == "__main__":
    main()
