"""Replay the real-ip conformance vectors against argus_realip.
Loads both realip-v1.json and its sibling cdn-v1.json.
Usage: python3 conformance.py [vectors.json]"""

import json
import os
import sys

from argus_realip import cdn_hint, create_resolver, detect_cdn, parse_cdn_ranges, real_ip


def load_cases(path):
    here = os.path.dirname(os.path.abspath(path))
    files = [path]
    for extra in ("cdn-v1.json", "cdn-ranges-v1.json"):
        sib = os.path.join(here, extra)
        if os.path.abspath(sib) != os.path.abspath(path) and os.path.exists(sib):
            files.append(sib)
    cases = []
    for f in files:
        with open(f) as fh:
            cases += json.load(fh)["cases"]
    return cases


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "../spec/vectors/realip-v1.json"
    cases = load_cases(path)
    fail = 0
    for c in cases:
        k = c.get("config") or {}
        cdn = k.get("cdn")
        if c.get("cdn") and "text" in c:  # range-parser case
            got = parse_cdn_ranges(c["cdn"], c["text"])
        elif c.get("detect"):
            d = detect_cdn(c["remoteAddr"], c["headers"], cdn)
            got = d["name"] if d else None
        else:
            got = real_ip(
                c["remoteAddr"],
                c["headers"],
                trusted_proxies=k.get("trusted_proxies"),
                header_order=k.get("header_order"),
                demap_ipv4=k.get("demap_ipv4", True),
                cdn=cdn,
            )
        if got != c["expect"]:
            print("FAIL %s: got %r want %r" % (c["name"], got, c["expect"]))
            fail += 1

    # offline resolver self-check (auto-detect with a stubbed fetch — no network)
    vis = ["203.0.113.0/24", "2001:db8:cf::/48"]
    res = create_resolver(auto=True, fetch=lambda url: "\n".join(vis) if "cloudflare" in url else "")
    checks = [
        (res.resolve("203.0.113.10", {"cf-connecting-ip": "192.0.2.7"}), "192.0.2.7"),
        (res.resolve("192.0.2.55", {"cf-connecting-ip": "10.0.0.1"}), "192.0.2.55"),
    ]
    for got, want in checks:
        if got != want:
            print("FAIL resolver: got %r want %r" % (got, want))
            fail += 1

    if fail:
        sys.exit("PYTHON: %d failed" % fail)
    print("PYTHON: all %d vectors passed" % len(cases))


if __name__ == "__main__":
    main()
