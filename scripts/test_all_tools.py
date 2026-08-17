"""Exercise every registered security tool with realistic sample inputs and
classify the outcome: OK / EXPECTED (needs binary|key, network, bad input) / BROKEN.
Run:  venv\\Scripts\\python.exe scripts\\test_all_tools.py
"""
from __future__ import annotations
import asyncio, sys, io, json, traceback
sys.path.insert(0, ".")
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
from app import sectools

SAMPLE_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
              "eyJzdWIiOiIxMjM0IiwibmFtZSI6IkpvaG4ifQ."
              "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")

# value by input key (heuristic, realistic)
ARG = {
    "text": "Hello World", "data": "48656c6c6f", "sample": "the evil string",
    "domain": "example.com", "url": "https://example.com", "target": "example.com",
    "host": "example.com", "ip": "8.8.8.8", "port": 443, "ports": "80,443",
    "mac": "00:1A:2B:3C:4D:5E", "hash_value": "5f4dcc3b5aa765d61d8327deb882cf99",
    "hash": "5f4dcc3b5aa765d61d8327deb882cf99", "token": SAMPLE_JWT, "key": "secret",
    "shift": 3, "n": 13, "rails": 3, "count": 2, "max_hops": 5, "limit": 5, "top": 5,
    "digits": 6, "period": 30, "mode": "encrypt", "scheme": "base64",
    "record_type": "A", "encoding": "utf-8", "output": "hex", "username": "octocat",
    "email": "test@example.com", "password": "Password123!", "treat_as": "auto",
    "min_length": 4, "include_expired": "false", "method": "GET", "param": "url",
    "path": "/graphql", "resource": "example.com", "max_age_days": 30, "expected": "",
    "secret": "JBSWY3DPEHPK3PXP", "passphrase": "pass1234", "ips": ["1.2.3.4"],
    "platform": "iptables", "logsource": "windows", "field": "EventID", "value": "4625",
    "level": "high", "title": "Test", "description": "test desc", "org_size": "small",
    "sensitivity": "high", "severity": "high", "summary": "a summary",
    "affected": "web server", "timeline": "09:00 login", "finding": "brute force login",
    "max_results": 5, "rule": 'rule t { strings: $a = "evil" condition: $a }',
    "headers": "From: a@x.com\nReceived: from mail.x.com\nDKIM-Signature: v=1",
    "log_text": "1.2.3.4 - GET /\n1.2.3.4 - GET /admin\n5.6.7.8 - POST /login",
    "log": "1.2.3.4 GET /\n5.6.7.8 POST /login", "top_n": 5,
    "events": "2024-01-01 09:00 login\n2024-01-01 09:05 escalate",
    "findings": "Missing CSP\nSQL injection in /search",
    "vulnerabilities": "CVE-2021-1 cvss 9.8\nCVE-2021-2 cvss 4.0",
}
NET_HINTS = ("getaddrinfo", "timed out", "timeout", "connection", "ConnectError",
             "ReadTimeout", "ConnectTimeout", "Network", "temporarily", "Errno",
             "HTTP 4", "HTTP 5", "refused", "unreachable", "Name or service")


def args_for(spec):
    return {i["key"]: ARG.get(i["key"], "test") for i in spec.get("inputs", [])}


async def main():
    cat = sectools.catalog()
    rows, broken, ok, expected = [], [], [], []
    for spec in cat:
        name = spec["name"]
        try:
            res = await sectools.run(name, args_for(spec))
        except Exception as e:  # should never happen (run() catches) -> truly broken
            broken.append((name, f"RAISED {type(e).__name__}: {e}"))
            rows.append((name, "BROKEN", f"raised {type(e).__name__}"))
            continue
        if not isinstance(res, dict):
            broken.append((name, f"non-dict result: {type(res).__name__}"))
            rows.append((name, "BROKEN", "non-dict"))
            continue
        err = res.get("error")
        if not err:
            ok.append(name); rows.append((name, "OK", ""))
        elif res.get("needs_binary") or res.get("needs_key"):
            expected.append((name, err)); rows.append((name, "NEEDS", err[:50]))
        elif any(h.lower() in err.lower() for h in NET_HINTS):
            expected.append((name, err)); rows.append((name, "NET", err[:50]))
        elif err.lower().startswith(("provide", "invalid", "bad ", "empty", "give ", "could not", "no ", "set ")):
            ok.append(name); rows.append((name, "OK(valid)", err[:40]))  # input validation = working
        else:
            broken.append((name, err)); rows.append((name, "BROKEN?", err[:70]))

    for n, st, info in rows:
        mark = {"OK": "  ok ", "OK(valid)": "  ok*", "NEEDS": " need", "NET": " net ", "BROKEN": "BROKE", "BROKEN?": "BROKE"}[st]
        print(f"[{mark}] {n:26} {info}")
    print("\n==== SUMMARY ====")
    print(f"total {len(cat)} | ok {len(ok)} | expected(need/net) {len(expected)} | BROKEN {len(broken)}")
    if broken:
        print("\n---- BROKEN (need a fix) ----")
        for n, e in broken:
            print(f"  {n}: {e}")

asyncio.run(main())
