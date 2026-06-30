"""
authorization.py — the safety lock.

Every scan must pass through is_authorized() before a single request is sent.
This tool ONLY scans targets you are legally allowed to test:
  - localhost / 127.0.0.1  (your own machine — e.g. DVWA, Juice Shop)
  - official, intentionally-vulnerable practice sites that invite scanning.

Scanning any other site without written permission is illegal in most
jurisdictions. This gate is a feature, not a limitation.
"""

from urllib.parse import urlparse

# Hosts explicitly provided by their owners for security testing/practice.
APPROVED_PUBLIC_TARGETS = {
    "testphp.vulnweb.com",      # Acunetix public test site
    "testhtml5.vulnweb.com",
    "testasp.vulnweb.com",
    "demo.testfire.net",        # IBM AltoroMutual demo bank
    "juice-shop.herokuapp.com", # OWASP Juice Shop public demo
}

# Local addresses — your own machine, always yours to test.
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


def is_authorized(url):
    """Return (allowed: bool, reason: str) for a target URL."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()

    if host in LOCAL_HOSTS:
        return True, f"'{host}' is a local address (your own machine)."

    # Allow private LAN ranges (home lab) — 192.168.x, 10.x, 172.16-31.x
    if host.startswith("192.168.") or host.startswith("10."):
        return True, f"'{host}' is a private LAN address (your own network)."
    if host.startswith("172."):
        parts = host.split(".")
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True, f"'{host}' is a private LAN address (your own network)."

    if host in APPROVED_PUBLIC_TARGETS:
        return True, f"'{host}' is an official public practice target."

    return False, (
        f"'{host}' is NOT an approved target. This scanner only tests "
        f"localhost, your private LAN, or official practice sites "
        f"(e.g. testphp.vulnweb.com). Scanning other sites without written "
        f"permission is illegal."
    )


if __name__ == "__main__":
    tests = [
        "http://localhost/dvwa",
        "http://127.0.0.1:3000",
        "http://192.168.1.10/app",
        "http://testphp.vulnweb.com/listproducts.php?cat=1",
        "https://www.google.com",
        "https://some-random-bank.com",
    ]
    for t in tests:
        ok, reason = is_authorized(t)
        mark = "ALLOW" if ok else "BLOCK"
        print(f"[{mark}] {t}\n        {reason}\n")
