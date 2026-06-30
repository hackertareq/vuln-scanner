#!/usr/bin/env python3
"""
cli.py — command-line interface for the vulnerability scanner.

Usage:
    python cli.py "http://127.0.0.1:8099/page.php?cat=1&name=x"
    python cli.py "http://testphp.vulnweb.com/listproducts.php?cat=1"

The scanner refuses any target that is not localhost, your private LAN,
or an official public practice site. That gate is intentional.
"""

import sys
sys.path.insert(0, "src")
from scanner import scan, NotAuthorizedError   # noqa: E402
from authorization import is_authorized        # noqa: E402

RED = "\033[91m"; GREEN = "\033[92m"; YELLOW = "\033[93m"
BLUE = "\033[94m"; BOLD = "\033[1m"; RESET = "\033[0m"

SEV_COLOR = {"High": RED, "Medium": YELLOW, "Low": BLUE}

BANNER = f"""{BOLD}{BLUE}
==================================================
   Educational Web Vulnerability Scanner
   OWASP Top 10 - authorized targets only
=================================================={RESET}
{YELLOW}Only scan localhost, your own LAN, or official practice sites
(e.g. testphp.vulnweb.com). Unauthorized scanning is illegal.{RESET}
"""


def main():
    print(BANNER)

    if len(sys.argv) < 2:
        print("Usage: python cli.py \"<url with ?params>\"")
        print("Example: python cli.py \"http://testphp.vulnweb.com/listproducts.php?cat=1\"")
        return

    url = sys.argv[1]

    allowed, reason = is_authorized(url)
    if not allowed:
        print(f"{RED}{BOLD}BLOCKED:{RESET} {reason}")
        return
    print(f"{GREEN}Authorized:{RESET} {reason}")
    print(f"{BOLD}Scanning {url} ...{RESET}\n")

    try:
        result = scan(url)
    except NotAuthorizedError as e:
        print(f"{RED}BLOCKED: {e}{RESET}")
        return
    except Exception as e:
        print(f"{RED}Scan error: {e}{RESET}")
        return

    findings = result["findings"]
    print(f"Parameters tested: {result['params_tested'] or '(none in URL)'}")
    print(f"{BOLD}{len(findings)} finding(s).{RESET}\n")

    if not findings:
        print(f"{GREEN}No issues detected by these checks.{RESET}")
        return

    # Sort High -> Medium -> Low for a readable report.
    order = {"High": 0, "Medium": 1, "Low": 2}
    for f in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
        c = SEV_COLOR.get(f["severity"], "")
        print(f"{c}{BOLD}[{f['severity']}] {f['type']}{RESET}")
        print(f"   Parameter : {f['param']}")
        if f["payload"] != "-":
            print(f"   Payload   : {f['payload']}")
        print(f"   Evidence  : {f['evidence']}")
        print(f"   OWASP     : {f['owasp']}")
        print()

    highs = sum(1 for f in findings if f["severity"] == "High")
    if highs:
        print(f"{RED}{BOLD}{highs} HIGH-severity issue(s) found.{RESET}")


if __name__ == "__main__":
    main()
