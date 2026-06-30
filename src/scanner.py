"""
scanner.py — orchestrates the vulnerability checks.

Flow:
  1. authorization gate (refuse unapproved targets)  <-- ALWAYS first
  2. parse the URL's query parameters
  3. run SQLi + XSS tests on each parameter
  4. run passive misconfiguration checks on the URL
  5. return all findings as structured data
"""

import sys
from urllib.parse import urlparse, parse_qs

import requests

sys.path.insert(0, "src")
from authorization import is_authorized   # noqa: E402
from sqli import test_sqli                 # noqa: E402
from xss import test_xss                   # noqa: E402
from misconfig import test_misconfig       # noqa: E402


class NotAuthorizedError(Exception):
    """Raised when a target is not on the approved list."""


def _new_session():
    s = requests.Session()
    s.headers.update({"User-Agent": "EducationalVulnScanner/1.0 (authorized testing only)"})
    return s


def scan(url):
    """Scan one URL. Returns a dict with the target and a list of findings."""
    allowed, reason = is_authorized(url)
    if not allowed:
        raise NotAuthorizedError(reason)

    session = _new_session()
    findings = []

    # Pull existing query parameters, e.g. ?cat=1&id=2 -> {'cat':['1'],'id':['2']}
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    raw_params = parse_qs(parsed.query)
    base_params = {k: v[0] for k, v in raw_params.items()}

    # Active tests run only on parameters that exist in the URL.
    for param in base_params:
        findings += test_sqli(session, base, param, base_params)
        findings += test_xss(session, base, param, base_params)

    # Passive misconfiguration checks always run.
    findings += test_misconfig(session, url)

    return {
        "target": url,
        "authorized": True,
        "params_tested": list(base_params.keys()),
        "findings": findings,
    }
