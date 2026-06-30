"""
misconfig.py — security misconfiguration checks (passive).

These send ONE normal request and inspect the response headers. No payloads,
no attacks — just checking whether standard security headers are present and
whether the server leaks version info. Maps to OWASP A05:2021.
"""

# Header -> what its absence means.
SECURITY_HEADERS = {
    "content-security-policy": "No Content-Security-Policy (helps stop XSS).",
    "x-frame-options": "No X-Frame-Options (clickjacking protection).",
    "x-content-type-options": "No X-Content-Type-Options (MIME-sniffing protection).",
    "strict-transport-security": "No HSTS (forces HTTPS).",
    "referrer-policy": "No Referrer-Policy (controls referrer leakage).",
}


def test_misconfig(session, url):
    """Inspect response headers for missing protections / info leaks."""
    findings = []
    try:
        resp = session.get(url, timeout=8)
    except Exception:
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    for header, message in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append({
                "type": "Missing Security Header",
                "severity": "Low",
                "param": header,
                "payload": "-",
                "evidence": message,
                "owasp": "A05:2021 - Security Misconfiguration",
            })

    # Version/info disclosure via Server and X-Powered-By headers.
    for leak_header in ("server", "x-powered-by"):
        value = headers.get(leak_header)
        # Flag only if it leaks a version number (a digit present).
        if value and any(ch.isdigit() for ch in value):
            findings.append({
                "type": "Information Disclosure",
                "severity": "Low",
                "param": leak_header,
                "payload": "-",
                "evidence": f"Server reveals software/version: '{value}'",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

    return findings
