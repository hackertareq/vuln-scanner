"""
xss.py — reflected Cross-Site Scripting detection.

Idea: send a unique, harmless marker wrapped in HTML/script tags. If the
server echoes it back into the page WITHOUT escaping the angle brackets,
an attacker could inject real scripts = reflected XSS.

We use a random marker so a match can't be a coincidence. The payload is
inert (it does nothing); we only check whether it's reflected unescaped.
"""

import random
import string


def _marker():
    return "xss" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def test_xss(session, url, param, base_params):
    """Inject a marked payload into one parameter; detect unescaped reflection."""
    findings = []
    marker = _marker()
    payload = f"<script>{marker}</script>"

    params = dict(base_params)
    params[param] = payload
    try:
        resp = session.get(url, params=params, timeout=8)
    except Exception:
        return findings

    # Vulnerable: the raw <script>marker</script> appears in the response.
    # Safe: the site escaped it to &lt;script&gt; (so the raw form is absent).
    if payload in resp.text:
        findings.append({
            "type": "Reflected XSS",
            "severity": "High",
            "param": param,
            "payload": payload,
            "evidence": "Injected <script> tag was reflected unescaped in the response.",
            "owasp": "A03:2021 - Injection (XSS)",
        })
    elif marker in resp.text and f"&lt;script&gt;{marker}" not in resp.text:
        # Marker reflected but tags possibly stripped — worth a lower-severity note.
        findings.append({
            "type": "Possible XSS (reflection)",
            "severity": "Medium",
            "param": param,
            "payload": payload,
            "evidence": "Input was reflected; verify whether script context is reachable.",
            "owasp": "A03:2021 - Injection (XSS)",
        })
    return findings
