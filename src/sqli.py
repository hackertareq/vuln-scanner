"""
sqli.py — SQL injection detection (error-based).

Idea: inject a character that breaks SQL syntax (a single quote) and a
classic test payload. If the page responds with a database error message,
the input is reaching the database unsanitized = likely SQL injection.

This is a DETECTION test, not exploitation: we look for error signatures,
we do not extract data.
"""

import re

# Payloads designed to break SQL syntax and trigger an error.
SQLI_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' OR '1'='1' -- "]

# Tell-tale database error fragments across common engines.
SQL_ERROR_PATTERNS = [
    r"sql syntax", r"mysql_fetch", r"mysqli", r"you have an error in your sql",
    r"warning: mysql", r"unclosed quotation mark", r"quoted string not properly terminated",
    r"pg_query", r"postgresql.*error", r"sqlite_", r"odbc.*sql", r"ora-\d{5}",
    r"microsoft ole db", r"sqlstate",
]

ERROR_REGEX = re.compile("|".join(SQL_ERROR_PATTERNS), re.IGNORECASE)


def looks_like_sql_error(text):
    """Return the matched error fragment if a SQL error is present, else None."""
    m = ERROR_REGEX.search(text or "")
    return m.group(0) if m else None


def test_sqli(session, url, param, base_params):
    """
    Inject payloads into one parameter and check for DB errors.
    Returns a list of finding dicts.
    """
    findings = []
    for payload in SQLI_PAYLOADS:
        params = dict(base_params)
        params[param] = payload
        try:
            resp = session.get(url, params=params, timeout=8)
        except Exception:
            continue
        hit = looks_like_sql_error(resp.text)
        if hit:
            findings.append({
                "type": "SQL Injection",
                "severity": "High",
                "param": param,
                "payload": payload,
                "evidence": f"Database error surfaced: '{hit}'",
                "owasp": "A03:2021 - Injection",
            })
            break  # one confirmation per parameter is enough
    return findings
