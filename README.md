# Web Vulnerability Scanner (Educational)

A web application vulnerability scanner that detects **SQL Injection**,
**Reflected XSS**, and **security misconfigurations**, mapped to the
**OWASP Top 10**. Built in Python.

> ⚠️ **Authorized targets only.** This scanner sends test inputs to web apps,
> which is an active security test. It is **hard-locked** to only run against:
> `localhost` / `127.0.0.1`, your **private LAN**, and **official public
> practice sites** (e.g. `testphp.vulnweb.com`). It refuses everything else.
> Scanning systems you don't own or lack written permission to test is illegal
> in most countries. The authorization gate is a core feature of this project.

```
 ┌─────────────────────────────────────────────┐
 │   Educational Web Vulnerability Scanner     │
 │   OWASP Top 10 — authorized targets only    │
 └─────────────────────────────────────────────┘

Authorized: '127.0.0.1' is a local address (your own machine).
Scanning http://127.0.0.1:8099/products.php?cat=1&name=x ...

9 finding(s).

[High] SQL Injection
   Parameter : cat
   Payload   : '
   Evidence  : Database error surfaced: 'You have an error in your SQL'
   OWASP     : A03:2021 - Injection
```

## What it checks

| Check | How it detects | OWASP |
|---|---|---|
| **SQL Injection** | Injects syntax-breaking payloads, looks for database error signatures | A03:2021 – Injection |
| **Reflected XSS** | Sends a unique inert marker in a `<script>` tag, checks for unescaped reflection | A03:2021 – Injection |
| **Missing security headers** | Inspects response headers (CSP, X-Frame-Options, HSTS, ...) | A05:2021 – Misconfiguration |
| **Information disclosure** | Flags `Server` / `X-Powered-By` headers leaking versions | A05:2021 – Misconfiguration |

The SQLi and XSS tests are **detection-only** — they confirm a flaw exists
(error message / reflection) without exploiting it or extracting data. The
misconfiguration checks are fully passive (a single normal request).

## The authorization gate

Before any request is sent, every target passes through `is_authorized()`:

- ✅ `localhost`, `127.0.0.1`, `::1`
- ✅ private LAN (`192.168.x`, `10.x`, `172.16–31.x`) — your home lab
- ✅ a small allow-list of official, intentionally-vulnerable practice sites
- ❌ everything else is refused with an explanation

This mirrors how professional tools require explicit scope, and it makes the
project safe to publish and run.

## Testing a site you have permission for

If you have **explicit written authorization** to test a site you don't own
(a signed scope-of-work / rules-of-engagement / authorization-to-test letter
from someone with authority over the system), you can add that host to the
allow-list in `src/authorization.py`:

```python
APPROVED_PUBLIC_TARGETS = {
    "testphp.vulnweb.com",
    "client-host.example.com",   # authorized per signed SoW dated YYYY-MM-DD
}
```

Adding a target is a deliberate, documented action by design — the comment is
your audit trail. Verbal or casual "sure, go ahead" permission is **not**
sufficient; get it in writing, scoped to specific targets, allowed tests, and a
time window, before sending a single request.

> **This is a learning tool, not professional engagement software.** For real
> authorized work, use industry-standard tools — **OWASP ZAP**, **Burp Suite**,
> `sqlmap`, **Nuclei**, **Nikto** — which are far more thorough and recognised.
> This project demonstrates that you understand *how* such tools work under the
> hood; it is not a substitute for them on a live engagement.

## Setup

```bash
pip install -r requirements.txt
```

### Recommended practice targets

- **DVWA** (Damn Vulnerable Web App) — run locally with Docker
- **OWASP Juice Shop** — run locally with Docker
- **testphp.vulnweb.com** — Acunetix's public, scan-me test site

## Usage

```bash
python cli.py "http://testphp.vulnweb.com/listproducts.php?cat=1"
python cli.py "http://localhost/dvwa/vulnerabilities/sqli/?id=1"
```

(Active SQLi/XSS tests run on URL query parameters, so include a `?param=value`.)

## Run the tests

```bash
python tests/test_scanner.py
```

The suite spins up a temporary vulnerable app on `127.0.0.1` and confirms the
scanner detects it end-to-end — no external target needed.

## Project structure

```
vuln-scanner/
├── src/authorization.py   # the safety lock (runs before every scan)
├── src/sqli.py            # SQL injection detection
├── src/xss.py             # reflected XSS detection
├── src/misconfig.py       # header / info-disclosure checks
├── src/scanner.py         # orchestrates the checks behind the gate
├── cli.py                 # terminal interface + report
├── tests/test_scanner.py
└── requirements.txt
```

## Honest limitations

- **Detection, not exploitation.** It flags likely issues; it doesn't prove
  impact or dump data. Confirm findings manually before reporting.
- **Error-based SQLi + reflected XSS only.** Does not cover blind/time-based
  SQLi, stored XSS, CSRF, auth flaws, or other OWASP categories yet.
- **No crawling.** It tests the single URL (and its parameters) you provide.
- **False positives/negatives happen** — as with all scanners. Human review is
  always required.

## What I learned

How injection and XSS detection actually work, reading HTTP responses with the
`requests` library, mapping findings to the OWASP Top 10, structuring a
multi-module tool — and that responsible offensive tooling builds **scope and
authorization controls in from the first line**, because that's the difference
between a security professional and a liability.

---
*Built as part of an ethical-hacking course. For authorized testing only.*
