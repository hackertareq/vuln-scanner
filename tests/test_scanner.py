"""
test_scanner.py — tests for the vulnerability scanner.

Covers the authorization gate (most important), the detection helpers,
and a full live scan against a temporary local vulnerable app.

Run with:  python tests/test_scanner.py
"""

import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, "src")
from authorization import is_authorized
from sqli import looks_like_sql_error
from scanner import scan, NotAuthorizedError


# ---- authorization gate ----
def test_localhost_allowed():
    ok, _ = is_authorized("http://localhost/app")
    assert ok is True

def test_lan_allowed():
    ok, _ = is_authorized("http://192.168.0.5/app")
    assert ok is True

def test_practice_site_allowed():
    ok, _ = is_authorized("http://testphp.vulnweb.com/x.php?cat=1")
    assert ok is True

def test_random_site_blocked():
    ok, _ = is_authorized("https://www.google.com")
    assert ok is False

def test_bank_blocked():
    ok, _ = is_authorized("https://my-real-bank.com/login")
    assert ok is False

def test_scan_refuses_unauthorized():
    try:
        scan("https://www.google.com")
        assert False, "should have refused"
    except NotAuthorizedError:
        pass


# ---- detection helpers ----
def test_sql_error_detected():
    assert looks_like_sql_error("You have an error in your SQL syntax") is not None
    assert looks_like_sql_error("Welcome to our shop") is None


# ---- live end-to-end scan against a local vulnerable app ----
class _VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        cat = q.get("cat", [""])[0]
        body = "<html><body>"
        if "'" in cat:
            body += "You have an error in your SQL syntax near '%s'" % cat
        else:
            body += "category %s" % cat
        body += "</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


def test_live_scan_finds_sqli():
    server = HTTPServer(("127.0.0.1", 8077), _VulnHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)
    try:
        result = scan("http://127.0.0.1:8077/p.php?cat=1")
        types = [f["type"] for f in result["findings"]]
        assert "SQL Injection" in types, types
    finally:
        server.shutdown()


def run_all():
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
        except Exception as e:
            print(f"  ERROR {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed.")


if __name__ == "__main__":
    run_all()
