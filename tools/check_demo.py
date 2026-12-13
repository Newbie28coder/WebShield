"""Checks that each demo route behaves as docs/test-targets.md says.
Start demo_target/app.py first, then run:  python tools/check_demo.py
"""
import requests

BASE = "http://127.0.0.1:5001"
HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]


def present(resp):
    return [h for h in HEADERS if h in resp.headers]


def check(name, ok):
    print(("PASS  " if ok else "FAIL  ") + name)
    return ok


results = []

r = requests.get(BASE + "/bare", timeout=5)
results.append(check("/bare has no security headers", present(r) == []))
results.append(check("/bare sets no cookie", "Set-Cookie" not in r.headers))

r = requests.get(BASE + "/secure", timeout=5)
results.append(check("/secure has all five headers", len(present(r)) == 5))
cookie = r.raw.headers.get("Set-Cookie", "")
for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
    results.append(check("/secure cookie has " + flag, flag in cookie))

r = requests.get(BASE + "/weak", timeout=5)
results.append(check("/weak has headers but weak values",
                     "unsafe-inline" in r.headers.get("Content-Security-Policy", "")
                     and r.headers.get("X-Frame-Options") == "ALLOWALL"))

r = requests.get(BASE + "/cookies-bad", timeout=5)
cookie = r.raw.headers.get("Set-Cookie", "")
results.append(check("/cookies-bad has a cookie with no flags",
                     cookie != "" and not any(f in cookie for f in ("Secure", "HttpOnly", "SameSite"))))

try:
    requests.get(BASE + "/slow", timeout=3)
    results.append(check("/slow times out at 3 s", False))
except requests.exceptions.Timeout:
    results.append(check("/slow times out at 3 s", True))

try:
    requests.get("http://127.0.0.1:5999", timeout=3)
    results.append(check("port 5999 is closed", False))
except requests.exceptions.ConnectionError:
    results.append(check("port 5999 is closed", True))

print("\n%d of %d checks passed" % (sum(results), len(results)))