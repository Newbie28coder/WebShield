"""Demo target for WebShield. Run only on your own machine (127.0.0.1)."""
import time

from flask import Flask, make_response

app = Flask(__name__)


@app.route("/")
def index():
    return (
        "<h1>WebShield demo target</h1>"
        "<ul>"
        "<li><a href='/bare'>/bare</a></li>"
        "<li><a href='/secure'>/secure</a></li>"
        "<li><a href='/weak'>/weak</a></li>"
        "<li><a href='/cookies-bad'>/cookies-bad</a></li>"
        "<li><a href='/slow'>/slow</a></li>"
        "</ul>"
    )


@app.route("/bare")
def bare():
    # TC-07: no security headers, no cookies
    return "No security headers here"


@app.route("/secure")
def secure():
    # TC-06, TC-13: every header present and correct, cookie with all three flags
    resp = make_response("Well configured")
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.set_cookie("sid", "demo", secure=True, httponly=True, samesite="Strict")
    return resp


@app.route("/weak")
def weak():
    # TC-08: headers are present but their values are weak or invalid
    resp = make_response("Present but weak")
    resp.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    resp.headers["X-Content-Type-Options"] = "sniff"
    resp.headers["X-Frame-Options"] = "ALLOWALL"
    resp.headers["Referrer-Policy"] = "unsafe-url"
    return resp


@app.route("/cookies-bad")
def cookies_bad():
    # TC-14: cookie with no Secure, HttpOnly or SameSite
    resp = make_response("Insecure cookie")
    resp.set_cookie("sid", "demo")
    return resp


@app.route("/slow")
def slow():
    # TC-22: longer than the scanner's timeout
    time.sleep(15)
    return "Finally"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)