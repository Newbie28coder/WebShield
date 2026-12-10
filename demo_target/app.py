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
    resp.headers["Content-Security-Policy"] = "default-src'self'"
    resp.headers["Strict-Transport-Security"] = "max-age=315336000; includeSubDomains"
    resp.headers