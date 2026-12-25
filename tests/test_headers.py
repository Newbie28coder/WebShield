"""Security header analysis: TC-06, TC-07 and TC-08 (FR-07 to FR-10)."""
import pytest
from requests.structures import CaseInsensitiveDict

from app.fetcher import Page
from app.scanner.headers import HEADERS, check_headers
from tests.test_skeleton import client

GOOD = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def page(headers, url="https://example.test/"):
    return Page(url=url, final_url=url, status_code=200,
                headers=CaseInsensitiveDict(headers))


def status_of(findings):
    return {f.title: f.status for f in findings}


# TC-06: all selected headers, correctly set
def test_tc06_all_five_headers_are_identified_and_good_on_https():
    findings = check_headers(page(GOOD))
    assert [f.title for f in findings] == HEADERS
    assert set(status_of(findings).values()) == {"ok"}


def test_tc06_on_plain_http_hsts_is_not_assessed():
    status = status_of(check_headers(page(GOOD, url="http://example.test/")))
    assert status["Strict-Transport-Security"] == "skipped"
    assert [v for k, v in status.items() if k != "Strict-Transport-Security"] == ["ok"] * 4


# TC-07: headers missing
def test_tc07_every_missing_header_is_reported_on_https():
    findings = check_headers(page({}))
    assert set(status_of(findings).values()) == {"missing"}
    assert all("Not set" in f.detail for f in findings)


def test_tc07_one_missing_header_is_named():
    headers = dict(GOOD)
    del headers["Referrer-Policy"]
    status = status_of(check_headers(page(headers)))
    assert status["Referrer-Policy"] == "missing"
    assert list(status.values()).count("ok") == 4


def test_header_names_are_matched_in_any_case():
    lowered = {k.lower(): v for k, v in GOOD.items()}
    assert set(status_of(check_headers(page(lowered))).values()) == {"ok"}


# TC-08: headers present but weak
@pytest.mark.parametrize("name, value", [
    ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'"),
    ("Content-Security-Policy", "script-src 'self' 'unsafe-eval'"),
    ("Content-Security-Policy", "default-src *"),
    ("Content-Security-Policy", "img-src 'self'"),
    ("Strict-Transport-Security", "max-age=0"),
    ("Strict-Transport-Security", "max-age=3600"),
    ("Strict-Transport-Security", "includeSubDomains"),
    ("X-Content-Type-Options", "sniff"),
    ("X-Frame-Options", "ALLOWALL"),
    ("X-Frame-Options", "ALLOW-FROM https://other.test"),
    ("Referrer-Policy", "unsafe-url"),
    ("Referrer-Policy", "no-referrer-when-downgrade"),
    ("Referrer-Policy", "banana"),
])
def test_tc08_weak_values_are_reported(name, value):
    headers = dict(GOOD)
    headers[name] = value
    assert status_of(check_headers(page(headers)))[name] == "weak"


@pytest.mark.parametrize("name, value", [
    ("Content-Security-Policy", "default-src 'self' 'nonce-abc123' 'unsafe-inline'"),
    ("Content-Security-Policy", "script-src 'self'; object-src 'none'"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("X-Frame-Options", "sameorigin"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Referrer-Policy", "no-referrer, strict-origin-when-cross-origin"),
])
def test_acceptable_variations_are_not_flagged(name, value):
    headers = dict(GOOD)
    headers[name] = value
    assert status_of(check_headers(page(headers)))[name] == "ok"


def test_csp_frame_ancestors_covers_a_missing_x_frame_options():
    headers = dict(GOOD)
    del headers["X-Frame-Options"]
    headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    assert status_of(check_headers(page(headers)))["X-Frame-Options"] == "ok"


def test_long_header_values_are_shortened_in_the_detail():
    headers = dict(GOOD)
    headers["X-Content-Type-Options"] = "x" * 500
    detail = next(f.detail for f in check_headers(page(headers)) if f.title == "X-Content-Type-Options")
    assert len(detail) < 200


# The same three test cases through the real app, against the local test server
def test_tc06_through_the_app(target):
    r = client(lab=True).post("/scan", data={"url": target + "/secure"})
    assert b"completed" in r.data
    assert r.data.count(b"Good") == 4 and b"Not assessed" in r.data


def test_tc07_through_the_app(target):
    r = client(lab=True).post("/scan", data={"url": target + "/bare"})
    assert r.data.count(b"Missing") == 4 and b"Not assessed" in r.data


def test_tc08_through_the_app(target):
    r = client(lab=True).post("/scan", data={"url": target + "/weak"})
    assert r.data.count(b"Weak") == 4
    assert b"unsafe-inline" in r.data and b"ALLOWALL" in r.data and b"unsafe-url" in r.data


def test_redirect_is_followed_and_shown(target):
    r = client(lab=True).post("/scan", data={"url": target + "/redirect"})
    assert b"Final address after redirects" in r.data and b"/secure" in r.data


def test_an_unreachable_site_gives_a_plain_error():
    r = client(lab=True).post("/scan", data={"url": "http://127.0.0.1:1/"})
    assert b"could not be reached" in r.data and b"completed" not in r.data


def test_a_redirect_to_the_metadata_address_is_refused_through_the_app(target):
    r = client(lab=True).post("/scan", data={"url": target + "/to-metadata"})
    assert b"redirected to an address that cannot be scanned" in r.data